"""Revocation registry checked against provenance attestations.

Attestation proves a skill pack is the exact content that was scanned.
It does not help when that content later turns out to be bad. A
revocation entry names a skill, optionally one version, optionally one
content hash, and the reason it must no longer run. Checking an
attestation against the registry answers one question with evidence:
is this exact pack revoked, and by which entry.

Matching is deliberately narrow. A name only entry revokes every
version of that skill. A version entry revokes that version only. A
content hash entry revokes that exact content under any version label,
which covers a bad pack re-released with a fresh version string. The
registry serializes to plain JSON so it can ship next to a lockfile and
be reviewed in a diff. Duplicate entries are rejected on load instead
of silently stacking, and malformed hashes fail closed.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

REGISTRY_KIND = "skillgate-revocation-registry"
REGISTRY_SCHEMA_VERSION = 1
_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def _clean_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be non empty text")
    return value.strip()


def _clean_optional(value: Any, name: str) -> str | None:
    if value is None:
        return None
    return _clean_text(value, name)


def _clean_hash(value: Any) -> str | None:
    if value is None:
        return None
    text = _clean_text(value, "content_sha256").lower()
    if not _HASH_RE.match(text):
        raise ValueError("content_sha256 must be 64 lowercase hex characters")
    return text


@dataclass(frozen=True)
class RevocationEntry:
    """One revoked skill, version, or exact content hash."""

    skill_name: str
    reason: str
    version: str | None = None
    content_sha256: str | None = None
    revoked_at: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "skill_name", _clean_text(self.skill_name, "skill_name"))
        object.__setattr__(self, "reason", _clean_text(self.reason, "reason"))
        object.__setattr__(self, "version", _clean_optional(self.version, "version"))
        object.__setattr__(self, "content_sha256", _clean_hash(self.content_sha256))
        object.__setattr__(self, "revoked_at", _clean_optional(self.revoked_at, "revoked_at"))

    @property
    def scope(self) -> str:
        if self.content_sha256 is not None:
            return "content"
        if self.version is not None:
            return "version"
        return "skill"

    def key(self) -> tuple[str, str | None, str | None]:
        return (self.skill_name, self.version, self.content_sha256)

    def matches(self, skill_name: str, version: str | None, content_sha256: str | None) -> bool:
        if self.skill_name != skill_name:
            return False
        if self.content_sha256 is not None:
            return content_sha256 is not None and self.content_sha256 == content_sha256.lower()
        if self.version is not None:
            return version is not None and self.version == version
        return True

    def to_dict(self) -> dict:
        return {
            "skill_name": self.skill_name,
            "version": self.version,
            "content_sha256": self.content_sha256,
            "reason": self.reason,
            "revoked_at": self.revoked_at,
        }

    @classmethod
    def from_dict(cls, row: Mapping[str, Any]) -> RevocationEntry:
        if not isinstance(row, Mapping):
            raise ValueError("revocation entry must be a mapping")
        unknown = set(row) - {"skill_name", "version", "content_sha256", "reason", "revoked_at"}
        if unknown:
            raise ValueError(f"unknown revocation fields: {sorted(unknown)}")
        return cls(
            skill_name=row.get("skill_name"),
            reason=row.get("reason"),
            version=row.get("version"),
            content_sha256=row.get("content_sha256"),
            revoked_at=row.get("revoked_at"),
        )


@dataclass(frozen=True)
class RevocationResult:
    """Outcome of checking one attestation against the registry."""

    skill_name: str
    version: str | None
    content_sha256: str | None
    matched: tuple[RevocationEntry, ...]

    @property
    def revoked(self) -> bool:
        return bool(self.matched)

    @property
    def reasons(self) -> tuple[str, ...]:
        return tuple(entry.reason for entry in self.matched)

    def to_dict(self) -> dict:
        return {
            "skill_name": self.skill_name,
            "version": self.version,
            "content_sha256": self.content_sha256,
            "revoked": self.revoked,
            "matched": [entry.to_dict() for entry in self.matched],
        }


class RevocationRegistry:
    """A validated set of revocation entries with a stable digest."""

    def __init__(self, entries: Iterable[RevocationEntry] = ()) -> None:
        seen: dict[tuple[str, str | None, str | None], RevocationEntry] = {}
        for entry in entries:
            if not isinstance(entry, RevocationEntry):
                raise ValueError("registry entries must be RevocationEntry values")
            if entry.key() in seen:
                raise ValueError(f"duplicate revocation entry for {entry.skill_name}")
            seen[entry.key()] = entry
        ordered = sorted(
            seen.values(),
            key=lambda e: (e.skill_name, e.version or "", e.content_sha256 or ""),
        )
        self._entries = tuple(ordered)

    @property
    def entries(self) -> tuple[RevocationEntry, ...]:
        return self._entries

    def __len__(self) -> int:
        return len(self._entries)

    def check(self, attestation: Mapping[str, Any] | Any) -> RevocationResult:
        """Check an attestation dict or object with name, version, hash."""
        if isinstance(attestation, Mapping):
            name = attestation.get("skill_name")
            version = attestation.get("version")
            content = attestation.get("content_sha256")
        else:
            name = getattr(attestation, "skill_name", None)
            version = getattr(attestation, "version", None)
            content = getattr(attestation, "content_sha256", None)
        skill_name = _clean_text(name, "skill_name")
        clean_version = _clean_optional(version, "version")
        clean_content = _clean_hash(content)
        matched = tuple(
            entry for entry in self._entries
            if entry.matches(skill_name, clean_version, clean_content)
        )
        return RevocationResult(skill_name, clean_version, clean_content, matched)

    def digest(self) -> str:
        payload = json.dumps(
            [entry.to_dict() for entry in self._entries],
            sort_keys=True, separators=(",", ":"),
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def to_dict(self) -> dict:
        return {
            "kind": REGISTRY_KIND,
            "schema_version": REGISTRY_SCHEMA_VERSION,
            "entries": [entry.to_dict() for entry in self._entries],
            "registry_sha256": self.digest(),
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> RevocationRegistry:
        if not isinstance(payload, Mapping):
            raise ValueError("registry payload must be a mapping")
        if payload.get("kind") != REGISTRY_KIND:
            raise ValueError("registry kind does not match")
        if payload.get("schema_version") != REGISTRY_SCHEMA_VERSION:
            raise ValueError("registry schema version is not supported")
        rows = payload.get("entries")
        if not isinstance(rows, list):
            raise ValueError("registry entries must be a list")
        registry = cls(RevocationEntry.from_dict(row) for row in rows)
        recorded = payload.get("registry_sha256")
        if recorded is not None and recorded != registry.digest():
            raise ValueError("registry digest does not match its entries")
        return registry
