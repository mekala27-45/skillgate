"""Digest coverage report over pack content hashes.

Provenance binds a verdict to a content digest. A pack whose files
carry no digest cannot be bound, and a digest shared by two packs
means one verdict silently covers both. This report folds pack
digests into coverage, missing digests, and collisions.

Digests compare as supplied strings. The report does not recompute
hashes or judge digest strength.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class DigestReport:
    """Digest coverage and collision shape across packs."""

    packs: int
    missing: tuple[str, ...] = ()
    collisions: dict[str, tuple[str, ...]] = field(default_factory=dict)

    @property
    def coverage_share(self) -> float | None:
        if not self.packs:
            return None
        return (self.packs - len(self.missing)) / self.packs

    def to_dict(self) -> dict:
        return {
            "packs": self.packs,
            "missing": list(self.missing),
            "coverage_share": self.coverage_share,
            "collisions": {k: list(v) for k, v in self.collisions.items()},
        }

    def to_markdown(self) -> str:
        return (
            "## Digest coverage\n\n"
            f"Packs: {self.packs}. Missing digest: {len(self.missing)}. "
            f"Collisions: {len(self.collisions)}.\n"
        )


def digest_report(packs: Iterable[Mapping[str, Any]]) -> DigestReport:
    """Fold pack digests into coverage and collision measures."""
    by_digest: dict[str, list[str]] = {}
    missing: list[str] = []
    total = 0
    for pack in packs:
        if not isinstance(pack, Mapping):
            raise ValueError("packs must be mappings")
        name = pack.get("pack", pack.get("name"))
        if not isinstance(name, str) or not name.strip():
            raise ValueError("packs need a name")
        total += 1
        digest = pack.get("digest", pack.get("content_sha256"))
        if not isinstance(digest, str) or not digest.strip():
            missing.append(name)
            continue
        by_digest.setdefault(digest.strip(), []).append(name)
    collisions = {
        digest: tuple(sorted(names))
        for digest, names in sorted(by_digest.items())
        if len(names) > 1
    }
    return DigestReport(total, tuple(sorted(missing)), collisions)
