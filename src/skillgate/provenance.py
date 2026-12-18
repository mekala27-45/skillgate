"""Skill provenance attestation.

An attestation binds one skill identity to the exact bytes that were
scanned. It records the skill name, the declared version when one is
present, a hash for every file in the package, a canonical content hash
over that file set, and the scan verdict for those bytes. Verification
recomputes the file set and names every changed, added, and missing
file, so a verdict earned by one package cannot quietly ride along on a
different one.

The attestation is unsigned. It proves a package still matches the
record, not who wrote either one. Sign the attestation digest with a
release key, or store the record where the package cannot rewrite it,
before treating a match as publisher proof.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .manifest import canonical_digest
from .models import Severity, SkillReport
from .parser import parse_frontmatter

ATTESTATION_SCHEMA_VERSION = 1
ATTESTATION_KIND = "skillgate-provenance"
ALGORITHM = "sha256"
MAX_PACKAGE_FILES = 512
_CHUNK_BYTES = 64 * 1024
_DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_VERDICT_STATUSES = frozenset({"pass", "warn", "fail", "blocked"})
_VERDICT_KEYS = frozenset(
    {"status", "worst_severity", "permission_risk", "permission_grade",
     "finding_counts"}
)

# A package source is a folder on disk, a mapping of relative path to
# content, or an iterable of path and content pairs. Content may be bytes
# or text, which is encoded as UTF-8 before hashing.
PackageSource = (
    Path
    | str
    | Mapping[str, bytes | str]
    | Iterable[tuple[str, bytes | str]]
)


@dataclass(frozen=True)
class FileHash:
    path: str
    sha256: str
    size: int

    def to_dict(self) -> dict:
        return {"path": self.path, "sha256": self.sha256, "size": self.size}


def normalize_package_path(raw: object) -> str:
    """Return a safe relative POSIX path or raise ValueError.

    Absolute paths, parent traversal, backslash separators, drive style
    prefixes, empty segments, and dot segments are all rejected. A path
    that needs rewriting to be safe is a path a reviewer did not see, so
    nothing is silently repaired here.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"package path must be a non empty string: {raw!r}")
    if raw != raw.strip() or "\\" in raw or "\x00" in raw:
        raise ValueError(f"package path is not a safe relative path: {raw!r}")
    if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise ValueError(f"package path is not a safe relative path: {raw!r}")
    parts = tuple(raw.split("/"))
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ValueError(f"package path is not a safe relative path: {raw!r}")
    if "//" in raw or raw.endswith("/"):
        raise ValueError(f"package path is not a safe relative path: {raw!r}")
    return PurePosixPath(*parts).as_posix()


def _content_bytes(content: bytes | str, path: str) -> bytes:
    if isinstance(content, bytes):
        return content
    if isinstance(content, str):
        return content.encode("utf-8")
    raise ValueError(f"package content for {path} must be bytes or text")


def hash_file_set(
    files: Mapping[str, bytes | str] | Iterable[tuple[str, bytes | str]],
) -> tuple[FileHash, ...]:
    """Hash an in memory file set in deterministic path order.

    Input order never affects the result. Two entries that normalize to
    the same path are rejected instead of letting one shadow the other.
    """
    items = files.items() if isinstance(files, Mapping) else files
    seen: dict[str, FileHash] = {}
    for raw_path, content in items:
        path = normalize_package_path(raw_path)
        if path in seen:
            raise ValueError(f"package lists a file twice: {path}")
        data = _content_bytes(content, path)
        seen[path] = FileHash(
            path=path, sha256=hashlib.sha256(data).hexdigest(), size=len(data)
        )
    if not seen:
        raise ValueError("package file set is empty")
    if len(seen) > MAX_PACKAGE_FILES:
        raise ValueError(f"package exceeds {MAX_PACKAGE_FILES} files: {len(seen)}")
    return tuple(seen[path] for path in sorted(seen))


def _hash_directory(root: Path) -> tuple[FileHash, ...]:
    """Hash every regular file under root, refusing symlinks.

    A linked file can point outside the reviewed package, so its bytes
    are not part of what a scan verdict stands for.
    """
    root = root.expanduser()
    if not root.is_dir():
        raise ValueError(f"package target is not a directory: {root}")
    root = root.resolve()
    entries: dict[str, FileHash] = {}
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative = normalize_package_path(path.relative_to(root).as_posix())
        if path.is_symlink():
            raise ValueError(f"refusing to attest symlinked path: {relative}")
        if not path.is_file():
            continue
        digest = hashlib.sha256()
        size = 0
        with path.open("rb") as handle:
            while chunk := handle.read(_CHUNK_BYTES):
                size += len(chunk)
                digest.update(chunk)
        entries[relative] = FileHash(
            path=relative, sha256=digest.hexdigest(), size=size
        )
    if not entries:
        raise ValueError(f"no files found under {root}")
    if len(entries) > MAX_PACKAGE_FILES:
        raise ValueError(f"package exceeds {MAX_PACKAGE_FILES} files: {len(entries)}")
    return tuple(entries[path] for path in sorted(entries))


def _source_hashes(source: PackageSource) -> tuple[FileHash, ...]:
    if isinstance(source, (Path, str)):
        return _hash_directory(Path(source))
    return hash_file_set(source)


def canonical_content_hash(
    source: PackageSource | Iterable[FileHash],
) -> str:
    """Canonical hash over a package file set.

    The digest covers each relative path, file hash, and size in sorted
    path order, with sorted keys and fixed separators. Renaming a file,
    changing one byte, or adding a file all change the digest. File
    creation order and mapping order never do.
    """
    if isinstance(source, (Path, str)) or isinstance(source, Mapping):
        hashes = _source_hashes(source)  # type: ignore[arg-type]
    else:
        items = list(source)  # type: ignore[arg-type]
        if items and isinstance(items[0], FileHash):
            by_path: dict[str, FileHash] = {}
            for entry in items:
                path = normalize_package_path(entry.path)
                if path in by_path:
                    raise ValueError(f"package lists a file twice: {path}")
                if not _DIGEST_PATTERN.match(entry.sha256):
                    raise ValueError(f"file digest is malformed for {path}")
                by_path[path] = FileHash(path, entry.sha256, entry.size)
            if not by_path:
                raise ValueError("package file set is empty")
            hashes = tuple(by_path[path] for path in sorted(by_path))
        else:
            hashes = hash_file_set(items)
    payload = {
        "kind": ATTESTATION_KIND,
        "algorithm": ALGORITHM,
        "files": [entry.to_dict() for entry in hashes],
    }
    return canonical_digest(payload)


def _declared_identity(source: PackageSource) -> tuple[str | None, str | None]:
    """Read name and version from a lone top level SKILL.md when present.

    Only a single SKILL.md at the package root names the package. A pack
    with several skills, or one nested skill, has no single identity to
    guess at, so the caller must name it.
    """
    text: str | None = None
    if isinstance(source, (Path, str)):
        candidate = Path(source).expanduser() / "SKILL.md"
        if candidate.is_file() and not candidate.is_symlink():
            text = candidate.read_bytes().decode("utf-8-sig", errors="strict")
    elif isinstance(source, Mapping) and "SKILL.md" in source:
        content = source["SKILL.md"]
        text = content.decode("utf-8-sig") if isinstance(content, bytes) else content
    if text is None:
        return None, None
    metadata, _body, _start, _present = parse_frontmatter(text.replace("\r\n", "\n"))
    name = metadata.get("name")
    version = metadata.get("version")
    return (
        name.strip() if isinstance(name, str) and name.strip() else None,
        version.strip() if isinstance(version, str) and version.strip() else None,
    )


def normalize_scan_verdict(
    verdict: str | Mapping[str, object] | SkillReport,
) -> dict:
    """Reduce a scan result to the closed verdict bound into a record.

    A plain status string, a mapping with a status plus optional severity
    and permission fields, or a SkillReport are accepted. Unknown fields
    are rejected so free text, where a secret or a stray claim could
    hide, never enters the record.
    """
    if isinstance(verdict, SkillReport):
        counts = {item.label: 0 for item in Severity}
        for finding in verdict.findings:
            counts[finding.severity.label] += 1
        worst = verdict.worst_severity
        status = "pass" if worst <= Severity.LOW else (
            "warn" if worst == Severity.MEDIUM else "fail"
        )
        return {
            "status": status,
            "worst_severity": worst.label,
            "permission_risk": verdict.permission_risk,
            "permission_grade": verdict.permission_grade,
            "finding_counts": counts,
        }
    if isinstance(verdict, str):
        status = verdict.strip().lower()
        if status not in _VERDICT_STATUSES:
            raise ValueError(
                f"scan verdict status must be one of {sorted(_VERDICT_STATUSES)}"
            )
        return {"status": status}
    if isinstance(verdict, Mapping):
        unknown = set(verdict) - _VERDICT_KEYS
        if unknown:
            raise ValueError(f"scan verdict has unknown fields: {sorted(unknown)}")
        status = verdict.get("status")
        if not isinstance(status, str) or status.strip().lower() not in _VERDICT_STATUSES:
            raise ValueError(
                f"scan verdict status must be one of {sorted(_VERDICT_STATUSES)}"
            )
        result: dict[str, object] = {"status": status.strip().lower()}
        if "worst_severity" in verdict:
            result["worst_severity"] = Severity.parse(
                str(verdict["worst_severity"])
            ).label
        if "permission_risk" in verdict:
            risk = verdict["permission_risk"]
            if not isinstance(risk, int) or isinstance(risk, bool) or not 0 <= risk <= 100:
                raise ValueError("scan verdict permission_risk must be an integer 0 to 100")
            result["permission_risk"] = risk
        if "permission_grade" in verdict:
            grade = verdict["permission_grade"]
            if not isinstance(grade, str) or not grade.strip() or len(grade) > 32:
                raise ValueError("scan verdict permission_grade must be a short label")
            result["permission_grade"] = grade.strip()
        if "finding_counts" in verdict:
            raw_counts = verdict["finding_counts"]
            if not isinstance(raw_counts, Mapping):
                raise ValueError("scan verdict finding_counts must be an object")
            counts = {item.label: 0 for item in Severity}
            for label, count in raw_counts.items():
                severity = Severity.parse(str(label))
                if not isinstance(count, int) or isinstance(count, bool) or count < 0:
                    raise ValueError("scan verdict finding counts must be integers of 0 or more")
                counts[severity.label] = count
            result["finding_counts"] = counts
        return result
    raise ValueError("scan verdict must be a status, a mapping, or a SkillReport")


@dataclass(frozen=True)
class Attestation:
    skill_name: str
    version: str | None
    files: tuple[FileHash, ...]
    content_sha256: str
    scan_verdict: dict
    attestation_sha256: str
    schema_version: int = ATTESTATION_SCHEMA_VERSION
    kind: str = ATTESTATION_KIND
    algorithm: str = ALGORITHM

    def payload(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "kind": self.kind,
            "algorithm": self.algorithm,
            "skill_name": self.skill_name,
            "version": self.version,
            "files": [entry.to_dict() for entry in self.files],
            "content_sha256": self.content_sha256,
            "scan_verdict": self.scan_verdict,
        }

    def to_dict(self) -> dict:
        return {**self.payload(), "attestation_sha256": self.attestation_sha256}

    @classmethod
    def from_dict(cls, data: object) -> Attestation:
        """Validate a stored record before trusting any field in it."""
        if not isinstance(data, dict):
            raise ValueError("attestation must be a JSON object")
        unknown = set(data) - {
            "schema_version", "kind", "algorithm", "skill_name", "version",
            "files", "content_sha256", "scan_verdict", "attestation_sha256",
        }
        if unknown:
            raise ValueError(f"attestation has unknown fields: {sorted(unknown)}")
        if data.get("schema_version") != ATTESTATION_SCHEMA_VERSION:
            raise ValueError(
                f"unsupported attestation schema_version: {data.get('schema_version')!r}"
            )
        if data.get("kind") != ATTESTATION_KIND:
            raise ValueError(f"unsupported attestation kind: {data.get('kind')!r}")
        if data.get("algorithm") != ALGORITHM:
            raise ValueError(f"unsupported attestation algorithm: {data.get('algorithm')!r}")
        name = data.get("skill_name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("attestation skill_name must be a non empty string")
        version = data.get("version")
        if version is not None and (not isinstance(version, str) or not version.strip()):
            raise ValueError("attestation version must be a non empty string or null")
        raw_files = data.get("files")
        if not isinstance(raw_files, list) or not raw_files:
            raise ValueError("attestation files must be a non empty list")
        files: list[FileHash] = []
        seen: set[str] = set()
        for entry in raw_files:
            if not isinstance(entry, dict) or set(entry) != {"path", "sha256", "size"}:
                raise ValueError("attestation file entries must carry path, sha256, size")
            path = normalize_package_path(entry["path"])
            if path in seen:
                raise ValueError(f"attestation lists a file twice: {path}")
            seen.add(path)
            digest = entry["sha256"]
            if not isinstance(digest, str) or not _DIGEST_PATTERN.match(digest):
                raise ValueError(f"attestation digest is malformed for {path}")
            size = entry["size"]
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                raise ValueError(f"attestation size is malformed for {path}")
            files.append(FileHash(path, digest, size))
        if [entry.path for entry in files] != sorted(seen):
            raise ValueError("attestation files must be in sorted path order")
        for label in ("content_sha256", "attestation_sha256"):
            value = data.get(label)
            if not isinstance(value, str) or not _DIGEST_PATTERN.match(value):
                raise ValueError(f"attestation {label} is missing or malformed")
        verdict = normalize_scan_verdict(data.get("scan_verdict"))  # type: ignore[arg-type]
        if verdict != data.get("scan_verdict"):
            raise ValueError("attestation scan verdict is not in normalized form")
        return cls(
            skill_name=name.strip(),
            version=version.strip() if isinstance(version, str) else None,
            files=tuple(files),
            content_sha256=data["content_sha256"],
            scan_verdict=verdict,
            attestation_sha256=data["attestation_sha256"],
        )


def build_attestation(
    source: PackageSource,
    scan_verdict: str | Mapping[str, object] | SkillReport,
    skill_name: str | None = None,
    version: str | None = None,
) -> Attestation:
    """Bind a skill identity and scan verdict to a package file set.

    Name and version fall back to a top level SKILL.md declaration when
    the caller does not supply them. An explicit value that disagrees
    with the declared one is rejected, since that mismatch is exactly
    the substitution this record exists to catch. Version stays None
    when the skill declares none.
    """
    declared_name, declared_version = _declared_identity(source)
    if skill_name is not None and declared_name is not None and skill_name.strip() != declared_name:
        raise ValueError(
            f"skill name {skill_name.strip()!r} does not match declared {declared_name!r}"
        )
    if version is not None and declared_version is not None and version.strip() != declared_version:
        raise ValueError(
            f"skill version {version.strip()!r} does not match declared {declared_version!r}"
        )
    name = (skill_name or declared_name or "").strip()
    if not name:
        raise ValueError("skill name is required when no top level SKILL.md declares one")
    resolved_version = (version or declared_version or "").strip() or None
    hashes = _source_hashes(source)
    record = Attestation(
        skill_name=name,
        version=resolved_version,
        files=hashes,
        content_sha256=canonical_content_hash(hashes),
        scan_verdict=normalize_scan_verdict(scan_verdict),
        attestation_sha256="",
    )
    return Attestation(
        skill_name=record.skill_name,
        version=record.version,
        files=record.files,
        content_sha256=record.content_sha256,
        scan_verdict=record.scan_verdict,
        attestation_sha256=canonical_digest(record.payload()),
    )


@dataclass
class ProvenanceVerification:
    skill_name: str
    version: str | None
    content_sha256: str
    current_content_sha256: str
    attestation_digest_matches: bool
    content_digest_matches: bool
    identity_matches: bool
    changed: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return (
            self.attestation_digest_matches
            and self.content_digest_matches
            and self.identity_matches
            and not self.changed
            and not self.added
            and not self.missing
            and self.content_sha256 == self.current_content_sha256
        )

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "skill_name": self.skill_name,
            "version": self.version,
            "content_sha256": self.content_sha256,
            "current_content_sha256": self.current_content_sha256,
            "attestation_digest_matches": self.attestation_digest_matches,
            "content_digest_matches": self.content_digest_matches,
            "identity_matches": self.identity_matches,
            "changed": self.changed,
            "added": self.added,
            "missing": self.missing,
        }


def verify_attestation(
    attestation: Attestation | Mapping[str, object],
    source: PackageSource,
) -> ProvenanceVerification:
    """Check a package against its attestation record.

    Detects changed, added, and missing files, a record whose fields
    were edited without recomputing its digest, a content hash that
    does not match the listed files, and a declared name or version
    that no longer matches the record.
    """
    record = (
        attestation
        if isinstance(attestation, Attestation)
        else Attestation.from_dict(dict(attestation))
    )
    current = _source_hashes(source)
    expected = {entry.path: entry for entry in record.files}
    present = {entry.path: entry for entry in current}
    declared_name, declared_version = _declared_identity(source)
    identity_matches = True
    if declared_name is not None and declared_name != record.skill_name:
        identity_matches = False
    if declared_version is not None and declared_version != record.version:
        identity_matches = False
    return ProvenanceVerification(
        skill_name=record.skill_name,
        version=record.version,
        content_sha256=record.content_sha256,
        current_content_sha256=canonical_content_hash(current),
        attestation_digest_matches=(
            canonical_digest(record.payload()) == record.attestation_sha256
        ),
        content_digest_matches=(
            canonical_content_hash(record.files) == record.content_sha256
        ),
        identity_matches=identity_matches,
        changed=sorted(
            path
            for path in set(expected) & set(present)
            if expected[path] != present[path]
        ),
        added=sorted(set(present) - set(expected)),
        missing=sorted(set(expected) - set(present)),
    )
