"""Compare two provenance attestations file by file.

Verification answers whether a pack still matches its attestation.
Reviewing an upgrade needs the other question: what changed between
the attested version people approved and the one asking to replace
it. This comparison folds two attestation dicts into added, removed,
and changed files with size movement, identity drift, and scan verdict
movement, so a reviewer sees the delta instead of two hashes.

A changed executable bit counts as a change even when content holds,
because a data file becoming a script is exactly the edit a reviewer
must not miss. Malformed attestations are rejected instead of
compared loosely.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class FileChange:
    """One file whose hash, size, or executable bit moved."""

    path: str
    before_sha256: str
    after_sha256: str
    size_delta: int
    executable_changed: bool

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "before_sha256": self.before_sha256,
            "after_sha256": self.after_sha256,
            "size_delta": self.size_delta,
            "executable_changed": self.executable_changed,
        }


@dataclass(frozen=True)
class AttestationComparison:
    """File and identity movement between two attestations."""

    skill_name: str
    before_version: str | None
    after_version: str | None
    added: tuple[str, ...]
    removed: tuple[str, ...]
    changed: tuple[FileChange, ...]
    unchanged: int
    verdict_before: Any
    verdict_after: Any

    @property
    def identical_content(self) -> bool:
        return not self.added and not self.removed and not self.changed

    @property
    def verdict_changed(self) -> bool:
        return self.verdict_before != self.verdict_after

    def to_dict(self) -> dict:
        return {
            "skill_name": self.skill_name,
            "before_version": self.before_version,
            "after_version": self.after_version,
            "added": list(self.added),
            "removed": list(self.removed),
            "changed": [change.to_dict() for change in self.changed],
            "unchanged": self.unchanged,
            "identical_content": self.identical_content,
            "verdict_changed": self.verdict_changed,
        }

    def to_markdown(self) -> str:
        lines = [
            "## Attestation comparison",
            "",
            f"{self.skill_name} {self.before_version} to {self.after_version}. "
            f"Added: {len(self.added)}. Removed: {len(self.removed)}. "
            f"Changed: {len(self.changed)}. Unchanged: {self.unchanged}.",
        ]
        for change in self.changed:
            flag = " executable bit changed" if change.executable_changed else ""
            lines.append(f"- changed {change.path} ({change.size_delta:+d} bytes){flag}")
        return "\n".join(lines) + "\n"


def _files(attestation: Mapping[str, Any], label: str) -> dict[str, Mapping[str, Any]]:
    if not isinstance(attestation, Mapping):
        raise ValueError(f"{label} attestation must be a mapping")
    rows = attestation.get("files")
    if not isinstance(rows, list):
        raise ValueError(f"{label} attestation files must be a list")
    indexed: dict[str, Mapping[str, Any]] = {}
    for row in rows:
        if not isinstance(row, Mapping) or not isinstance(row.get("path"), str):
            raise ValueError(f"{label} attestation file rows need a path")
        path = row["path"]
        if path in indexed:
            raise ValueError(f"duplicate {label} file path: {path}")
        indexed[path] = row
    return indexed


def _size(row: Mapping[str, Any]) -> int:
    size = row.get("size", 0)
    return size if isinstance(size, int) and not isinstance(size, bool) else 0


def compare_attestations(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
) -> AttestationComparison:
    """Compare two attestation dicts, rejecting identity mismatch."""
    before_name = before.get("skill_name") if isinstance(before, Mapping) else None
    after_name = after.get("skill_name") if isinstance(after, Mapping) else None
    if not isinstance(before_name, str) or before_name != after_name:
        raise ValueError("attestations must name the same skill")
    old = _files(before, "before")
    new = _files(after, "after")
    changed: list[FileChange] = []
    unchanged = 0
    for path in sorted(old.keys() & new.keys()):
        before_row, after_row = old[path], new[path]
        executable_changed = bool(before_row.get("executable")) != bool(
            after_row.get("executable")
        )
        if before_row.get("sha256") == after_row.get("sha256") and not executable_changed:
            unchanged += 1
        else:
            changed.append(FileChange(
                path=path,
                before_sha256=str(before_row.get("sha256", "")),
                after_sha256=str(after_row.get("sha256", "")),
                size_delta=_size(after_row) - _size(before_row),
                executable_changed=executable_changed,
            ))
    return AttestationComparison(
        skill_name=before_name,
        before_version=before.get("version"),
        after_version=after.get("version"),
        added=tuple(sorted(new.keys() - old.keys())),
        removed=tuple(sorted(old.keys() - new.keys())),
        changed=tuple(changed),
        unchanged=unchanged,
        verdict_before=before.get("scan_verdict"),
        verdict_after=after.get("scan_verdict"),
    )
