"""Version pin report over a skill lockfile.

A lockfile pins one provider per capability. A pin without a version
pins whatever the provider declares next, which is a lock in name
only. This report reads lockfile skills and resolutions and names
unversioned skills, unversioned pins, and capabilities pinned from
skills that declare no version at all.

Versions are read as written. This report does not judge whether a
version is current, only whether one was pinned.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class PinReport:
    """Version pinning shape over one lockfile."""

    skills: int
    unversioned_skills: tuple[str, ...] = ()
    pins: int = 0
    unversioned_pins: tuple[str, ...] = ()
    pins_from_unversioned: tuple[str, ...] = ()

    @property
    def fully_pinned(self) -> bool:
        return not self.unversioned_skills and not self.unversioned_pins

    def to_dict(self) -> dict:
        return {
            "skills": self.skills,
            "unversioned_skills": list(self.unversioned_skills),
            "pins": self.pins,
            "unversioned_pins": list(self.unversioned_pins),
            "pins_from_unversioned": list(self.pins_from_unversioned),
            "fully_pinned": self.fully_pinned,
        }

    def to_markdown(self) -> str:
        return (
            "## Version pins\n\n"
            f"Skills: {self.skills}. Unversioned skills: "
            f"{len(self.unversioned_skills)}. Pins: {self.pins}. "
            f"Unversioned pins: {len(self.unversioned_pins)}.\n"
        )


def pin_report(lockfile: Mapping[str, Any]) -> PinReport:
    """Fold lockfile skills and resolutions into pinning measures."""
    if not isinstance(lockfile, Mapping):
        raise ValueError("lockfile must be a mapping")
    rows = lockfile.get("skills")
    if not isinstance(rows, list):
        raise ValueError("lockfile skills must be a list")
    unversioned: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping) or not isinstance(row.get("name"), str):
            raise ValueError("lockfile skill rows need a name")
        version = row.get("version")
        if not isinstance(version, str) or not version.strip():
            unversioned.append(row["name"])
    resolutions = lockfile.get("resolutions") or []
    if not isinstance(resolutions, list):
        raise ValueError("lockfile resolutions must be a list")
    unversioned_pins: list[str] = []
    from_unversioned: list[str] = []
    unversioned_set = set(unversioned)
    for item in resolutions:
        if not isinstance(item, Mapping):
            continue
        label = f"{item.get('kind')}:{item.get('name')}"
        version = item.get("version")
        if not isinstance(version, str) or not version.strip():
            unversioned_pins.append(label)
        if item.get("provider") in unversioned_set:
            from_unversioned.append(label)
    return PinReport(
        skills=len(rows),
        unversioned_skills=tuple(sorted(unversioned)),
        pins=len(resolutions),
        unversioned_pins=tuple(sorted(unversioned_pins)),
        pins_from_unversioned=tuple(sorted(from_unversioned)),
    )
