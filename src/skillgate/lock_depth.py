"""Dependency depth report over a skill lockfile.

A lockfile pins providers and install order. It does not show how
deep the dependency chain runs or which skills everything else hangs
from. Depth is where upgrade risk concentrates: a change at the root
of a deep chain revalidates every skill above it. This report reads
lockfile skills, resolves requires against provides, and reports
depth per skill, the deepest chain, and fan in per provider.

Unresolved requirements are named, not treated as depth zero, because
a missing provider is a finding, not a leaf.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class LockDepthReport:
    """Dependency depth and fan in over one lockfile."""

    skills: int
    depth_by_skill: dict[str, int] = field(default_factory=dict)
    fan_in: dict[str, int] = field(default_factory=dict)
    unresolved: tuple[str, ...] = ()
    cycle_members: tuple[str, ...] = ()

    @property
    def max_depth(self) -> int:
        return max(self.depth_by_skill.values(), default=0)

    @property
    def deepest(self) -> tuple[str, ...]:
        depth = self.max_depth
        return tuple(sorted(
            name for name, value in self.depth_by_skill.items() if value == depth
        ))

    def to_dict(self) -> dict:
        return {
            "skills": self.skills,
            "max_depth": self.max_depth,
            "deepest": list(self.deepest),
            "depth_by_skill": self.depth_by_skill,
            "fan_in": self.fan_in,
            "unresolved": list(self.unresolved),
            "cycle_members": list(self.cycle_members),
        }

    def to_markdown(self) -> str:
        lines = [
            "## Lockfile dependency depth",
            "",
            f"Skills: {self.skills}. Max depth: {self.max_depth}. "
            f"Unresolved requirements: {len(self.unresolved)}. "
            f"Cycle members: {len(self.cycle_members)}.",
        ]
        for name in self.deepest:
            lines.append(f"- deepest: {name}")
        return "\n".join(lines) + "\n"


def lock_depth_report(lockfile: Mapping[str, Any]) -> LockDepthReport:
    """Resolve lockfile requires against provides into depth measures."""
    if not isinstance(lockfile, Mapping):
        raise ValueError("lockfile must be a mapping")
    rows = lockfile.get("skills")
    if not isinstance(rows, list):
        raise ValueError("lockfile skills must be a list")
    providers: dict[tuple[str, str], str] = {}
    requires: dict[str, list[tuple[str, str]]] = {}
    for row in rows:
        if not isinstance(row, Mapping) or not isinstance(row.get("name"), str):
            raise ValueError("lockfile skill rows need a name")
        name = row["name"]
        if name in requires:
            raise ValueError(f"duplicate skill in lockfile: {name}")
        requires[name] = []
        for provided in row.get("provides") or []:
            if isinstance(provided, Mapping):
                key = (str(provided.get("kind")), str(provided.get("name")))
                providers[key] = name
        for needed in row.get("requires") or []:
            if isinstance(needed, Mapping):
                requires[name].append((str(needed.get("kind")), str(needed.get("name"))))

    dependencies: dict[str, set[str]] = {name: set() for name in requires}
    fan_in: dict[str, int] = {}
    unresolved: set[str] = set()
    for name, needs in requires.items():
        for key in needs:
            provider = providers.get(key)
            if provider is None:
                unresolved.add(f"{name} requires {key[0]}:{key[1]}")
            elif provider != name:
                dependencies[name].add(provider)
                fan_in[provider] = fan_in.get(provider, 0) + 1

    depth: dict[str, int] = {}
    cycle_members: set[str] = set()

    def depth_of(name: str, trail: tuple[str, ...]) -> int:
        if name in depth:
            return depth[name]
        if name in trail:
            cycle_members.update(trail[trail.index(name):])
            return 0
        deps = dependencies[name]
        value = 0 if not deps else 1 + max(depth_of(dep, (*trail, name)) for dep in deps)
        if name not in cycle_members:
            depth[name] = value
        return value

    for name in requires:
        depth_of(name, ())
    for member in cycle_members:
        depth.setdefault(member, 0)
    return LockDepthReport(
        skills=len(requires),
        depth_by_skill=dict(sorted(depth.items())),
        fan_in=dict(sorted(fan_in.items())),
        unresolved=tuple(sorted(unresolved)),
        cycle_members=tuple(sorted(cycle_members)),
    )
