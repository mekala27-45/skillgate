from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from .manifest import canonical_digest
from .models import Skill
from .parser import discover_skills, load_skill
from .prerequisites import _permission_name, normalize_name, parse_typed
from .scoring import classify_tool

LOCK_NAME = "skillgate-lock.json"
LOCK_SCHEMA_VERSION = 1

_VERSION_PATTERN = re.compile(
    r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?$"
)
_COMPARATOR_PATTERN = re.compile(r"^(>=|<=|==|!=|>|<|=|\^|~)?(.+)$")


@dataclass(frozen=True, order=True)
class Version:
    """A semantic version with missing minor or patch parts read as zero."""

    major: int
    minor: int
    patch: int
    release_rank: int  # 1 for a release, 0 for a prerelease of the same core
    prerelease: tuple[tuple[int, int, str], ...] = ()

    @property
    def text(self) -> str:
        core = f"{self.major}.{self.minor}.{self.patch}"
        if self.release_rank:
            return core
        labels = [
            str(number) if kind == 0 else label
            for kind, number, label in self.prerelease
        ]
        return f"{core}-{'.'.join(labels)}"


def parse_version(value: str) -> Version:
    """Parse a version such as 1, 1.2, v1.2.3, or 1.2.3-beta.1.

    Build metadata after a plus sign is accepted and dropped, matching
    semantic versioning precedence rules.
    """
    match = _VERSION_PATTERN.match(value.strip())
    if match is None:
        raise ValueError(f"invalid version: {value!r}")
    major, minor, patch, prerelease = match.groups()
    labels: tuple[tuple[int, int, str], ...] = ()
    if prerelease:
        labels = tuple(
            (0, int(part), "") if part.isdigit() else (1, 0, part)
            for part in prerelease.split(".")
        )
    return Version(
        int(major),
        int(minor or 0),
        int(patch or 0),
        0 if prerelease else 1,
        labels,
    )


@dataclass(frozen=True)
class Constraint:
    """Space separated comparators that must all hold, such as >=1.0.0 <2.0.0.

    Commas are not part of the grammar because frontmatter inline lists
    already split on commas. Supported forms are exact versions, the
    comparators >=, <=, >, <, ==, and !=, caret ranges, tilde ranges,
    wildcards such as 1.x and 1.2.x, and a bare star for any version.
    """

    text: str
    checks: tuple[tuple[str, Version], ...] = ()

    @property
    def is_any(self) -> bool:
        return not self.checks

    def allows(self, version: Version | None) -> bool:
        if self.is_any:
            return True
        if version is None:
            return False
        for operator, bound in self.checks:
            if operator == ">=" and not version >= bound:
                return False
            if operator == "<=" and not version <= bound:
                return False
            if operator == ">" and not version > bound:
                return False
            if operator == "<" and not version < bound:
                return False
            if operator == "==" and version != bound:
                return False
            if operator == "!=" and version == bound:
                return False
        return True


def parse_constraint(value: str) -> Constraint:
    text = " ".join(value.strip().split())
    if text in {"", "*"}:
        return Constraint("*")
    checks: list[tuple[str, Version]] = []
    for token in text.split(" "):
        if token == "*":
            continue
        match = _COMPARATOR_PATTERN.match(token)
        if match is None:  # pragma: no cover - the pattern matches any token
            raise ValueError(f"invalid constraint: {value!r}")
        operator, raw = match.groups()
        operator = operator or "=="
        if raw.endswith((".x", ".X", ".*")):
            if operator != "==":
                raise ValueError(f"wildcard takes no comparator: {token!r}")
            parts = raw[:-2].split(".")
            if len(parts) == 1 and parts[0].isdigit():
                low = Version(int(parts[0]), 0, 0, 1)
                high = Version(int(parts[0]) + 1, 0, 0, 1)
            elif len(parts) == 2 and all(part.isdigit() for part in parts):
                low = Version(int(parts[0]), int(parts[1]), 0, 1)
                high = Version(int(parts[0]), int(parts[1]) + 1, 0, 1)
            else:
                raise ValueError(f"invalid wildcard constraint: {token!r}")
            checks.extend(((">=", low), ("<", high)))
            continue
        bound = parse_version(raw)
        if operator == "=":
            operator = "=="
        if operator == "^":
            if bound.major > 0:
                high = Version(bound.major + 1, 0, 0, 1)
            elif bound.minor > 0:
                high = Version(0, bound.minor + 1, 0, 1)
            else:
                high = Version(0, 0, bound.patch + 1, 1)
            checks.extend(((">=", bound), ("<", high)))
        elif operator == "~":
            high = Version(bound.major, bound.minor + 1, 0, 1)
            checks.extend(((">=", bound), ("<", high)))
        else:
            checks.append((operator, bound))
    return Constraint(text, tuple(checks))


@dataclass(frozen=True)
class _Entry:
    kind: str
    name: str
    raw: str

    @property
    def key(self) -> tuple[str, str]:
        return (self.kind, self.name)


def _split_entry(raw: str, default_kind: str) -> tuple[_Entry, str | None]:
    text = raw.strip().strip("'\"")
    head, separator, tail = text.rpartition("@")
    if not separator:
        head, tail = text, None
    kind, name = parse_typed(head, default_kind)
    if kind == "permission":
        name = _permission_name(name)
    if not name:
        raise ValueError(f"empty capability name in entry: {raw!r}")
    return _Entry(kind, name, raw), (tail.strip() if tail is not None else None)


def _skill_version(skill: Skill, problems: list[dict]) -> Version | None:
    raw = skill.metadata.get("version")
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        return None
    if not isinstance(raw, str):
        problems.append(
            {
                "type": "invalid-version",
                "skill": skill.name,
                "entry": "version",
                "message": f"{skill.name} declares a non text version",
            }
        )
        return None
    try:
        return parse_version(raw)
    except ValueError:
        problems.append(
            {
                "type": "invalid-version",
                "skill": skill.name,
                "entry": raw,
                "message": f"{skill.name} declares invalid version {raw}",
            }
        )
        return None


def _own_tool_satisfies(skill: Skill, kind: str, name: str) -> bool:
    for tool in skill.allowed_tools:
        tool_class = classify_tool(tool)
        if tool_class == "wildcard":
            return True
        if kind == "tool" and normalize_name(tool) == name:
            return True
        if kind == "permission" and tool_class == name:
            return True
    return False


def _cycles(edges: dict[int, set[int]], names: list[str]) -> list[list[str]]:
    """Report one concrete cycle per strongly connected component.

    Tarjan traversal visits nodes and neighbors in sorted order, so the
    same pack always reports the same cycles in the same order.
    """
    index_of: dict[int, int] = {}
    lowlink: dict[int, int] = {}
    on_stack: set[int] = set()
    stack: list[int] = []
    components: list[list[int]] = []
    counter = 0

    def visit(node: int) -> None:
        nonlocal counter
        index_of[node] = lowlink[node] = counter
        counter += 1
        stack.append(node)
        on_stack.add(node)
        for neighbor in sorted(edges.get(node, ())):
            if neighbor not in index_of:
                visit(neighbor)
                lowlink[node] = min(lowlink[node], lowlink[neighbor])
            elif neighbor in on_stack:
                lowlink[node] = min(lowlink[node], index_of[neighbor])
        if lowlink[node] == index_of[node]:
            component = []
            while True:
                member = stack.pop()
                on_stack.discard(member)
                component.append(member)
                if member == node:
                    break
            components.append(sorted(component))

    for node in sorted(edges):
        if node not in index_of:
            visit(node)

    cycles: list[list[str]] = []
    for component in components:
        members = set(component)
        if len(component) == 1:
            node = component[0]
            if node in edges.get(node, set()):
                cycles.append([names[node], names[node]])
            continue
        start = component[0]
        path = _cycle_path(edges, members, start)
        if path:
            cycles.append([names[node] for node in path])
    return sorted(cycles)


def _cycle_path(
    edges: dict[int, set[int]], members: set[int], start: int
) -> list[int]:
    path = [start]
    seen = {start}

    def walk(node: int) -> bool:
        for neighbor in sorted(edges.get(node, ()) & members):
            if neighbor == start and len(path) > 1:
                path.append(start)
                return True
            if neighbor not in seen:
                seen.add(neighbor)
                path.append(neighbor)
                if walk(neighbor):
                    return True
                path.pop()
                seen.discard(neighbor)
        return False

    return path if walk(start) else []


def _install_order(
    edges: dict[int, set[int]], names: list[str], paths: list[str]
) -> list[str]:
    """Providers before consumers, lexicographic among ready skills."""
    remaining = {node: set(providers) for node, providers in edges.items()}
    order: list[str] = []
    placed: set[int] = set()
    while len(placed) < len(edges):
        ready = [
            node
            for node in sorted(edges, key=lambda item: (names[item], paths[item]))
            if node not in placed and remaining[node] <= placed
        ]
        if not ready:
            return []
        node = ready[0]
        placed.add(node)
        order.append(names[node])
    return order


def build_lock(skills: list[Skill]) -> dict:
    """Resolve provides and requires across a pack into a lock payload.

    One provider is pinned per capability for the whole pack, the way a
    dependency lockfile pins one version per package. The pinned provider
    is the highest provided version that satisfies every consumer
    constraint on that capability, with skill name and path breaking
    ties. A capability whose consumers cannot share one provider is a
    version conflict. A capability nobody provides is unresolved, unless
    the consumer already satisfies a tool or permission requirement with
    its own allowed tools or declared provides.

    A provides entry may carry its own version, as in
    input:raw-table@1.2.0. Without one it inherits the skill version.
    A requires entry may carry a constraint, as in
    input:raw-table@>=1.0.0 <2.0.0. Without one any version satisfies it,
    including an unversioned provider. A versioned constraint never
    matches an unversioned provider.

    The payload carries no timestamps and every list is sorted, so the
    same pack always renders the same bytes and the same lock digest,
    whatever order the skills were discovered in.
    """
    ordered = sorted(skills, key=lambda skill: (skill.name, skill.relative_path))
    problems: list[dict] = []

    by_name: dict[str, list[Skill]] = {}
    for skill in ordered:
        by_name.setdefault(skill.name, []).append(skill)
    versions = {id(skill): _skill_version(skill, problems) for skill in ordered}
    for name in sorted(by_name):
        group = by_name[name]
        if len(group) > 1:
            declared = sorted(
                {
                    versions[id(skill)].text if versions[id(skill)] else "unversioned"
                    for skill in group
                }
            )
            problems.append(
                {
                    "type": "duplicate-skill",
                    "skill": name,
                    "entry": name,
                    "message": (
                        f"skill {name} appears {len(group)} times "
                        f"with versions {', '.join(declared)}"
                    ),
                    "paths": sorted(skill.relative_path for skill in group),
                }
            )

    # Per skill declared provides and requires, keyed by capability.
    provides_of: list[dict[tuple[str, str], Version | None]] = []
    requires_of: list[dict[tuple[str, str], list[Constraint]]] = []
    providers: dict[tuple[str, str], list[tuple[int, Version | None]]] = {}
    for index, skill in enumerate(ordered):
        provides: dict[tuple[str, str], Version | None] = {}
        for raw in skill.provides:
            try:
                entry, tail = _split_entry(raw, "input")
                version = parse_version(tail) if tail else versions[id(skill)]
            except ValueError as exc:
                problems.append(
                    {
                        "type": "invalid-entry",
                        "skill": skill.name,
                        "entry": raw,
                        "message": f"{skill.name} provides entry is invalid: {exc}",
                    }
                )
                continue
            if entry.key in provides and provides[entry.key] != version:
                problems.append(
                    {
                        "type": "duplicate-provide",
                        "skill": skill.name,
                        "entry": raw,
                        "message": (
                            f"{skill.name} provides {entry.kind}:{entry.name} "
                            "at more than one version"
                        ),
                    }
                )
                continue
            provides[entry.key] = version
        provides_of.append(provides)
        for key, version in provides.items():
            providers.setdefault(key, []).append((index, version))

        requires: dict[tuple[str, str], list[Constraint]] = {}
        groups = (
            ("input", skill.required_inputs),
            ("tool", skill.required_tools),
            ("permission", skill.required_permissions),
        )
        for default_kind, values in groups:
            for raw in values:
                try:
                    entry, tail = _split_entry(raw, default_kind)
                    constraint = parse_constraint(tail) if tail else parse_constraint("*")
                except ValueError as exc:
                    problems.append(
                        {
                            "type": "invalid-entry",
                            "skill": skill.name,
                            "entry": raw,
                            "message": f"{skill.name} requires entry is invalid: {exc}",
                        }
                    )
                    continue
                bucket = requires.setdefault(entry.key, [])
                if constraint.text not in {item.text for item in bucket}:
                    bucket.append(constraint)
        requires_of.append(requires)

    # Requirements a skill meets on its own need no pin and no edge.
    pending: dict[tuple[str, str], list[tuple[int, list[Constraint]]]] = {}
    for index, skill in enumerate(ordered):
        for key, constraints in requires_of[index].items():
            kind, name = key
            if kind in {"tool", "permission"} and (
                _own_tool_satisfies(skill, kind, name) or key in provides_of[index]
            ):
                continue
            pending.setdefault(key, []).append((index, constraints))

    resolutions: list[dict] = []
    unresolved: list[dict] = []
    edges: dict[int, set[int]] = {index: set() for index in range(len(ordered))}
    for key in sorted(pending):
        kind, name = key
        consumers = sorted(pending[key], key=lambda item: ordered[item[0]].name)
        candidates = providers.get(key, [])
        if not candidates:
            for index, constraints in consumers:
                unresolved.append(
                    {
                        "skill": ordered[index].name,
                        "kind": kind,
                        "name": name,
                        "constraint": " ".join(item.text for item in constraints),
                        "reason": "no-provider",
                    }
                )
            continue
        satisfying = [
            (index, version)
            for index, version in candidates
            if all(
                constraint.allows(version)
                for _, constraints in consumers
                for constraint in constraints
            )
        ]
        if not satisfying:
            problems.append(
                {
                    "type": "version-conflict",
                    "kind": kind,
                    "name": name,
                    "message": (
                        f"no single provider of {kind}:{name} satisfies "
                        "every consumer constraint"
                    ),
                    "constraints": [
                        {
                            "skill": ordered[index].name,
                            "constraint": " ".join(item.text for item in constraints),
                        }
                        for index, constraints in consumers
                    ],
                    "available": [
                        {
                            "provider": ordered[index].name,
                            "version": version.text if version else None,
                        }
                        for index, version in sorted(
                            candidates,
                            key=lambda item: (
                                ordered[item[0]].name,
                                item[1].text if item[1] else "",
                            ),
                        )
                    ],
                }
            )
            continue
        # Highest version wins; name and path order breaks exact ties
        # because max keeps the first of equals after the ascending sort.
        chosen_index, chosen_version = max(
            sorted(
                satisfying,
                key=lambda item: (ordered[item[0]].name, ordered[item[0]].relative_path),
            ),
            key=lambda item: item[1] or Version(0, 0, 0, 0),
        )
        served: list[str] = []
        for index, constraints in consumers:
            if index == chosen_index and kind == "input":
                unresolved.append(
                    {
                        "skill": ordered[index].name,
                        "kind": kind,
                        "name": name,
                        "constraint": " ".join(item.text for item in constraints),
                        "reason": "self-provided-input",
                    }
                )
                edges[index].add(index)
                continue
            served.append(ordered[index].name)
            if index != chosen_index:
                edges[index].add(chosen_index)
        if served:
            resolutions.append(
                {
                    "kind": kind,
                    "name": name,
                    "provider": ordered[chosen_index].name,
                    "provider_path": ordered[chosen_index].relative_path,
                    "version": chosen_version.text if chosen_version else None,
                    "consumers": sorted(served),
                }
            )

    names = [skill.name for skill in ordered]
    paths = [skill.relative_path for skill in ordered]
    cycles = _cycles(edges, names)
    install_order = [] if cycles else _install_order(edges, names, paths)

    problems.sort(
        key=lambda item: (
            item.get("type", ""),
            item.get("kind", ""),
            item.get("name", item.get("skill", "")),
            item.get("entry", ""),
        )
    )
    unresolved.sort(key=lambda item: (item["skill"], item["kind"], item["name"]))
    resolutions.sort(key=lambda item: (item["kind"], item["name"]))

    payload: dict = {
        "schema_version": LOCK_SCHEMA_VERSION,
        "kind": "skillgate-lock",
        "skills": [
            {
                "name": skill.name,
                "path": skill.relative_path,
                "version": (
                    versions[id(skill)].text if versions[id(skill)] else None
                ),
                "content_sha256": skill.content_sha256,
                "provides": [
                    {
                        "kind": kind,
                        "name": name,
                        "version": version.text if version else None,
                    }
                    for (kind, name), version in sorted(provides_of[index].items())
                ],
                "requires": [
                    {
                        "kind": kind,
                        "name": name,
                        "constraint": " ".join(item.text for item in constraints),
                    }
                    for (kind, name), constraints in sorted(requires_of[index].items())
                ],
            }
            for index, skill in enumerate(ordered)
        ],
        "resolutions": resolutions,
        "unresolved": unresolved,
        "conflicts": problems,
        "cycles": cycles,
        "install_order": install_order,
        "ok": not (problems or unresolved or cycles),
    }
    payload["lock_digest"] = canonical_digest(payload)
    return payload


def build_lock_for_target(target: Path) -> dict:
    paths = discover_skills(target)
    if not paths:
        raise ValueError(f"no SKILL.md files found under {target}")
    root = target.resolve() if target.is_dir() else target.resolve().parent.parent
    return build_lock([load_skill(path, root) for path in paths])


def render_lock_json(payload: dict) -> str:
    """Render lock JSON with sorted keys and a trailing newline."""
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def render_lock_text(payload: dict) -> str:
    lines = [
        f"lock {'ok' if payload['ok'] else 'blocked'}: "
        f"{len(payload['skills'])} skills, "
        f"{len(payload['resolutions'])} pinned capabilities, "
        f"{len(payload['unresolved'])} unresolved, "
        f"{len(payload['conflicts'])} conflicts, "
        f"{len(payload['cycles'])} cycles",
        f"lock_digest {payload['lock_digest']}",
    ]
    if payload["install_order"]:
        lines.append(f"install order: {' -> '.join(payload['install_order'])}")
    for item in payload["resolutions"]:
        version = item["version"] or "unversioned"
        lines.append(
            f"pin {item['kind']}:{item['name']}@{version} "
            f"from {item['provider']} for {', '.join(item['consumers'])}"
        )
    for item in payload["unresolved"]:
        lines.append(
            f"unresolved {item['skill']} needs {item['kind']}:{item['name']} "
            f"({item['constraint']}, {item['reason']})"
        )
    for item in payload["conflicts"]:
        lines.append(f"conflict {item['type']}: {item['message']}")
    for cycle in payload["cycles"]:
        lines.append(f"cycle: {' -> '.join(cycle)}")
    return "\n".join(lines) + "\n"


def default_lock_path(target: Path) -> Path:
    base = target if target.is_dir() else target.parent
    return base / LOCK_NAME


def write_lock_json(destination: Path, payload: dict) -> Path:
    if destination.is_symlink():
        raise ValueError(f"refusing to write through a symlinked lockfile: {destination}")
    if not destination.parent.is_dir():
        raise ValueError(f"lockfile folder does not exist: {destination.parent}")
    destination.write_text(render_lock_json(payload), encoding="utf-8")
    return destination
