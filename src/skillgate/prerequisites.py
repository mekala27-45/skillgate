from __future__ import annotations

import re
from dataclasses import dataclass, field

from .models import Finding, Severity, Skill
from .scoring import classify_tool, execution_readiness

KIND_ALIASES = {
    "input": "input",
    "inputs": "input",
    "data": "input",
    "file": "input",
    "output": "input",
    "outputs": "input",
    "capability": "input",
    "tool": "tool",
    "tools": "tool",
    "permission": "permission",
    "permissions": "permission",
    "scope": "permission",
}
PERMISSION_ALIASES = {
    "read-only": "read",
    "readonly": "read",
    "filesystem-read": "read",
    "file-read": "read",
    "filesystem-write": "write",
    "file-write": "write",
    "write-files": "write",
    "shell": "execute",
    "exec": "execute",
    "execution": "execute",
    "command": "execute",
    "web": "network",
    "internet": "network",
    "http": "network",
    "administrator": "admin",
}
RULE_IDS = {"input": "SG122", "tool": "SG123", "permission": "SG124"}
STRONG_PERMISSIONS = {"write", "execute", "network", "admin"}


def normalize_name(value: str) -> str:
    text = value.strip().strip("'\"").lower()
    text = re.split(r"[\s(]", text, maxsplit=1)[0]
    text = text.replace("_", "-")
    text = re.sub(r"-+", "-", text).strip("-")
    return text


def parse_typed(value: str, default_kind: str = "input") -> tuple[str, str]:
    text = value.strip()
    if ":" in text:
        prefix, rest = text.split(":", 1)
        kind = KIND_ALIASES.get(normalize_name(prefix))
        if kind is not None and rest.strip():
            return kind, normalize_name(rest)
    return default_kind, normalize_name(text)


def _permission_name(value: str) -> str:
    name = normalize_name(value)
    return PERMISSION_ALIASES.get(name, name)


@dataclass(frozen=True)
class UnmetPrerequisite:
    skill: str
    path: str
    kind: str
    name: str
    severity: Severity
    reason: str
    providers: tuple[str, ...] = ()
    blocked_by: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "skill": self.skill,
            "path": self.path,
            "kind": self.kind,
            "name": self.name,
            "severity": self.severity.label,
            "reason": self.reason,
            "providers": list(self.providers),
            "blocked_by": list(self.blocked_by),
        }


@dataclass
class PrerequisiteResult:
    unmet_by_path: dict[str, list[UnmetPrerequisite]] = field(default_factory=dict)
    readiness_by_path: dict[str, int] = field(default_factory=dict)

    def findings_for(self, path: str) -> list[Finding]:
        findings: list[Finding] = []
        for item in self.unmet_by_path.get(path, []):
            detail = f"{item.kind}:{item.name} reason={item.reason}"
            if item.providers:
                detail += f" providers={','.join(item.providers)}"
            if item.blocked_by:
                detail += f" blocked_by={','.join(item.blocked_by)}"
            findings.append(
                Finding(
                    RULE_IDS[item.kind],
                    item.severity,
                    "prerequisite",
                    f"Unmet {item.kind} prerequisite: {item.name}",
                    item.path,
                    1,
                    detail,
                    _remediation(item),
                )
            )
        return findings


def _remediation(item: UnmetPrerequisite) -> str:
    if item.reason == "provider-after-consumer":
        return "Move a providing skill earlier in the pack or declare the input as external."
    if item.reason == "provider-blocked":
        return "Fix the blocking prerequisite on the providing skill first."
    if item.reason == "self-provided-input":
        return "A skill cannot consume an input it only produces. Add an earlier provider."
    if item.kind == "input":
        return "Add an earlier skill that provides this input or supply it before the pack runs."
    if item.kind == "tool":
        return "Allow the tool, provide it in the pack, or remove the requirement."
    return "Grant the narrow permission through an allowed tool or remove the requirement."


def _declared(skill: Skill) -> tuple[set[tuple[str, str]], list[tuple[str, str]]]:
    provides: set[tuple[str, str]] = set()
    for raw in skill.provides:
        kind, name = parse_typed(raw, "input")
        if name:
            provides.add((kind, name))
            if kind == "tool":
                provides.add(("permission", classify_tool(name.replace("-", ""))))
    requirements: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    groups = (
        ("input", skill.required_inputs),
        ("tool", skill.required_tools),
        ("permission", skill.required_permissions),
    )
    for default_kind, values in groups:
        for raw in values:
            kind, name = parse_typed(raw, default_kind)
            if kind == "permission":
                name = _permission_name(name)
            if name and (kind, name) not in seen:
                seen.add((kind, name))
                requirements.append((kind, name))
    return provides, requirements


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


def _severity(kind: str, name: str, reason: str) -> Severity:
    if reason == "provider-blocked":
        return Severity.MEDIUM
    if kind == "tool":
        return Severity.HIGH
    if kind == "permission":
        return Severity.HIGH if name in STRONG_PERMISSIONS else Severity.MEDIUM
    return Severity.MEDIUM


def analyze_prerequisites(skills: list[Skill]) -> PrerequisiteResult:
    """Check declared prerequisites against pack order and declared provides.

    Pack order is discovery order. An input is satisfied only by an earlier
    skill that provides it and is not blocked by a high severity unmet tool
    or permission. A tool or permission is satisfied by the skill own
    allowed tools, by its own declared provides, or by an earlier unblocked
    provider. Skills with no prerequisite declarations stay clean, so packs
    written before this check keep the same findings and readiness.
    """
    declared = [_declared(skill) for skill in skills]
    providers: dict[tuple[str, str], list[int]] = {}
    for index, (provides, _) in enumerate(declared):
        for item in provides:
            providers.setdefault(item, []).append(index)

    result = PrerequisiteResult()
    blocked: list[bool] = []
    for index, skill in enumerate(skills):
        provides, requirements = declared[index]
        unmet: list[UnmetPrerequisite] = []
        for kind, name in requirements:
            if kind in {"tool", "permission"} and _own_tool_satisfies(skill, kind, name):
                continue
            if kind in {"tool", "permission"} and (kind, name) in provides:
                continue
            earlier = [pos for pos in providers.get((kind, name), []) if pos < index]
            ready = [pos for pos in earlier if not blocked[pos]]
            if ready:
                continue
            later = [pos for pos in providers.get((kind, name), []) if pos > index]
            if earlier:
                reason = "provider-blocked"
                names = tuple(skills[pos].name for pos in earlier)
                blocked_by = names
            elif kind == "input" and (kind, name) in provides:
                reason = "self-provided-input"
                names = (skill.name,)
                blocked_by = ()
            elif later:
                reason = "provider-after-consumer"
                names = tuple(skills[pos].name for pos in later)
                blocked_by = ()
            else:
                reason = "no-provider"
                names = ()
                blocked_by = ()
            unmet.append(
                UnmetPrerequisite(
                    skill=skill.name,
                    path=skill.relative_path,
                    kind=kind,
                    name=name,
                    severity=_severity(kind, name, reason),
                    reason=reason,
                    providers=names,
                    blocked_by=blocked_by,
                )
            )
        result.unmet_by_path[skill.relative_path] = unmet
        result.readiness_by_path[skill.relative_path] = execution_readiness(
            [item.severity for item in unmet]
        )
        blocked.append(
            any(item.severity >= Severity.HIGH for item in unmet)
        )
    return result
