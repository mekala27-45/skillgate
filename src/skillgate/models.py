from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import IntEnum
from pathlib import Path


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            names = ", ".join(item.name.lower() for item in cls)
            raise ValueError(f"unknown severity {value!r}; expected one of {names}") from exc

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    category: str
    message: str
    path: str
    line: int | None = None
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict:
        data = asdict(self)
        data["severity"] = self.severity.label
        return data


@dataclass
class Skill:
    path: Path
    root: Path
    name: str
    description: str
    allowed_tools: list[str]
    metadata: dict[str, object]
    body: str
    raw_text: str
    body_start_line: int
    has_frontmatter: bool
    content_sha256: str
    parse_findings: list[Finding] = field(default_factory=list)
    provides: list[str] = field(default_factory=list)
    required_inputs: list[str] = field(default_factory=list)
    required_tools: list[str] = field(default_factory=list)
    required_permissions: list[str] = field(default_factory=list)

    @property
    def relative_path(self) -> str:
        try:
            return str(self.path.relative_to(self.root))
        except ValueError:
            return str(self.path)


@dataclass
class SkillReport:
    skill: Skill
    findings: list[Finding]
    permission_risk: int
    permission_grade: str
    tool_classes: dict[str, str]
    execution_readiness: int = 100
    unmet_prerequisites: list[dict] = field(default_factory=list)

    @property
    def worst_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max(item.severity for item in self.findings)

    def to_dict(self) -> dict:
        counts = {item.label: 0 for item in Severity}
        for finding in self.findings:
            counts[finding.severity.label] += 1
        return {
            "name": self.skill.name,
            "path": self.skill.relative_path,
            "description": self.skill.description,
            "allowed_tools": self.skill.allowed_tools,
            "tool_classes": self.tool_classes,
            "permission_risk": self.permission_risk,
            "permission_grade": self.permission_grade,
            "execution_readiness": self.execution_readiness,
            "provides": self.skill.provides,
            "requires": {
                "inputs": self.skill.required_inputs,
                "tools": self.skill.required_tools,
                "permissions": self.skill.required_permissions,
            },
            "unmet_prerequisites": self.unmet_prerequisites,
            "content_sha256": self.skill.content_sha256,
            "finding_counts": counts,
            "findings": [item.to_dict() for item in self.findings],
        }
