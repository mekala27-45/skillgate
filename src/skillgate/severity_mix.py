"""Severity mix report over scan findings.

A pack can pass with warnings until warnings become the normal
state and the next real finding hides in the pile. Severity mix
folds findings across packs into counts per severity and rule, the
packs carrying critical findings, and the warning load per pack, so
triage starts where severity concentrates.

Findings are read as recorded. A rule that never fires and a rule
that was never enabled look the same here.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class SeverityMixReport:
    """Finding severity shape across packs."""

    findings: int
    by_severity: dict[str, int] = field(default_factory=dict)
    by_rule: dict[str, int] = field(default_factory=dict)
    critical_packs: tuple[str, ...] = ()
    unknown_severities: tuple[str, ...] = ()

    @property
    def blocking_share(self) -> float | None:
        if not self.findings:
            return None
        blocking = self.by_severity.get("critical", 0) + self.by_severity.get("high", 0)
        return blocking / self.findings

    def to_dict(self) -> dict:
        return {
            "findings": self.findings,
            "by_severity": self.by_severity,
            "by_rule": self.by_rule,
            "critical_packs": list(self.critical_packs),
            "blocking_share": self.blocking_share,
            "unknown_severities": list(self.unknown_severities),
        }

    def to_markdown(self) -> str:
        return (
            "## Severity mix\n\n"
            f"Findings: {self.findings}. Critical packs: "
            f"{len(self.critical_packs)}. Rules firing: {len(self.by_rule)}.\n"
        )


def severity_mix_report(
    findings: Iterable[Mapping[str, Any]],
) -> SeverityMixReport:
    """Fold scan findings into severity and rule counts."""
    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    critical: set[str] = set()
    unknown: set[str] = set()
    total = 0
    for finding in findings:
        if not isinstance(finding, Mapping):
            raise ValueError("findings must be mappings")
        total += 1
        severity = finding.get("severity")
        label = severity.strip().lower() if isinstance(severity, str) else ""
        if label in SEVERITIES:
            by_severity[label] = by_severity.get(label, 0) + 1
            if label == "critical":
                pack = finding.get("pack", finding.get("name"))
                critical.add(str(pack) if pack is not None else "unknown")
        elif label:
            unknown.add(label)
        rule = finding.get("rule", finding.get("rule_id"))
        if isinstance(rule, str) and rule.strip():
            by_rule[rule.strip()] = by_rule.get(rule.strip(), 0) + 1
    return SeverityMixReport(
        findings=total,
        by_severity=dict(sorted(by_severity.items())),
        by_rule=dict(sorted(by_rule.items())),
        critical_packs=tuple(sorted(critical)),
        unknown_severities=tuple(sorted(unknown)),
    )
