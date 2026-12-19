"""Rule coverage report over scanner findings and rule catalog.

Severity mix shows findings that fired. Coverage shows rules that
never did, which is either a clean fleet or a dead rule, and the
difference matters before trusting a pass. This report compares the
rule catalog against fired rules and names silent rules and rules
firing outside the catalog.

Silent means no findings in the supplied set. A rule enabled
yesterday is silent for a good reason the report cannot see.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class RuleCoverageReport:
    """Fired versus catalog rule shape."""

    catalog_rules: int
    fired_rules: int
    silent_rules: tuple[str, ...] = ()
    unknown_rules: tuple[str, ...] = ()
    findings_by_rule: dict[str, int] = field(default_factory=dict)

    @property
    def coverage_share(self) -> float | None:
        if not self.catalog_rules:
            return None
        return (self.catalog_rules - len(self.silent_rules)) / self.catalog_rules

    def to_dict(self) -> dict:
        return {
            "catalog_rules": self.catalog_rules,
            "fired_rules": self.fired_rules,
            "silent_rules": list(self.silent_rules),
            "unknown_rules": list(self.unknown_rules),
            "coverage_share": self.coverage_share,
            "findings_by_rule": self.findings_by_rule,
        }

    def to_markdown(self) -> str:
        return (
            "## Rule coverage\n\n"
            f"Catalog rules: {self.catalog_rules}. Fired: {self.fired_rules}. "
            f"Silent: {len(self.silent_rules)}. Unknown: "
            f"{len(self.unknown_rules)}.\n"
        )


def rule_coverage_report(
    findings: Iterable[Mapping[str, Any]],
    catalog: Iterable[str],
) -> RuleCoverageReport:
    """Compare fired rules in findings against the rule catalog."""
    catalog_rules = {rule.strip() for rule in catalog if isinstance(rule, str) and rule.strip()}
    counts: dict[str, int] = {}
    for finding in findings:
        if not isinstance(finding, Mapping):
            raise ValueError("findings must be mappings")
        rule = finding.get("rule", finding.get("rule_id"))
        if isinstance(rule, str) and rule.strip():
            label = rule.strip()
            counts[label] = counts.get(label, 0) + 1
    fired = set(counts)
    return RuleCoverageReport(
        catalog_rules=len(catalog_rules),
        fired_rules=len(fired),
        silent_rules=tuple(sorted(catalog_rules - fired)),
        unknown_rules=tuple(sorted(fired - catalog_rules)),
        findings_by_rule=dict(sorted(counts.items())),
    )
