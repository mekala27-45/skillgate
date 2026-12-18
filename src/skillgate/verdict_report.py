"""Scan verdict report across a set of attestations.

One attestation binds one scan verdict. A registry of packs needs the
fleet view: how many packs pass, warn, or fail, which skills carry a
failing verdict, and whether severity concentrates in a few packs or
spreads across all of them. This report folds attestation dicts into
status counts, severity totals, and the named packs that need action.

Verdicts are read in the closed shape provenance writes. A malformed
verdict is counted apart instead of guessed into a status, because a
guessed pass is the failure this report exists to prevent.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

STATUSES = ("pass", "warn", "fail")


@dataclass(frozen=True)
class VerdictReport:
    """Fleet scan verdict shape over attested packs."""

    total: int
    by_status: dict[str, int] = field(default_factory=dict)
    severity_totals: dict[str, int] = field(default_factory=dict)
    failing: tuple[str, ...] = ()
    warning: tuple[str, ...] = ()
    malformed: tuple[str, ...] = ()

    @property
    def pass_rate(self) -> float | None:
        graded = sum(self.by_status.get(status, 0) for status in STATUSES)
        return self.by_status.get("pass", 0) / graded if graded else None

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "by_status": self.by_status,
            "severity_totals": self.severity_totals,
            "pass_rate": self.pass_rate,
            "failing": list(self.failing),
            "warning": list(self.warning),
            "malformed": list(self.malformed),
        }

    def to_markdown(self) -> str:
        rate = self.pass_rate
        rate_text = "n/a" if rate is None else f"{rate:.1%}"
        lines = [
            "## Scan verdict report",
            "",
            f"Packs: {self.total}. Pass rate: {rate_text}. "
            f"Failing: {len(self.failing)}. Warning: {len(self.warning)}. "
            f"Malformed verdicts: {len(self.malformed)}.",
        ]
        for name in self.failing:
            lines.append(f"- failing: {name}")
        return "\n".join(lines) + "\n"


def verdict_report(attestations: Iterable[Mapping[str, Any]]) -> VerdictReport:
    """Fold attestation verdicts into fleet counts and named packs."""
    by_status: dict[str, int] = {status: 0 for status in STATUSES}
    severity_totals: dict[str, int] = {}
    failing: list[str] = []
    warning: list[str] = []
    malformed: list[str] = []
    total = 0
    for attestation in attestations:
        if not isinstance(attestation, Mapping):
            raise ValueError("attestations must be mappings")
        total += 1
        name = attestation.get("skill_name")
        label = name if isinstance(name, str) and name.strip() else f"pack-{total}"
        verdict = attestation.get("scan_verdict")
        if isinstance(verdict, str):
            verdict = {"status": verdict}
        if not isinstance(verdict, Mapping) or verdict.get("status") not in STATUSES:
            malformed.append(label)
            continue
        status = str(verdict["status"])
        by_status[status] += 1
        if status == "fail":
            failing.append(label)
        elif status == "warn":
            warning.append(label)
        counts = verdict.get("severity_counts")
        if isinstance(counts, Mapping):
            for severity, count in counts.items():
                if isinstance(count, int) and not isinstance(count, bool):
                    key = str(severity)
                    severity_totals[key] = severity_totals.get(key, 0) + count
    return VerdictReport(
        total=total,
        by_status=by_status,
        severity_totals=dict(sorted(severity_totals.items())),
        failing=tuple(sorted(failing)),
        warning=tuple(sorted(warning)),
        malformed=tuple(sorted(malformed)),
    )
