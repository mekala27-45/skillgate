"""Attestation age report over scan attestations.

An attestation binds a verdict to content at a moment. Content that
has not changed since still ages against new scanner rules, so an
old pass is weaker evidence than a fresh one. This report buckets
attestations by age, names packs past a freshness window, and counts
undated attestations apart.

Age never overrides a verdict here. It ranks which packs to rescan
first.
"""

from __future__ import annotations

import math
import statistics
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

SECONDS_PER_DAY = 86_400.0


@dataclass(frozen=True)
class AttestationAgeReport:
    """Attestation age shape against a freshness window."""

    attestations: int
    undated: int
    stale_packs: tuple[str, ...] = ()
    median_age_days: float | None = None
    oldest: tuple[tuple[str, float], ...] = field(default_factory=tuple)
    window_days: float = 30.0

    @property
    def stale_share(self) -> float | None:
        dated = self.attestations - self.undated
        if not dated:
            return None
        return len(self.stale_packs) / dated

    def to_dict(self) -> dict:
        return {
            "attestations": self.attestations,
            "undated": self.undated,
            "stale_packs": list(self.stale_packs),
            "stale_share": self.stale_share,
            "median_age_days": self.median_age_days,
            "oldest": [list(pair) for pair in self.oldest],
            "window_days": self.window_days,
        }

    def to_markdown(self) -> str:
        return (
            "## Attestation age\n\n"
            f"Attestations: {self.attestations}. Undated: {self.undated}. "
            f"Stale past {self.window_days:g} days: {len(self.stale_packs)}.\n"
        )


def _epoch(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float):
        number = float(value)
        return number if math.isfinite(number) else None
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=UTC)
        return parsed.timestamp()
    return None


def attestation_age_report(
    attestations: Iterable[Mapping[str, Any]],
    *,
    now: float | None = None,
    window_days: float = 30.0,
    oldest_limit: int = 5,
) -> AttestationAgeReport:
    """Fold attestation timestamps into age and staleness measures."""
    if window_days <= 0:
        raise ValueError("window_days must be positive")
    moment = time.time() if now is None else float(now)
    ages: list[tuple[str, float]] = []
    total = 0
    undated = 0
    for attestation in attestations:
        if not isinstance(attestation, Mapping):
            raise ValueError("attestations must be mappings")
        total += 1
        stamp = _epoch(
            attestation.get("issued_at", attestation.get("created_at"))
        )
        if stamp is None:
            undated += 1
            continue
        pack = attestation.get("pack", attestation.get("name"))
        age_days = max((moment - stamp) / SECONDS_PER_DAY, 0.0)
        ages.append((str(pack) if pack is not None else "unknown", age_days))
    ages.sort(key=lambda pair: -pair[1])
    return AttestationAgeReport(
        attestations=total,
        undated=undated,
        stale_packs=tuple(sorted(name for name, age in ages if age > window_days)),
        median_age_days=statistics.median([age for _, age in ages]) if ages else None,
        oldest=tuple(ages[:oldest_limit]),
        window_days=float(window_days),
    )
