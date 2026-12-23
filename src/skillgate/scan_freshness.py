"""Scan freshness report over pack scan timestamps.

Attestation age dates the verdict. Scan freshness dates the last
look, including scans that blocked. A pack scanned yesterday and
blocked is fresher evidence than a pack passed last year. This
report buckets last scan age by verdict and names packs never
scanned in the supplied set.

Never scanned means absent from the supplied records. A scan log
with gaps reads as unscanned packs.
"""

from __future__ import annotations

import math
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

SECONDS_PER_DAY = 86_400.0


@dataclass(frozen=True)
class ScanFreshnessReport:
    """Last scan age shape across packs."""

    packs: int
    unscanned: tuple[str, ...] = ()
    stale: tuple[str, ...] = ()
    by_verdict: dict[str, int] = field(default_factory=dict)
    window_days: float = 30.0

    @property
    def stale_share(self) -> float | None:
        scanned = self.packs - len(self.unscanned)
        if not scanned:
            return None
        return len(self.stale) / scanned

    def to_dict(self) -> dict:
        return {
            "packs": self.packs,
            "unscanned": list(self.unscanned),
            "stale": list(self.stale),
            "stale_share": self.stale_share,
            "by_verdict": self.by_verdict,
            "window_days": self.window_days,
        }

    def to_markdown(self) -> str:
        return (
            "## Scan freshness\n\n"
            f"Packs: {self.packs}. Unscanned: {len(self.unscanned)}. "
            f"Stale past {self.window_days:g} days: {len(self.stale)}.\n"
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


def scan_freshness_report(
    packs: Iterable[Mapping[str, Any]],
    *,
    now: float | None = None,
    window_days: float = 30.0,
) -> ScanFreshnessReport:
    """Fold last scan timestamps into freshness measures."""
    if window_days <= 0:
        raise ValueError("window_days must be positive")
    moment = time.time() if now is None else float(now)
    unscanned: list[str] = []
    stale: list[str] = []
    by_verdict: dict[str, int] = {}
    total = 0
    for pack in packs:
        if not isinstance(pack, Mapping):
            raise ValueError("packs must be mappings")
        name = pack.get("pack", pack.get("name"))
        if not isinstance(name, str) or not name.strip():
            raise ValueError("packs need a name")
        total += 1
        verdict = pack.get("verdict", pack.get("status"))
        if isinstance(verdict, str) and verdict.strip():
            label = verdict.strip().lower()
            by_verdict[label] = by_verdict.get(label, 0) + 1
        stamp = _epoch(pack.get("scanned_at", pack.get("last_scan_at")))
        if stamp is None:
            unscanned.append(name)
            continue
        age_days = max((moment - stamp) / SECONDS_PER_DAY, 0.0)
        if age_days > window_days:
            stale.append(name)
    return ScanFreshnessReport(
        packs=total,
        unscanned=tuple(sorted(unscanned)),
        stale=tuple(sorted(stale)),
        by_verdict=dict(sorted(by_verdict.items())),
        window_days=float(window_days),
    )
