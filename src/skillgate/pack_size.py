"""Pack size report over skill pack file inventories.

Pack size is review surface. A pack with two hundred files gets a
skim where a pack with twelve gets a read, and scanner findings
scale with what nobody read. This report folds file inventories by
pack into file counts, byte totals, largest files, and packs past a
review budget.

Sizes are bytes as supplied. Generated files count the same as
handwritten ones until someone labels them.
"""

from __future__ import annotations

import statistics
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class PackSize:
    """Inventory shape for one pack."""

    pack: str
    files: int
    bytes_total: int
    largest_file: str | None
    largest_bytes: int

    def to_dict(self) -> dict:
        return {
            "pack": self.pack,
            "files": self.files,
            "bytes_total": self.bytes_total,
            "largest_file": self.largest_file,
            "largest_bytes": self.largest_bytes,
        }


@dataclass(frozen=True)
class PackSizeReport:
    """Size shape across packs."""

    packs: tuple[PackSize, ...] = field(default_factory=tuple)
    file_budget: int = 100

    @property
    def over_budget(self) -> tuple[str, ...]:
        return tuple(pack.pack for pack in self.packs if pack.files > self.file_budget)

    @property
    def median_files(self) -> float | None:
        if not self.packs:
            return None
        return statistics.median([pack.files for pack in self.packs])

    def to_dict(self) -> dict:
        return {
            "file_budget": self.file_budget,
            "median_files": self.median_files,
            "over_budget": list(self.over_budget),
            "packs": [pack.to_dict() for pack in self.packs],
        }

    def to_markdown(self) -> str:
        return (
            "## Pack size\n\n"
            f"Packs: {len(self.packs)}. Over file budget "
            f"{self.file_budget}: {len(self.over_budget)}.\n"
        )


def pack_size_report(
    inventories: Iterable[Mapping[str, Any]],
    *,
    file_budget: int = 100,
) -> PackSizeReport:
    """Fold file inventories by pack into size measures."""
    if file_budget < 1:
        raise ValueError("file_budget must be at least 1")
    packs = []
    for inventory in inventories:
        if not isinstance(inventory, Mapping):
            raise ValueError("inventories must be mappings")
        pack = inventory.get("pack", inventory.get("name"))
        if not isinstance(pack, str) or not pack.strip():
            raise ValueError("inventories need a pack")
        files = inventory.get("files") or []
        if not isinstance(files, list):
            raise ValueError("inventory files must be a list")
        total_bytes = 0
        largest_file = None
        largest_bytes = 0
        for entry in files:
            if isinstance(entry, Mapping):
                size = entry.get("bytes", entry.get("size", 0))
                name = entry.get("path", entry.get("name"))
            else:
                size, name = 0, str(entry)
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                raise ValueError("file sizes must be non negative integers")
            total_bytes += size
            if size > largest_bytes:
                largest_bytes = size
                largest_file = str(name) if name is not None else None
        packs.append(PackSize(pack, len(files), total_bytes, largest_file, largest_bytes))
    packs.sort(key=lambda item: (-item.files, item.pack))
    return PackSizeReport(tuple(packs), file_budget)
