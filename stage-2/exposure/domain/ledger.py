"""Running totals of the open exposures, so the summary (spec §11) costs the number of
distinct fix-by days, not the number of exposures.

Each open exposure is entered with its fix-by day and its base weight: criticality x
severity x the exploitation factor. The summary's day is the highest accepted day, and every
exploited flag carries a day no later than that, so a flagged advisory always counts as
exploited there. On day `d` an exposure's weight is its base, times the overdue factor when
`d` > fix-by. The totals are kept per fix-by day, so the overdue part is a sum over the
buckets with fix-by below `d`."""
from __future__ import annotations

from .risk import OVERDUE_FACTOR


class RiskLedger:
    """Totals per fix-by day of the open exposures entered: count, exploited count, base."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str, str], tuple[int, int, bool]] = {}
        self._count: dict[int, int] = {}          # fix-by -> open exposures
        self._base: dict[int, int] = {}           # fix-by -> sum of base weights
        self._exploited = 0

    def put(self, key: tuple[str, str], fix_by: int, base: int, exploited: bool) -> None:
        """Enter an open exposure, or replace its entry (new base or exploitation)."""
        self.drop(key)
        self._entries[key] = (fix_by, base, exploited)
        self._count[fix_by] = self._count.get(fix_by, 0) + 1
        self._base[fix_by] = self._base.get(fix_by, 0) + base
        self._exploited += exploited

    def drop(self, key: tuple[str, str]) -> None:
        """Remove an exposure's entry, if it has one."""
        entry = self._entries.pop(key, None)
        if entry is None:
            return
        fix_by, base, exploited = entry
        self._count[fix_by] -= 1
        self._base[fix_by] -= base
        if not self._count[fix_by]:
            del self._count[fix_by], self._base[fix_by]
        self._exploited -= exploited

    def totals(self, day: int) -> dict:
        """{"open_exposures", "overdue", "exploited_open", "risk"} on `day`."""
        overdue = sum(c for due, c in self._count.items() if day > due)
        late = sum(b for due, b in self._base.items() if day > due)
        return {"open_exposures": len(self._entries), "overdue": overdue,
                "exploited_open": self._exploited,
                "risk": sum(self._base.values()) + (OVERDUE_FACTOR - 1) * late}
