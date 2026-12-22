"""Fix-by days and weights (spec §9, §11)."""
from __future__ import annotations

EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5
_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))    # severity floor -> days to fix


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure to an advisory of `severity` opened on `opened_day`."""
    return opened_day + next(days for floor, days in _BANDS if severity >= floor)


def weight(criticality: int, severity: int, exploited_day: int | None, fix_by_day: int,
           day: int) -> int:
    """An open exposure's weight on `day`."""
    exploited = exploited_day is not None and exploited_day <= day
    return (criticality * severity * (EXPLOITED_FACTOR if exploited else 1)
            * (OVERDUE_FACTOR if day > fix_by_day else 1))
