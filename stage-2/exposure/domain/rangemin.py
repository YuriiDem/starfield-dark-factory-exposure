"""Range-minimum queries over a fixed list, in O(1) per query after O(n log n) setup."""
from __future__ import annotations


class RangeMin:
    """The smallest of `values[low:high]` with its position, the highest position on a tie."""

    def __init__(self, values: list[int]):
        level = [(v, -i) for i, v in enumerate(values)]
        self._levels = [level]
        width = 1
        while 2 * width <= len(values):
            level = [min(level[i], level[i + width]) for i in range(len(level) - width)]
            self._levels.append(level)
            width *= 2

    def min(self, low: int, high: int) -> tuple[int, int]:
        """(value, position) of the minimum over positions low..high-1 (low < high)."""
        k = (high - low).bit_length() - 1
        level = self._levels[k]
        value, negative = min(level[low], level[high - (1 << k)])
        return value, -negative

    def value(self, position: int) -> int:
        """The value at `position`."""
        return self._levels[0][position][0]
