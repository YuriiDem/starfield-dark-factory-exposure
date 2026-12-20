"""What an upgrade is worth: the expected weight it removes (stage-1 spec §11).

The quarter's loss counts, each day, the weight of every exposure still open once that day's
plan is carried out. Leaving an exposure open today costs its weight from today until the
next day the deployment may be patched, and in practice some days more, because slots are
scarce and it competes again then. So an exposure is valued by its expected weight over a
horizon: the days to the next patch day plus LOOKAHEAD_DAYS, overdue included, exploitation
as an expectation from the advisory's likelihood.

For a (deployment, package) running the release at position r of the package's targets,
moving to the target at position t > r scores, per unit of criticality,

    sum of e_held(a) over held a              (everything it holds today)
  - sum of e_held(a) over held a covering t   (still held after the move)
  - sum of e_fresh(a) over other a covering t (opened by the move)

where e_held is the expected weight of an open exposure over the horizon and e_fresh that of
one opened today. With P(t) = sum of e_fresh(a) over every advisory covering t (one table per
package and horizon, with range-minimum queries) and D(t) = sum of e_held(a) - e_fresh(a)
over held a covering t (piecewise constant, changing only at the held advisories' span ends),
the score is kept - P(t) - D(t). A sweep over the pieces of D gives the best target of each
piece with one range-minimum query; the cost follows the held advisories, not the package's
releases. A target must close something: pieces every held advisory covers are skipped.
Expected weights are integers (milli-units), so every sum is exact.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from .catalog import Advisory, Catalog, Package
from .deployments import Deployment
from .exposures import Exposure
from .rangemin import RangeMin
from .risk import EXPLOITED_FACTOR, OVERDUE_FACTOR, fix_by

EXPLOIT_MEAN_DAYS = 10      # assumed mean delay from publication to exploitation
LOOKAHEAD_DAYS = 6          # days beyond the next patch day; measured in tools/RUN.md
LONGEST_WAIT = 21           # days to the next patch day counted at most
SCALE = 1000                # expected weights are kept in integer milli-units


@dataclass
class PairScore:  # pylint: disable=too-many-instance-attributes
    """The scores of the targets of one (deployment, package) with open exposures."""
    deployment_id: str
    package: Package
    criticality: int
    kept: int                                   # sum of e_held over its held advisories
    held: int                                   # how many advisories it holds
    corrections: list[tuple[list[tuple[int, int]], int]]   # (spans, e_held - e_fresh)
    fresh: RangeMin
    start: int                                  # position of the oldest newer target
    options: list[tuple[int, int]]              # (score, position), best of each piece

    def score_at(self, position: int) -> int | None:
        """The score of moving to the target at `position`, or None when it is not newer or
        closes nothing."""
        if position < self.start:
            return None
        covering, correction = 0, 0
        for spans, extra in self.corrections:
            if any(low <= position < high for low, high in spans):
                covering, correction = covering + 1, correction + extra
        if covering == self.held:
            return None
        return self.criticality * (self.kept - self.fresh.value(position) - correction)


class Scorer:
    """Scores for one plan day, with caches shared by every (deployment, package)."""

    def __init__(self, catalog: Catalog, day: int):
        self.catalog, self.day = catalog, day
        self._curves: dict[str, list[float]] = {}
        self._weights: dict[tuple[str, int, int], int] = {}
        self._fresh_weights: dict[tuple[str, int], int] = {}
        self._fresh: dict[tuple[Package, int], RangeMin] = {}

    def pair(self, deployment: Deployment, package: Package,
             held: dict[str, Exposure]) -> PairScore | None:
        """The scores of a (deployment, package)'s targets, or None when no target newer
        than the running release closes any of its open exposures."""
        index = self.catalog.index(package)
        start = index.newer_than(package[0], deployment.packages[package])
        end = len(index.keys)
        if start == end:
            return None
        horizon = min(deployment.days_to_next_patch(self.day), LONGEST_WAIT) + LOOKAHEAD_DAYS
        kept, corrections, changes = 0, [], []
        for advisory_id in sorted(held):
            mine = self.expected_weight(advisory_id, held[advisory_id].fix_by, horizon)
            kept += mine
            extra = mine - self._fresh_weight(advisory_id, horizon)
            spans = [(max(low, start), high) for low, high in index.spans.get(advisory_id, ())
                     if high > start]
            corrections.append((spans, extra))
            for low, high in spans:
                changes += [(low, extra, 1), (high, -extra, -1)]
        changes.sort()
        fresh = self._fresh_table(package, horizon)
        options = []
        at, extra, covering, k = start, 0, 0, 0
        while at < end:
            while k < len(changes) and changes[k][0] == at:
                extra, covering, k = extra + changes[k][1], covering + changes[k][2], k + 1
            upto = min(changes[k][0], end) if k < len(changes) else end
            if covering < len(held):
                penalty, position = fresh.min(at, upto)
                options.append((deployment.criticality * (kept - penalty - extra), position))
            at = upto
        if not options:
            return None
        options.sort(key=lambda o: (-o[0], -o[1]))     # best first; newest on a tie
        return PairScore(deployment.deployment_id, package, deployment.criticality, kept,
                         len(held), corrections, fresh, start, options)

    def expected_weight(self, advisory_id: str, due: int, horizon: int) -> int:
        """The expected sum, per unit of criticality and in milli-units, of an exposure's
        weights over `horizon` days from the plan day, given its fix-by day `due`."""
        key = (advisory_id, due, horizon)
        found = self._weights.get(key)
        if found is None:
            prefix = self._curve(advisory_id)
            overdue_from = min(max(due + 1 - self.day, 0), horizon)
            total, overdue = prefix[horizon], prefix[horizon] - prefix[overdue_from]
            found = round(SCALE * self._severity(advisory_id)
                          * (total + (OVERDUE_FACTOR - 1) * overdue))
            self._weights[key] = found
        return found

    def _fresh_weight(self, advisory_id: str, horizon: int) -> int:
        """`expected_weight` of an exposure to `advisory_id` opened on the plan day."""
        key = (advisory_id, horizon)
        found = self._fresh_weights.get(key)
        if found is None:
            found = self._fresh_weights[key] = self.expected_weight(
                advisory_id, fix_by(self.day, self._severity(advisory_id)), horizon)
        return found

    def _fresh_table(self, package: Package, horizon: int) -> RangeMin:
        """P(t) of the module docstring for `package`, ready for range-minimum queries."""
        key = (package, horizon)
        table = self._fresh.get(key)
        if table is None:
            index = self.catalog.index(package)
            steps = [0] * (len(index.keys) + 1)
            for advisory_id in sorted(index.spans):
                weight = self._fresh_weight(advisory_id, horizon)
                for low, high in index.spans[advisory_id]:
                    steps[low] += weight
                    steps[high] -= weight
            values, running = [], 0
            for step in steps[:-1]:
                running += step
                values.append(running)
            table = self._fresh[key] = RangeMin(values)
        return table

    def _severity(self, advisory_id: str) -> int:
        return self.catalog.advisories[advisory_id].severity

    def _curve(self, advisory_id: str) -> list[float]:
        """Prefix sums of the advisory's expected exploitation factor, day by day from the
        plan day, over the longest horizon."""
        prefix = self._curves.get(advisory_id)
        if prefix is None:
            advisory, prefix = self.catalog.advisories[advisory_id], [0.0]
            for at in range(self.day, self.day + LONGEST_WAIT + LOOKAHEAD_DAYS):
                prefix.append(prefix[-1] + _expected_exploit_factor(advisory, self.day, at))
            self._curves[advisory_id] = prefix
        return prefix


def _expected_exploit_factor(advisory: Advisory, today: int, at: int) -> float:
    """The expected exploitation factor of `advisory` on day `at`, as known on `today`."""
    if advisory.exploited_day is not None:
        return EXPLOITED_FACTOR if advisory.exploited_day <= at else 1.0
    known = _exploited_by(advisory, today)
    chance = (_exploited_by(advisory, at) - known) / (1 - known) if known < 1 else 0.0
    return 1 + (EXPLOITED_FACTOR - 1) * chance


def _exploited_by(advisory: Advisory, at: int) -> float:
    """The prior chance that `advisory` is exploited on or before day `at`."""
    elapsed = at - advisory.published_day
    if elapsed <= 0:
        return 0.0
    return advisory.likelihood / 1000 * (1 - math.exp(-elapsed / EXPLOIT_MEAN_DAYS))
