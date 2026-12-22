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
    best: tuple[int, int]                       # (score, position) of the best target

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

    def value_at(self, position: int) -> int:
        """The score of moving to the target at `position`, closing something or not."""
        correction = sum(extra for spans, extra in self.corrections
                         if any(low <= position < high for low, high in spans))
        return self.criticality * (self.kept - self.fresh.value(position) - correction)


class Scorer:
    """Scores for one plan day, with caches shared by every (deployment, package)."""

    def __init__(self, catalog: Catalog, day: int):
        self.catalog, self.day = catalog, day
        self._curves: dict[str, list[float]] = {}
        self._weights: dict[tuple[str, int, int], int] = {}
        self._fresh_weights: dict[tuple[str, int], int] = {}
        self._fresh: dict[tuple[Package, int], RangeMin] = {}
        self._pairs: dict[tuple, tuple | None] = {}

    def pair(self, deployment: Deployment, package: Package,
             held: dict[str, Exposure]) -> PairScore | None:
        """The scores of a (deployment, package)'s targets, or None when no target newer
        than the running release closes any of its open exposures. Deployments that run the
        same release with the same exposures (fix-by days included) and horizon share one
        computation: the scores per unit of criticality are the same."""
        index = self.catalog.index(package)
        start = index.newer_than(package[0], deployment.packages[package])
        if start == len(index.keys):
            return None
        horizon = self.horizon(deployment)
        held_ids = sorted(held)
        key = (package, start, horizon, tuple(held_ids), tuple([held[a].fix_by for a in held_ids]))
        if key not in self._pairs:
            self._pairs[key] = self._unit_pair(package, start, horizon, held_ids, held)
        unit = self._pairs[key]
        if unit is None:
            return None
        kept, corrections, fresh, (score, position) = unit
        criticality = deployment.criticality
        return PairScore(deployment.deployment_id, package, criticality, kept, len(held),
                         corrections, fresh, start, (criticality * score, position))

    def _unit_pair(self, package: Package, start: int, horizon: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments,too-many-locals
                   held_ids: list[str], held: dict[str, Exposure]) -> tuple | None:
        """(kept, corrections, P table, (score, position) of the best target) per unit of
        criticality: the sweep of the module docstring, newest target on a tie. A piece is
        skipped when its correction alone already exceeds the best penalty so far (P is
        never negative). None when no target closes anything."""
        index = self.catalog.index(package)
        end = len(index.keys)
        kept, corrections, changes = 0, [], []
        for advisory_id in held_ids:
            mine = self.expected_weight(advisory_id, held[advisory_id].fix_by, horizon)
            kept += mine
            extra = mine - self._fresh_weight(advisory_id, horizon)
            spans = index.spans.get(advisory_id, ())
            corrections.append((spans, extra))       # positions below start never asked
            for low, high in spans:
                if high > start:
                    changes.append((max(low, start), extra, 1))
                    changes.append((high, -extra, -1))
        changes.sort()
        fresh = self._fresh_table(package, horizon)
        best: tuple[int, int] | None = None             # (penalty, -position)
        at, extra, covering, k, held_count = start, 0, 0, 0, len(held_ids)
        while at < end:
            while k < len(changes) and changes[k][0] == at:
                extra, covering, k = extra + changes[k][1], covering + changes[k][2], k + 1
            upto = min(changes[k][0], end) if k < len(changes) else end
            if covering < held_count and (best is None or extra <= best[0]):
                penalty, position = fresh.min(at, upto)
                candidate = (penalty + extra, -position)
                if best is None or candidate < best:
                    best = candidate
            at = upto
        if best is None:
            return None
        return kept, corrections, fresh, (kept - best[0], -best[1])

    def horizon(self, deployment: Deployment) -> int:
        """The days an exposure left open today is counted for (module docstring)."""
        return min(deployment.days_to_next_patch(self.day), LONGEST_WAIT) + LOOKAHEAD_DAYS

    def opening_cost(self, deployment: Deployment, package: Package, position: int) -> int:
        """What moving a package without open exposures to the target at `position` costs:
        the expected weight of the exposures it would open."""
        table = self._fresh_table(package, self.horizon(deployment))
        return deployment.criticality * table.value(position)

    def expected_weight(self, advisory_id: str, due: int, horizon: int) -> int:
        """The expected sum, per unit of criticality and in milli-units, of an exposure's
        weights over `horizon` days from the plan day, given its fix-by day `due`."""
        key = (advisory_id, due, horizon)
        found = self._weights.get(key)
        if found is None:
            prefix = self._curve(advisory_id, horizon)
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

    def _curve(self, advisory_id: str, horizon: int) -> list[float]:
        """Prefix sums of the advisory's expected exploitation factor, day by day from the
        plan day, over at least `horizon` days (extended on demand)."""
        prefix = self._curves.setdefault(advisory_id, [0.0])
        if len(prefix) <= horizon:
            advisory = self.catalog.advisories[advisory_id]
            for at in range(self.day + len(prefix) - 1, self.day + horizon):
                prefix.append(prefix[-1] + _expected_exploit_factor(advisory, self.day, at))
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
