"""The daily patch plan (spec §1 rules 3 and 4, §10).

Hard rules: only deployments in their window, only packages they run, only released versions
newer than the running one, at most one upgrade per (deployment, package), at most `slots`
upgrades, and every slot used while some upgrade would still close an open exposure. Every
candidate here closes at least one open exposure, and the plan takes the best `slots` of them,
so rule 4 holds by construction.

Choice: the quarter's loss counts, each day, the weight of every exposure still open once that
day's plan is carried out. Leaving an exposure open today costs its weight from today until the
deployment's next window, the earliest day it could be fixed instead, and in practice some days
more, because slots are scarce and it competes again then. Each candidate upgrade is scored by
the expected weight it removes over that horizon (the next window plus LOOKAHEAD_DAYS; overdue
and exploitation included, exploitation as an expectation from the advisory's likelihood),
minus the expected weight of the exposures its target version would open. Per (deployment,
package) the target is the released version with the best score, the newest on a tie.

Scores are exact integers summed in a fixed order, so the same state always gives the same
plan (the service replays plans from its journal).
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable

from .catalog import Advisory, Catalog
from .deployments import Deployment
from .exposures import Exposure, ExposureBook
from .rangemin import RangeMin
from .risk import EXPLOITED_FACTOR, OVERDUE_FACTOR, fix_by

EXPLOIT_MEAN_DAYS = 10      # assumed mean delay from publication to exploitation
LOOKAHEAD_DAYS = 6          # days beyond the next window; measured in tools/RUN.md
LONGEST_HORIZON = 7 + LOOKAHEAD_DAYS
SCALE = 1000               # expected weights are kept in integer milli-units


@dataclass(frozen=True)
class Upgrade:
    """One planned upgrade."""
    deployment_id: str
    package: str
    version: str

    def record(self) -> dict:
        """The upgrade as the API shows it."""
        return {"deployment_id": self.deployment_id, "package": self.package,
                "version": self.version}


def plan_upgrades(catalog: Catalog, deployments: Iterable[Deployment], book: ExposureBook,
                  day: int, slots: int) -> list[Upgrade]:
    """The upgrades of `day`'s plan, in (deployment_id, package) order."""
    scorer = _Scorer(catalog, day)
    scored = []
    for deployment in deployments:
        held = book.of(deployment.deployment_id)
        if not held or not deployment.in_window(day):
            continue
        horizon = deployment.days_to_next_window(day) + LOOKAHEAD_DAYS
        for package, exposures in _by_package(held).items():
            best = scorer.best_target(deployment, package, exposures, horizon)
            if best is not None:
                score, version = best
                scored.append((-score, deployment.deployment_id, package, version))
    scored.sort()
    chosen = [Upgrade(d, p, v) for _, d, p, v in scored[:slots]]
    return sorted(chosen, key=lambda u: (u.deployment_id, u.package))


def _by_package(held: dict[str, Exposure]) -> dict[str, dict[str, Exposure]]:
    grouped: dict[str, dict[str, Exposure]] = {}
    for advisory_id, exposure in held.items():
        grouped.setdefault(exposure.package, {})[advisory_id] = exposure
    return grouped


class _Scorer:
    """Scores for one plan day.

    For a (deployment, package) running the release at position r, moving to the release at
    position t > r scores, per unit of criticality,

        sum of e_held(a) over held a             (everything it holds today)
      - sum of e_held(a) over held a covering t  (still held after the move)
      - sum of e_fresh(a) over other a covering t (opened by the move)

    where e_held is the expected weight of an open exposure over the horizon and e_fresh that
    of one opened today. With P(t) = sum of e_fresh(a) over every advisory covering t (one
    table per package and horizon, with range-minimum queries) and D(t) = sum of
    e_held(a) - e_fresh(a) over held a covering t (piecewise constant, changing only at the
    held advisories' span ends), the best target minimises P(t) + D(t): a sweep over the
    pieces of D, one range-minimum query each. The cost per (deployment, package) follows its
    held advisories, not the package's releases. A target must close something: pieces that
    every held advisory covers are skipped. Expected weights are integers (milli-units), so
    every sum is exact and ties go to the newest release."""

    def __init__(self, catalog: Catalog, day: int):
        self.catalog, self.day = catalog, day
        self._curves: dict[str, list[float]] = {}
        self._weights: dict[tuple[str, int, int], int] = {}
        self._fresh_weights: dict[tuple[str, int], int] = {}
        self._fresh: dict[tuple[str, int], RangeMin] = {}

    def best_target(self, deployment: Deployment, package: str, held: dict[str, Exposure],
                    horizon: int) -> tuple[int, str] | None:
        """(score, version) of the best closing target for one (deployment, package), or
        None when no released newer version closes any of its open exposures."""
        index = self.catalog.index(package)
        start, end = index.newer_than(deployment.packages[package]), len(index.keys)
        if start == end:
            return None
        kept = 0
        changes: list[tuple[int, int, int]] = []        # (position, change of D, of count)
        for advisory_id in sorted(held):
            mine = self.expected_weight(advisory_id, held[advisory_id].fix_by, horizon)
            kept += mine
            extra = mine - self._fresh_weight(advisory_id, horizon)
            for low, high in index.spans.get(advisory_id, ()):
                low = max(low, start)
                if low < high:
                    changes += [(low, extra, 1), (high, -extra, -1)]
        changes.sort()
        fresh = self._fresh_table(package, horizon)
        best: tuple[int, int] | None = None             # (penalty, -position)
        at, extra, covering, k = start, 0, 0, 0
        while at < end:
            while k < len(changes) and changes[k][0] == at:
                extra, covering, k = extra + changes[k][1], covering + changes[k][2], k + 1
            upto = min(changes[k][0], end) if k < len(changes) else end
            if covering < len(held):
                penalty, position = fresh.min(at, upto)
                candidate = (penalty + extra, -position)
                if best is None or candidate < best:
                    best = candidate
            at = upto
        if best is None:
            return None
        return deployment.criticality * (kept - best[0]), index.versions[-best[1]]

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

    def _fresh_table(self, package: str, horizon: int) -> RangeMin:
        """P(t) of the class docstring for `package`, ready for range-minimum queries."""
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
            for at in range(self.day, self.day + LONGEST_HORIZON):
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
