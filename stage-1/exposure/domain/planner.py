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

Every sum runs in a fixed order, so the same state always gives the same plan (the service
replays plans from its journal).
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable

from .catalog import Advisory, Catalog
from .deployments import Deployment
from .exposures import Exposure, ExposureBook
from .risk import EXPLOITED_FACTOR, OVERDUE_FACTOR, fix_by

EXPLOIT_MEAN_DAYS = 10      # assumed mean delay from publication to exploitation
LOOKAHEAD_DAYS = 6          # days beyond the next window; measured in tools/RUN.md
LONGEST_HORIZON = 7 + LOOKAHEAD_DAYS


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
    """Scores for one plan day, with the caches that make a plan at full data volume cheap:
    the expected exploitation curve of each advisory, the expected weight per (advisory,
    fix-by day, horizon), and for each (package, running version) the distinct sets of
    advisories its newer releases fall into."""

    def __init__(self, catalog: Catalog, day: int):
        self.catalog, self.day = catalog, day
        self._curves: dict[str, list[float]] = {}
        self._weights: dict[tuple[str, int, int], float] = {}
        self._classes: dict[tuple[str, str], list[tuple[frozenset[str], str]]] = {}

    def best_target(self, deployment: Deployment, package: str, held: dict[str, Exposure],
                    horizon: int) -> tuple[float, str] | None:
        """(score, version) of the best closing target for one (deployment, package), or
        None when no released newer version closes any of its open exposures."""
        criticality, best = deployment.criticality, None
        ids = sorted(held)
        value = {a: criticality * self.expected_weight(a, held[a].fix_by, horizon) for a in ids}
        for covered_by, version in self._target_classes(package, deployment.packages[package]):
            closed = [a for a in ids if a not in covered_by]
            if not closed:
                continue
            opened = sorted(a for a in covered_by if a not in held)
            score = sum(value[a] for a in closed) - criticality * sum(
                self.expected_weight(a, fix_by(self.day, self._severity(a)), horizon)
                for a in opened)
            if best is None or score >= best[0]:
                best = (score, version)
        return best

    def expected_weight(self, advisory_id: str, due: int, horizon: int) -> float:
        """The expected sum, per unit of criticality, of an exposure's weights over `horizon`
        days from the plan day, given its fix-by day `due`."""
        key = (advisory_id, due, horizon)
        found = self._weights.get(key)
        if found is None:
            prefix = self._curve(advisory_id)
            overdue_from = min(max(due + 1 - self.day, 0), horizon)
            total, overdue = prefix[horizon], prefix[horizon] - prefix[overdue_from]
            found = self._severity(advisory_id) * (total + (OVERDUE_FACTOR - 1) * overdue)
            self._weights[key] = found
        return found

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

    def _target_classes(self, package: str, running: str) -> list[tuple[frozenset[str], str]]:
        """The released versions newer than `running`, grouped by the advisories covering
        them: (covering advisory ids, newest version of the group), oldest group first."""
        key = (package, running)
        classes = self._classes.get(key)
        if classes is None:
            newest: dict[frozenset[str], str] = {}
            for target in self.catalog.newer_targets(package, running):
                newest.pop(target.covered_by, None)       # re-insert: order by newest member
                newest[target.covered_by] = target.version
            classes = list(newest.items())
            self._classes[key] = classes
        return classes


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
