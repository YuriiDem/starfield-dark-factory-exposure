"""The daily patch plan (spec §1 rules 3 and 4, §10).

Hard rules: only deployments in their window, only packages they run, only released versions
newer than the running one, at most one upgrade per (deployment, package), at most `slots`
upgrades, and every slot used while some upgrade would still close an open exposure. Every
candidate here closes at least one open exposure, and the plan takes the best `slots` of them,
so rule 4 holds by construction.

Choice: the quarter's loss counts, each day, the weight of every exposure still open once that
day's plan is carried out. Leaving an exposure open today costs its weight from today until the
deployment's next window, the earliest day it could be fixed instead. Each candidate upgrade is
scored by the expected weight it removes over that horizon (overdue and exploitation included,
exploitation as an expectation from the advisory's likelihood), minus the weight of exposures
its target version would open. Per (deployment, package) the target is the released version
with the best score, the newest on a tie.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable

from .catalog import Advisory, Catalog, Target
from .deployments import Deployment
from .exposures import Exposure, ExposureBook
from .risk import EXPLOITED_FACTOR, OVERDUE_FACTOR, fix_by

EXPLOIT_MEAN_DAYS = 10      # assumed mean delay from publication to exploitation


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
    scored = []
    for deployment in deployments:
        if not deployment.in_window(day):
            continue
        horizon = deployment.days_to_next_window(day)
        for package, held in _by_package(book.of(deployment.deployment_id)).items():
            best = _best_target(catalog, deployment, package, held, day, horizon)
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


def _best_target(catalog: Catalog, deployment: Deployment, package: str,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                 held: dict[str, Exposure], day: int, horizon: int) -> tuple[float, str] | None:
    """(score, version) of the best closing target for one (deployment, package), or None
    when no released newer version closes any of its open exposures."""
    advisories = catalog.advisories
    value = {a: _expected_weight(deployment.criticality, advisories[a], e.fix_by, day, horizon)
             for a, e in held.items()}
    best: tuple[float, str] | None = None
    for target in catalog.newer_targets(package, deployment.packages[package]):
        closed = sorted(a for a in held if a not in target.covered_by)
        if not closed:
            continue
        score = sum(value[a] for a in closed) - _opened_cost(
            catalog, deployment, target, held, day, horizon)
        if best is None or score >= best[0]:
            best = (score, target.version)
    return best


def _opened_cost(catalog: Catalog, deployment: Deployment, target: Target,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                 held: dict[str, Exposure], day: int, horizon: int) -> float:
    """The expected weight of the exposures moving to `target` would open."""
    cost = 0.0
    for advisory_id in sorted(target.covered_by):   # a fixed order: exact replays
        if advisory_id not in held:
            advisory = catalog.advisories[advisory_id]
            cost += _expected_weight(deployment.criticality, advisory,
                                     fix_by(day, advisory.severity), day, horizon)
    return cost


def _expected_weight(criticality: int, advisory: Advisory, due: int, day: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                     horizon: int) -> float:
    """The expected sum of an open exposure's weights over `horizon` days from `day`."""
    total = 0.0
    for at in range(day, day + horizon):
        factor = _expected_exploit_factor(advisory, day, at)
        if at > due:
            factor *= OVERDUE_FACTOR
        total += criticality * advisory.severity * factor
    return total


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
