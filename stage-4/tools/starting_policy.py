"""The starting policy of the stage-3 spec ("A starting policy", on stage-1 §14 and stage 2)
and of stage 4 (every exposure accepted on the plan's day left off: the fleet's view of open
exposures leaves them out), as a planner with the same signature as
`exposure.domain.planner.plan_upgrades`. Used only to measure the real planner against."""
from __future__ import annotations

from typing import Iterable

from exposure.domain import graph
from exposure.domain.catalog import Catalog
from exposure.domain.deployments import Deployment
from exposure.domain.exposures import Exposure, OpenBook
from exposure.domain.planner import Upgrade, _newer, _Plan  # pylint: disable=protected-access
from exposure.domain.risk import weight


def starting_policy(catalog: Catalog, deployments: Iterable[Deployment], book: OpenBook,
                    day: int, slots: int) -> list[Upgrade]:
    """Rank the open exposures of deployments that may be patched today, and that some newer
    target would close, by weight (then deployment, advisory). Walk the list: for each
    exposure whose (deployment, package) has no upgrade yet, add the oldest target that
    closes it and that rule 3 allows on its own. When a walk adds something, walk again.
    When it adds nothing, give the first exposure that some allowed set of upgrades of its
    deployment would close such a set with the fewest upgrades, and walk again. Stop when
    there is none."""
    plan = _Plan(catalog, slots)
    by_id: dict[str, Deployment] = {}
    ranked = []
    for deployment in deployments:
        if not deployment.can_patch(day):
            continue
        by_id[deployment.deployment_id] = deployment
        for advisory_id, exposure in book.of(deployment.deployment_id).items():
            advisory = catalog.advisories[advisory_id]
            if _closers(plan, deployment, exposure):
                ranked.append((-weight(deployment.criticality, advisory.severity,
                                       advisory.exploited_day, exposure.fix_by, day),
                               deployment.deployment_id, advisory_id, exposure))
    ranked.sort(key=lambda row: row[:3])
    while True:
        added = False
        for _, deployment_id, _, exposure in ranked:
            deployment = by_id[deployment_id]
            if plan.planned(deployment_id, exposure.key):
                continue
            for at in _closers(plan, deployment, exposure):
                if plan.allows(deployment, {exposure.key: at}):
                    plan.add(deployment, {exposure.key: at})
                    added = True
                    break
        if added:
            continue
        for _, deployment_id, _, exposure in ranked:
            deployment = by_id[deployment_id]
            if plan.planned(deployment_id, exposure.key):
                continue
            moves = _fewest(plan, deployment, exposure)
            if moves is not None:
                plan.add(deployment, moves)
                added = True
                break
        if not added:
            break
    upgrades = [Upgrade(d, *package, catalog.index(package).versions[at])
                for d, moves in plan.chosen.items() for package, at in moves.items()]
    return sorted(upgrades, key=lambda u: (u.deployment_id, u.ecosystem, u.package))


def _closers(plan: _Plan, deployment: Deployment, exposure: Exposure) -> list[int]:
    """Positions of targets newer than what runs that close the exposure, oldest first."""
    spans = plan.catalog.index(exposure.key).spans.get(exposure.advisory_id, ())
    return [at for at in _newer(plan, deployment, exposure.key)
            if not any(low <= at < high for low, high in spans)]


def _fewest(plan: _Plan, deployment: Deployment, exposure: Exposure) -> dict | None:
    """An allowed set of upgrades of the deployment with the fewest upgrades that closes the
    exposure: a breadth-first walk of the mends of broken requirements (as the simulator's
    search: move the required package into the range, or the requiring one to a newer
    target, each package once)."""
    layer = [{exposure.key: at} for at in _closers(plan, deployment, exposure)]
    seen: set[frozenset] = set()
    while layer:
        following = []
        for moves in layer:
            state = frozenset(moves.items())
            if state in seen:
                continue
            seen.add(state)
            if any(plan.planned(deployment.deployment_id, p) for p in moves) \
                    or not plan.fits(deployment.deployment_id, moves):
                continue
            problem = plan.broken(deployment, moves)
            if problem is None:
                return moves
            holder, required, wanted = problem
            index = plan.catalog.index(required)
            following += [{**moves, required: at} for at in _newer(plan, deployment, required)
                          if required not in moves
                          and graph.holds(required[0], index.versions[at], wanted)]
            following += [{**moves, holder: at} for at in _newer(plan, deployment, holder)
                          if holder not in moves]
        layer = following
    return None
