"""The starting policy of the stage-2 spec ("A starting policy", on stage-1 §14), as a planner
with the same signature as `exposure.domain.planner.plan_upgrades`. Used only to measure the
real planner against."""
from __future__ import annotations

from typing import Iterable

from exposure.domain.catalog import Catalog
from exposure.domain.deployments import Deployment
from exposure.domain.exposures import ExposureBook
from exposure.domain.planner import Upgrade
from exposure.domain.risk import weight


def starting_policy(catalog: Catalog, deployments: Iterable[Deployment], book: ExposureBook,
                    day: int, slots: int) -> list[Upgrade]:
    """Rank the open exposures of deployments that may be patched today, and that some
    target would close, by weight on `day` (then deployment, advisory). Walk the whole list:
    give each (deployment, package) not yet planned the oldest target outside that
    advisory's ranges that keeps the plan within `slots` slots (a non-plain version already
    in the plan costs nothing); pass over an exposure no such target closes."""
    ranked = []
    for deployment in deployments:
        if not deployment.can_patch(day):
            continue
        for advisory_id, exposure in book.of(deployment.deployment_id).items():
            advisory = catalog.advisories[advisory_id]
            ranked.append((-weight(deployment.criticality, advisory.severity,
                                   advisory.exploited_day, exposure.fix_by, day),
                           deployment.deployment_id, advisory_id, exposure))
    ranked.sort(key=lambda row: row[:3])
    chosen: dict[tuple, Upgrade] = {}
    taken: set[tuple] = set()                     # slots: (ecosystem, package, position)
    plain = 0
    for _, deployment_id, advisory_id, exposure in ranked:
        if (deployment_id, exposure.key) in chosen:
            continue
        index = catalog.index(exposure.key)
        spans = index.spans.get(advisory_id, ())
        for position in range(index.newer_than(exposure.ecosystem, exposure.version),
                              len(index.versions)):
            if any(low <= position < high for low, high in spans):
                continue
            shared = exposure.ecosystem != "plain"
            slot = (*exposure.key, position)
            if shared and slot in taken:
                pass                              # joins a slot already counted
            elif len(taken) + plain < slots:
                if shared:
                    taken.add(slot)
                else:
                    plain += 1
            else:
                continue
            chosen[(deployment_id, exposure.key)] = Upgrade(
                deployment_id, *exposure.key, index.versions[position])
            break
    return sorted(chosen.values(), key=lambda u: (u.deployment_id, u.ecosystem, u.package))
