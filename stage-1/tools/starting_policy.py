"""The starting policy of spec §14, as a planner with the same signature as
`exposure.domain.planner.plan_upgrades`. Used only to measure the real planner against."""
from __future__ import annotations

from typing import Iterable

from exposure.domain.catalog import Catalog
from exposure.domain.deployments import Deployment
from exposure.domain.exposures import ExposureBook
from exposure.domain.planner import Upgrade
from exposure.domain.risk import weight


def starting_policy(catalog: Catalog, deployments: Iterable[Deployment], book: ExposureBook,
                    day: int, slots: int) -> list[Upgrade]:
    """Rank closable open exposures by weight on `day` (then deployment, advisory); give each
    (deployment, package) not yet planned the oldest newer release outside that advisory."""
    ranked = []
    for deployment in deployments:
        if not deployment.in_window(day):
            continue
        for advisory_id, exposure in book.of(deployment.deployment_id).items():
            advisory = catalog.advisories[advisory_id]
            index = catalog.index(exposure.package)
            closer = next((index.versions[t] for t in range(index.newer_than(exposure.version),
                                                            len(index.versions))
                           if not any(low <= t < high for low, high
                                      in index.spans.get(advisory_id, ()))), None)
            if closer is not None:
                w = weight(deployment.criticality, advisory.severity, advisory.exploited_day,
                           exposure.fix_by, day)
                ranked.append((-w, deployment.deployment_id, advisory_id, exposure.package,
                               closer))
    ranked.sort()
    chosen: dict[tuple[str, str], Upgrade] = {}
    for _, deployment_id, _, package, version in ranked:
        if len(chosen) == slots:
            break
        chosen.setdefault((deployment_id, package), Upgrade(deployment_id, package, version))
    return sorted(chosen.values(), key=lambda u: (u.deployment_id, u.package))
