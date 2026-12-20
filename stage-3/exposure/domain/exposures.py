"""Exposures (spec §9): which deployment is exposed to which advisory, since when."""
from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator

from .ledger import RiskLedger


@dataclass
class Exposure:  # pylint: disable=too-many-instance-attributes
    """One deployment exposed to one advisory, from `opened_day` until `closed_day`."""
    deployment_id: str
    advisory_id: str
    ecosystem: str
    package: str
    version: str
    opened_day: int
    fix_by: int
    closed_day: int | None = None

    @property
    def key(self) -> tuple[str, str]:
        """The exposure's package, (ecosystem, package)."""
        return self.ecosystem, self.package

    def state(self) -> dict:
        """The exposure as stored in the state document."""
        return dict(self.__dict__)


class ExposureBook:
    """The open exposures per deployment and per advisory, the closed ones for the record, and
    the running totals of the summary.

    `base_of(exposure)` gives (base weight, exploited) of an open exposure as the fleet stands;
    the fleet calls `rebase` whenever that changes (an exploited flag, a new criticality)."""

    def __init__(self, base_of: Callable[[Exposure], tuple[int, bool]]) -> None:
        self.open: dict[str, dict[str, Exposure]] = {}      # deployment -> advisory -> open
        self.closed: list[Exposure] = []
        self.ledger = RiskLedger()
        self._base_of = base_of
        self._by_advisory: dict[str, set[str]] = {}         # advisory -> deployments open
        self._order: list[tuple[str, str]] | None = None    # sorted open pairs, kept current

    def of(self, deployment_id: str) -> dict[str, Exposure]:
        """The open exposures of a deployment by advisory id (do not modify)."""
        return self.open.get(deployment_id, {})

    def of_advisory(self, advisory_id: str) -> list[Exposure]:
        """The open exposures to an advisory, in deployment order."""
        return [self.open[d][advisory_id]
                for d in sorted(self._by_advisory.get(advisory_id, ()))]

    def all_open(self) -> Iterator[Exposure]:
        """Every open exposure, in no particular order."""
        for held in self.open.values():
            yield from held.values()

    def ordered(self) -> list[tuple[str, str]]:
        """Every open (deployment_id, advisory_id), in that order as strings (do not
        modify). Sorted on first use, then kept in order as exposures open and close."""
        if self._order is None:
            self._order = sorted((d, a) for d, held in self.open.items() for a in held)
        return self._order

    def get(self, deployment_id: str, advisory_id: str) -> Exposure:
        """An open exposure."""
        return self.open[deployment_id][advisory_id]

    def reconcile(self, deployment_id: str, holding: dict[str, tuple[tuple[str, str], str]],
                  day: int, due: Callable[[str, int], int]) -> None:
        """Make the deployment's open exposures exactly `holding` (advisory id -> (package,
        version as scanned)) as of `day`: close what no longer holds, open what newly holds with fix-by
        `due(advisory_id, day)`, and keep what still holds, with the version now running."""
        held = self.open.get(deployment_id, {})
        for advisory_id in [a for a in held if a not in holding]:
            self._close(held[advisory_id], day)
        for advisory_id, (package, version) in holding.items():
            if advisory_id in held:
                held[advisory_id].version = version
            else:
                self.open_one(Exposure(deployment_id, advisory_id, *package, version, day,
                                       due(advisory_id, day)))
                held = self.open[deployment_id]

    def open_one(self, exposure: Exposure) -> None:
        """Open a new exposure (the caller checked the pair holds and was not open)."""
        self.open.setdefault(exposure.deployment_id, {})[exposure.advisory_id] = exposure
        self._by_advisory.setdefault(exposure.advisory_id, set()).add(exposure.deployment_id)
        self._enter(exposure)
        if self._order is not None:
            bisect.insort(self._order, (exposure.deployment_id, exposure.advisory_id))

    def rebase(self, exposures: Iterable[Exposure]) -> None:
        """Re-enter open exposures whose base weight or exploitation changed."""
        for exposure in exposures:
            self._enter(exposure)

    def restore(self, exposure: Exposure) -> None:
        """Put back an exposure read from a state document."""
        if exposure.closed_day is None:
            self._order = None                  # sorted once, on the first listing
            self.open_one(exposure)
        else:
            self.closed.append(exposure)

    def _close(self, exposure: Exposure, day: int) -> None:
        deployment_id, advisory_id = exposure.deployment_id, exposure.advisory_id
        del self.open[deployment_id][advisory_id]
        if not self.open[deployment_id]:
            del self.open[deployment_id]
        self._by_advisory[advisory_id].discard(deployment_id)
        self.ledger.drop((deployment_id, advisory_id))
        exposure.closed_day = day
        self.closed.append(exposure)
        if self._order is not None:
            del self._order[bisect.bisect_left(self._order, (deployment_id, advisory_id))]

    def _enter(self, exposure: Exposure) -> None:
        base, exploited = self._base_of(exposure)
        self.ledger.put((exposure.deployment_id, exposure.advisory_id), exposure.fix_by, base,
                        exploited)
