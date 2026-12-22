"""Exposures (stage-1 spec §9, stage-3 Top-level packages and Reading the past): which
deployment is exposed to which advisory, since when, through which top-level packages, and
how that stood at the end of every earlier day."""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator

from .ledger import RiskLedger

Pair = tuple[str, str]                          # (deployment_id, advisory_id)


@dataclass
class Exposure:  # pylint: disable=too-many-instance-attributes
    """One deployment exposed to one advisory, from `opened_day` until `closed_day` (the day
    it stopped holding: not open at that day's end). `history` is [[day, version, via]], the
    version and via it had from each day on."""
    deployment_id: str
    advisory_id: str
    ecosystem: str
    package: str
    version: str
    opened_day: int
    fix_by: int
    closed_day: int | None = None
    via: list[str] = field(default_factory=list)
    history: list[list] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.history:
            self.history = [[self.opened_day, self.version, list(self.via)]]

    @property
    def key(self) -> tuple[str, str]:
        """The exposure's package, (ecosystem, package)."""
        return self.ecosystem, self.package

    def open_at(self, day: int) -> bool:
        """Whether the exposure was open at the end of `day`."""
        return self.opened_day <= day and (self.closed_day is None or self.closed_day > day)

    def seen_at(self, day: int) -> tuple[str, list[str]]:
        """(version, via) at the end of `day` (the exposure was open then)."""
        at = bisect.bisect_right([entry[0] for entry in self.history], day) - 1
        _, version, via = self.history[max(at, 0)]
        return version, via

    def update(self, day: int, version: str, via: list[str]) -> None:
        """The version and via it has from `day` on."""
        if (version, via) == (self.version, self.via):
            return
        self.version, self.via = version, list(via)
        if self.history[-1][0] == day:
            self.history[-1] = [day, version, list(via)]
        else:
            self.history.append([day, version, list(via)])

    def state(self) -> dict:
        """The exposure as stored in the state document."""
        return {**self.__dict__, "via": list(self.via),
                "history": [[d, v, list(w)] for d, v, w in self.history]}


class ExposureBook:
    """The open exposures per deployment and per advisory, every exposure ever by pair for
    reads of the past, and the running totals of the summary.

    `base_of(exposure)` gives (base weight, exploited) of an open exposure as the fleet stands;
    the fleet calls `rebase` whenever that changes (an exploited flag, a new criticality)."""

    def __init__(self, base_of: Callable[[Exposure], tuple[int, bool]]) -> None:
        self.open: dict[str, dict[str, Exposure]] = {}      # deployment -> advisory -> open
        self.closed: list[Exposure] = []
        self.ledger = RiskLedger()
        self._base_of = base_of
        self._by_advisory: dict[str, set[str]] = {}         # advisory -> deployments open
        self._order: list[Pair] | None = None               # sorted open pairs, kept current
        self._ever: dict[Pair, list[Exposure]] = {}         # pair -> its exposures, in order
        self._ever_order: list[Pair] = []                   # every pair ever, sorted
        self._ever_unsorted = False                         # set while a state is restored
        self._ever_by_deployment: dict[str, list[str]] = {}  # deployment -> advisories, sorted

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

    def ordered(self) -> list[Pair]:
        """Every open (deployment_id, advisory_id), in that order as strings (do not
        modify). Sorted on first use, then kept in order as exposures open and close."""
        if self._order is None:
            self._order = sorted((d, a) for d, held in self.open.items() for a in held)
        return self._order

    def get(self, deployment_id: str, advisory_id: str) -> Exposure:
        """An open exposure."""
        return self.open[deployment_id][advisory_id]

    # ---- the past ---------------------------------------------------------------------

    def ever_ordered(self) -> list[Pair]:
        """Every pair that ever had an exposure, sorted (do not modify)."""
        if self._ever_unsorted:
            self._ever_order.sort()
            self._ever_unsorted = False
        return self._ever_order

    def ever_of(self, deployment_id: str) -> list[str]:
        """The advisories a deployment ever had an exposure to, sorted (do not modify)."""
        return self._ever_by_deployment.get(deployment_id, [])

    def open_pairs_at_ends(self, days: list[int]) -> dict[int, list[Pair]]:
        """For each of `days` (sorted), the pairs open at its end, sorted: one pass over every
        exposure ever, each added to the days its open interval covers."""
        found: dict[int, list[Pair]] = {day: [] for day in days}
        for pair in self.ever_ordered():
            for exposure in self._ever[pair]:
                first = bisect.bisect_left(days, exposure.opened_day)
                end = len(days) if exposure.closed_day is None else \
                    bisect.bisect_left(days, exposure.closed_day)
                for day in days[first:end]:
                    found[day].append(pair)
        return found

    def open_at(self, pair: Pair, day: int) -> Exposure | None:
        """The pair's exposure open at the end of `day`, if any."""
        for exposure in reversed(self._ever.get(pair, ())):
            if exposure.open_at(day):
                return exposure
        return None

    def every(self) -> Iterator[Exposure]:
        """Every exposure ever, closed and open."""
        yield from self.closed
        yield from self.all_open()

    # ---- changes ----------------------------------------------------------------------

    def reconcile(self, deployment_id: str, holding: dict[str, tuple[tuple[str, str], str]],  # pylint: disable=too-many-arguments,too-many-positional-arguments
                  day: int, due: Callable[[str, int], int],
                  via: dict[tuple[str, str], list[str]]) -> None:
        """Make the deployment's open exposures exactly `holding` (advisory id -> (package,
        version as scanned)) as of `day`: close what no longer holds, open what newly holds
        with fix-by `due(advisory_id, day)`, and keep what still holds, with the version now
        running and the top-level packages `via` gives its package."""
        held = self.open.get(deployment_id, {})
        for advisory_id in [a for a in held if a not in holding]:
            self._close(held[advisory_id], day)
        for advisory_id, (package, version) in holding.items():
            if advisory_id in held:
                held[advisory_id].update(day, version, via.get(package, []))
            else:
                self.open_one(Exposure(deployment_id, advisory_id, *package, version, day,
                                       due(advisory_id, day), via=list(via.get(package, []))))
                held = self.open[deployment_id]

    def open_one(self, exposure: Exposure) -> None:
        """Open a new exposure (the caller checked the pair holds and was not open)."""
        self.open.setdefault(exposure.deployment_id, {})[exposure.advisory_id] = exposure
        self._by_advisory.setdefault(exposure.advisory_id, set()).add(exposure.deployment_id)
        self._enter(exposure)
        self._remember(exposure)
        if self._order is not None:
            bisect.insort(self._order, (exposure.deployment_id, exposure.advisory_id))

    def rebase(self, exposures: Iterable[Exposure]) -> None:
        """Re-enter open exposures whose base weight or exploitation changed."""
        for exposure in exposures:
            self._enter(exposure)

    def restore(self, exposure: Exposure) -> None:
        """Put back an exposure read from a state document."""
        self._ever_unsorted = True                  # sorted once, on the first read
        if exposure.closed_day is None:
            self._order = None                  # sorted once, on the first listing
            self.open_one(exposure)
        else:
            self.closed.append(exposure)
            self._remember(exposure)

    def _remember(self, exposure: Exposure) -> None:
        pair = (exposure.deployment_id, exposure.advisory_id)
        if pair not in self._ever:
            self._ever[pair] = []
            if self._ever_unsorted:
                self._ever_order.append(pair)
            else:
                bisect.insort(self._ever_order, pair)
            bisect.insort(self._ever_by_deployment.setdefault(exposure.deployment_id, []),
                          exposure.advisory_id)
        self._ever[pair].append(exposure)
        self._ever[pair].sort(key=lambda e: e.opened_day)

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
