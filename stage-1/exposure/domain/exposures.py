"""Exposures (spec §9): which deployment is exposed to which advisory, since when."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterator


@dataclass
class Exposure:  # pylint: disable=too-many-instance-attributes
    """One deployment exposed to one advisory, from `opened_day` until `closed_day`."""
    deployment_id: str
    advisory_id: str
    package: str
    version: str
    opened_day: int
    fix_by: int
    closed_day: int | None = None

    def state(self) -> dict:
        """The exposure as stored in the state document."""
        return dict(self.__dict__)


class ExposureBook:
    """The open exposures per deployment, and the closed ones for the record."""

    def __init__(self) -> None:
        self.open: dict[str, dict[str, Exposure]] = {}      # deployment -> advisory -> open
        self.closed: list[Exposure] = []
        self._order: list[tuple[str, str]] | None = None    # cache of sorted open pairs

    def of(self, deployment_id: str) -> dict[str, Exposure]:
        """The open exposures of a deployment by advisory id (do not modify)."""
        return self.open.get(deployment_id, {})

    def all_open(self) -> Iterator[Exposure]:
        """Every open exposure, in no particular order."""
        for held in self.open.values():
            yield from held.values()

    def ordered(self) -> list[tuple[str, str]]:
        """Every open (deployment_id, advisory_id), in that order as strings."""
        if self._order is None:
            self._order = sorted((d, a) for d, held in self.open.items() for a in held)
        return self._order

    def get(self, deployment_id: str, advisory_id: str) -> Exposure:
        """An open exposure."""
        return self.open[deployment_id][advisory_id]

    def reconcile(self, deployment_id: str, holding: dict[str, tuple[str, str]], day: int,
                  due: Callable[[str, int], int]) -> None:
        """Make the deployment's open exposures exactly `holding` (advisory id -> (package,
        version)) as of `day`: close what no longer holds, open what newly holds with fix-by
        `due(advisory_id, day)`, and keep what still holds, with the version now running."""
        held = self.open.setdefault(deployment_id, {})
        for advisory_id in [a for a in held if a not in holding]:
            exposure = held.pop(advisory_id)
            exposure.closed_day = day
            self.closed.append(exposure)
            self._order = None
        for advisory_id, (package, version) in holding.items():
            if advisory_id in held:
                held[advisory_id].version = version
            else:
                held[advisory_id] = Exposure(deployment_id, advisory_id, package, version,
                                             day, due(advisory_id, day))
                self._order = None
        if not held:
            del self.open[deployment_id]

    def open_one(self, exposure: Exposure) -> None:
        """Open a new exposure (the caller checked the pair holds and was not open)."""
        self.open.setdefault(exposure.deployment_id, {})[exposure.advisory_id] = exposure
        self._order = None

    def restore(self, exposure: Exposure) -> None:
        """Put back an exposure read from a state document."""
        if exposure.closed_day is None:
            self.open.setdefault(exposure.deployment_id, {})[exposure.advisory_id] = exposure
            self._order = None
        else:
            self.closed.append(exposure)
