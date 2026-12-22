"""Exposures (stage-1 spec §9, stage-3 Top-level packages and Reading the past, stage-4
Exposures over time): one deployment exposed to one advisory, since when, until when, and the
version and top-level packages it had at the end of each day. `timeline` works them out."""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from typing import Protocol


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


class OpenBook(Protocol):  # pylint: disable=too-few-public-methods
    """What a planner reads: each deployment's open exposures to close, by advisory id."""

    def of(self, deployment_id: str) -> dict[str, Exposure]:
        """The open exposures of a deployment, by advisory id (do not modify)."""
