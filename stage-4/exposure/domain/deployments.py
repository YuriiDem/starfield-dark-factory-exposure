"""Deployments (stage-1 spec §4, §8; stage-2 Freezes; stage-3 Reading the past; stage-4 Late
scans): who owns them, how critical they are, when they may be patched, what their scans say
they run at each moment, and how all of that stood at the end of each earlier day."""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field

from . import graph

Package = tuple[str, str]                       # (ecosystem, package name)
LONGEST_SEARCH = 7 * 60                         # days searched for the next patch day


@dataclass
class Deployment:  # pylint: disable=too-many-instance-attributes
    """A deployment of the reset, as changed, frozen and scanned since.

    `settings` is [(day, criticality, windows)] from the reset (or the import) on, in day
    order. `scans` is [(day, seq, packages as scanned)] in moment order: a late scan sits
    among the earlier ones. `packages` is what the latest of them reported, and
    `last_scan_day` the highest day among them."""
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    packages: dict[Package, str] = field(default_factory=dict)   # as the latest scan wrote
    last_scan_day: int | None = None
    freezes: list[tuple[int, int]] = field(default_factory=list)  # (from, until), inclusive
    via: dict[Package, list[str]] = field(default_factory=dict)   # top-level names per package
    settings: list[tuple[int, int, list[int]]] = field(default_factory=list)
    scans: list[tuple[int, int, dict[Package, str]]] = field(default_factory=list)
    ever_ran: set[Package] = field(default_factory=set)            # every package scanned
    _via_of: dict = field(default_factory=dict, repr=False, compare=False)  # memo

    def __post_init__(self) -> None:
        if not self.settings:
            self.settings = [(0, self.criticality, list(self.windows))]

    def in_window(self, day: int) -> bool:
        """Whether `day` is in the deployment's windows (stage-1 spec §3)."""
        return day % 7 in self.windows

    def frozen(self, day: int) -> bool:
        """Whether one of the deployment's freezes covers `day`."""
        return any(start <= day <= until for start, until in self.freezes)

    def can_patch(self, day: int) -> bool:
        """Whether a plan of `day` may upgrade this deployment: in its windows, not frozen."""
        return self.in_window(day) and not self.frozen(day)

    def days_to_next_patch(self, day: int) -> int:
        """How many days after `day` the next day it may be patched comes, as known now
        (capped when freezes cover every window for a long time)."""
        return next((gap for gap in range(1, LONGEST_SEARCH) if self.can_patch(day + gap)),
                    LONGEST_SEARCH)

    def change(self, day: int, criticality: int | None, windows: list[int] | None) -> None:
        """New criticality and/or windows from `day` on."""
        if criticality is not None:
            self.criticality = criticality
        if windows is not None:
            self.windows = list(windows)
        self.settings.append((day, self.criticality, list(self.windows)))

    def scanned(self, day: int, seq: int, packages: dict[Package, str]) -> bool:
        """What the scan at moment (day, seq) reported. Returns whether it is the latest."""
        bisect.insort(self.scans, (day, seq, dict(packages)), key=lambda s: s[:2])
        self.ever_ran.update(packages)
        latest = self.scans[-1]
        self.packages = latest[2]
        self.last_scan_day = day if self.last_scan_day is None else max(self.last_scan_day,
                                                                         day)
        return latest[:2] == (day, seq)

    def via_of(self, at: tuple[int, int], packages: dict[Package, str], requires) -> dict:
        """The top-level packages of what the scan at moment `at` reported (remembered:
        what a release requires never changes)."""
        found = self._via_of.get(at)
        if found is None:
            found = self._via_of[at] = graph.via(packages, requires)
        return found

    def running_at(self, at: tuple[int, int]) -> dict[Package, str] | None:
        """What the latest scan up to moment `at` reported, or None before the first."""
        found = None
        for day, seq, packages in self.scans:
            if (day, seq) > at:
                break
            found = packages
        return found

    def criticality_on(self, day: int) -> int:
        """The criticality at the end of `day`."""
        return self._settings_on(day)[1]

    def record(self, as_of: int | None = None) -> dict:
        """The deployment as the API shows it, now or at the end of day `as_of`; packages by
        ecosystem, then package."""
        if as_of is None:
            criticality, windows = self.criticality, self.windows
            packages, last = self.packages, self.last_scan_day
        else:
            _, criticality, windows = self._settings_on(as_of)
            at = bisect.bisect_right([d for d, _, _ in self.scans], as_of) - 1
            packages, last = (self.scans[at][2], self.scans[at][0]) if at >= 0 else ({}, None)
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": criticality, "windows": list(windows),
                "packages": [{"ecosystem": e, "package": p, "version": packages[(e, p)]}
                             for e, p in sorted(packages)],
                "last_scan_day": last}

    def state(self) -> dict:
        """The deployment as stored in the state document (its freezes are stored with the
        fleet's log of freezes)."""
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "settings": [[d, c, list(w)] for d, c, w in self.settings],
                "scans": [[d, s, [[e, p, v] for (e, p), v in sorted(packages.items())]]
                          for d, s, packages in self.scans]}

    def _settings_on(self, day: int) -> tuple[int, int, list[int]]:
        at = bisect.bisect_right([d for d, _, _ in self.settings], day) - 1
        return self.settings[max(at, 0)]
