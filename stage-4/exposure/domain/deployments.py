"""Deployments (stage-1 spec §4, §8; stage-2 Freezes; stage-3 Reading the past): who owns
them, how critical they are, when they may be patched, what their latest scan says they run,
and how all of that stood at the end of each earlier day."""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field

Package = tuple[str, str]                       # (ecosystem, package name)
LONGEST_SEARCH = 7 * 60                         # days searched for the next patch day


@dataclass
class Deployment:  # pylint: disable=too-many-instance-attributes
    """A deployment of the reset, as changed, frozen and scanned since.

    `settings` is [(day, criticality, windows)] from the reset (or the import) on, and
    `scans` is [(day, packages as scanned)], both in day order, for reads of the past."""
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    packages: dict[Package, str] = field(default_factory=dict)   # as the latest scan wrote
    last_scan_day: int | None = None
    freezes: list[tuple[int, int]] = field(default_factory=list)  # (from, until), inclusive
    via: dict[Package, list[str]] = field(default_factory=dict)   # top-level names per package
    settings: list[tuple[int, int, list[int]]] = field(default_factory=list)
    scans: list[tuple[int, dict[Package, str]]] = field(default_factory=list)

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

    def scanned(self, day: int, packages: dict[Package, str]) -> None:
        """What the scan of `day` reported."""
        self.packages, self.last_scan_day = packages, day
        self.scans.append((day, dict(packages)))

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
            at = bisect.bisect_right([d for d, _ in self.scans], as_of) - 1
            packages, last = (self.scans[at][1], self.scans[at][0]) if at >= 0 else ({}, None)
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": criticality, "windows": list(windows),
                "packages": [{"ecosystem": e, "package": p, "version": packages[(e, p)]}
                             for e, p in sorted(packages)],
                "last_scan_day": last}

    def state(self) -> dict:
        """The deployment as stored in the state document (its freezes are stored with the
        fleet's log of freezes, its scans with the fleet's log of scans)."""
        return {**self.record(), "packages": [[e, p, self.packages[(e, p)]]
                                              for e, p in sorted(self.packages)],
                "settings": [[d, c, list(w)] for d, c, w in self.settings]}

    def _settings_on(self, day: int) -> tuple[int, int, list[int]]:
        at = bisect.bisect_right([d for d, _, _ in self.settings], day) - 1
        return self.settings[max(at, 0)]
