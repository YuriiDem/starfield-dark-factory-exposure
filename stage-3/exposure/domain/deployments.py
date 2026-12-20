"""Deployments (stage-1 spec §4, §8; stage-2 Freezes): who owns them, how critical they are,
when they may be patched, and what their latest scan says they run."""
from __future__ import annotations

from dataclasses import dataclass, field

Package = tuple[str, str]                       # (ecosystem, package name)
LONGEST_SEARCH = 7 * 60                         # days searched for the next patch day


@dataclass
class Deployment:  # pylint: disable=too-many-instance-attributes
    """A deployment of the reset, as changed, frozen and scanned since."""
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    packages: dict[Package, str] = field(default_factory=dict)   # as the latest scan wrote
    last_scan_day: int | None = None
    freezes: list[tuple[int, int]] = field(default_factory=list)  # (from, until), inclusive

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

    def record(self) -> dict:
        """The deployment as the API shows it; packages by ecosystem, then package."""
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": [{"ecosystem": e, "package": p, "version": self.packages[(e, p)]}
                             for e, p in sorted(self.packages)],
                "last_scan_day": self.last_scan_day}

    def state(self) -> dict:
        """The deployment as stored in the state document (its freezes are stored with the
        fleet's log of freezes)."""
        return {**self.record(), "packages": [[e, p, self.packages[(e, p)]]
                                              for e, p in sorted(self.packages)]}
