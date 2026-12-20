"""Deployments (spec §4, §8): who owns them, how critical they are, when they may be patched,
and what their latest scan says they run."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Deployment:
    """A deployment of the reset, as changed and scanned since."""
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    packages: dict[str, str] = field(default_factory=dict)     # package -> version running
    last_scan_day: int | None = None

    def in_window(self, day: int) -> bool:
        """Whether `day` is in the deployment's windows (spec §3)."""
        return day % 7 in self.windows

    def days_to_next_window(self, day: int) -> int:
        """How many days after `day` the next window day comes (1 to 7)."""
        return next(gap for gap in range(1, 8) if (day + gap) % 7 in self.windows)

    def record(self) -> dict:
        """The deployment as the API shows it; packages in package order."""
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": [{"package": p, "version": self.packages[p]}
                             for p in sorted(self.packages)],
                "last_scan_day": self.last_scan_day}

    def state(self) -> dict:
        """The deployment as stored in the state document."""
        return {**self.record(), "packages": dict(sorted(self.packages.items()))}
