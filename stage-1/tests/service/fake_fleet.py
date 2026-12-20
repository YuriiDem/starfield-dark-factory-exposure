"""A small stand-in for the domain's `Fleet`, so the service's own checks do not depend on the
planner: it keeps releases, advisories, deployments and a naive list of open exposures, and
plans nothing. It follows the same contract: deterministic, refuses before changing anything."""
from __future__ import annotations

import copy

from exposure.domain.errors import DomainError


def _version(text: str) -> tuple:
    return tuple(int(part) for part in text.split("."))


def _inside(version: str, ranges: list) -> bool:
    at = _version(version)
    return any((r["introduced"] is None or at >= _version(r["introduced"])) and
               (r["fixed"] is None or at < _version(r["fixed"])) for r in ranges)


class FakeFleet:  # pylint: disable=too-many-public-methods
    """Releases, advisories, deployments, scans and exposures, without plans that upgrade."""

    def __init__(self, state: dict):
        self.state = state

    @classmethod
    def from_reset(cls, body: dict) -> "FakeFleet":
        """A fleet with the reset's teams and deployments."""
        return cls({"day": 0, "teams": sorted(t["team_id"] for t in body["teams"]),
                    "deployments": {d["deployment_id"]: {**d, "packages": [],
                                                         "last_scan_day": None}
                                    for d in body["deployments"]},
                    "releases": [], "advisories": {}, "exposures": {}, "plans": {}})

    def to_state(self) -> dict:
        """A copy of the whole state."""
        return copy.deepcopy(self.state)

    @classmethod
    def from_state(cls, state: dict) -> "FakeFleet":
        """The fleet `to_state` gave."""
        if not isinstance(state, dict) or "day" not in state:
            raise ValueError("not a fleet")
        return cls(copy.deepcopy(state))

    @property
    def highest_day(self) -> int:
        """The highest accepted day."""
        return self.state["day"]

    def accept_day(self, day: int) -> None:
        """Raise the highest accepted day."""
        self.state["day"] = max(self.state["day"], day)

    def check_day(self, day: int) -> None:
        """409 stale_time below the highest accepted day."""
        if day < self.state["day"]:
            raise DomainError(409, "stale_time", "stale")

    def has_team(self, team_id: str) -> bool:
        """Whether the team exists."""
        return team_id in self.state["teams"]

    def has_deployment(self, deployment_id: str) -> bool:
        """Whether the deployment exists."""
        return deployment_id in self.state["deployments"]

    def team_of(self, deployment_id: str) -> str:
        """The deployment's team."""
        return self.state["deployments"][deployment_id]["team_id"]

    def has_advisory(self, advisory_id: str) -> bool:
        """Whether the advisory exists."""
        return advisory_id in self.state["advisories"]

    def release(self, package: str, version: str, day: int) -> dict:
        """Publish a release."""
        self.check_day(day)
        if [package, version] in self.state["releases"]:
            raise DomainError(409, "already_released", "released")
        self.state["releases"].append([package, version])
        self.accept_day(day)
        return {"package": package, "version": version, "day": day}

    def advise(self, advisory_id, package, ranges, severity, likelihood, day) -> dict:  # pylint: disable=too-many-arguments,too-many-positional-arguments
        """Publish an advisory and open its exposures."""
        self.check_day(day)
        if advisory_id in self.state["advisories"]:
            raise DomainError(409, "already_exists", "exists")
        self.state["advisories"][advisory_id] = {
            "advisory_id": advisory_id, "package": package, "ranges": ranges,
            "severity": severity, "likelihood": likelihood, "published_day": day,
            "exploited_day": None}
        self.accept_day(day)
        self._refresh(day)
        return dict(self.state["advisories"][advisory_id])

    def flag_exploited(self, advisory_id: str, day: int) -> dict:
        """Flag an advisory exploited."""
        self.check_day(day)
        advisory = self.state["advisories"][advisory_id]
        if advisory["exploited_day"] is not None:
            raise DomainError(409, "already_exploited", "flagged")
        advisory["exploited_day"] = day
        self.accept_day(day)
        return dict(advisory)

    def scan(self, deployment_id: str, day: int, packages: list) -> dict:
        """Replace what a deployment runs."""
        self.check_day(day)
        for package, version in packages:
            if [package, version] not in self.state["releases"]:
                raise DomainError(409, "unknown_release", "unknown")
        row = self.state["deployments"][deployment_id]
        row["packages"] = [{"package": p, "version": v} for p, v in sorted(packages)]
        row["last_scan_day"] = day
        self.accept_day(day)
        self._refresh(day)
        return self.get_deployment(deployment_id)

    def change(self, deployment_id, day, criticality=None, windows=None) -> dict:
        """New criticality or windows."""
        self.check_day(day)
        row = self.state["deployments"][deployment_id]
        if criticality is not None:
            row["criticality"] = criticality
        if windows is not None:
            row["windows"] = windows
        self.accept_day(day)
        return self.get_deployment(deployment_id)

    def plan(self, day: int, slots: int) -> dict:
        """An empty plan, one per day."""
        self.check_day(day)
        if str(day) in self.state["plans"]:
            raise DomainError(409, "already_planned", "planned")
        self.state["plans"][str(day)] = slots
        self.accept_day(day)
        return {"day": day, "slots": slots, "upgrades": []}

    def _refresh(self, day: int) -> None:
        held = {}
        for deployment_id, row in self.state["deployments"].items():
            for entry in row["packages"]:
                for advisory in self.state["advisories"].values():
                    if advisory["package"] == entry["package"] and \
                            _inside(entry["version"], advisory["ranges"]):
                        key = f"{deployment_id}/{advisory['advisory_id']}"
                        before = self.state["exposures"].get(key)
                        held[key] = {"version": entry["version"],
                                     "opened_day": before["opened_day"] if before else day}
        self.state["exposures"] = held

    def get_deployment(self, deployment_id: str) -> dict:
        """The deployment record."""
        return copy.deepcopy(self.state["deployments"][deployment_id])

    def get_advisory(self, advisory_id: str) -> dict:
        """The advisory record."""
        return dict(self.state["advisories"][advisory_id])

    def summary(self) -> dict:
        """Counts only."""
        return {"day": self.state["day"], "open_exposures": len(self.state["exposures"]),
                "overdue": 0, "exploited_open": 0, "risk": 0}

    def list_exposures(self, team_id=None, deployment_id=None, limit=100, after=None) -> dict:
        """Open exposures in order."""
        rows = []
        for key in sorted(self.state["exposures"], key=lambda k: tuple(k.split("/"))):
            d, a = key.split("/")
            if team_id is not None and self.team_of(d) != team_id:
                continue
            if deployment_id is not None and d != deployment_id:
                continue
            if after is not None and (d, a) <= tuple(after):
                continue
            rows.append({"deployment_id": d, "advisory_id": a,
                         **self.state["exposures"][key]})
        return {"exposures": rows[:limit], "has_more": len(rows) > limit}
