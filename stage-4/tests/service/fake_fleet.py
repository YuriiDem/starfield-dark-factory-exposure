"""A small stand-in for the domain's `Fleet`, so the service's own checks do not depend on the
planner or on version orders: it keeps releases, yanks, freezes, advisories, deployments and a
naive list of open exposures (plain versions only), and plans nothing. It reads the past only
as far as checking `as_of` (it answers with the present). It follows the same contract:
deterministic, refuses before changing anything."""
from __future__ import annotations

import copy

from exposure.domain.errors import DomainError


def _version(text: str) -> tuple:
    return tuple(int(part) for part in text.split("."))


def _inside(ecosystem: str, version: str, ranges: list) -> bool:
    if ecosystem != "plain":
        return False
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
                    "releases": [], "yanks": [], "freezes": [], "advisories": {},
                    "exposures": {}, "plans": {}, "floor": 0})

    def to_state(self) -> dict:
        """A copy of the whole state."""
        return copy.deepcopy(self.state)

    @classmethod
    def from_state(cls, state: dict, version: int = 4) -> "FakeFleet":
        """The fleet `to_state` gave; a version 1 state has no yanks or freezes, and the past
        of an earlier version can be read from its highest day on."""
        if not isinstance(state, dict) or "day" not in state:
            raise ValueError("not a fleet")
        state = copy.deepcopy(state)
        if version == 1:
            state.setdefault("yanks", [])
            state.setdefault("freezes", [])
        if version < 4:
            state["floor"] = state["day"]
        return cls(state)

    def prepare_reads(self) -> None:
        """Nothing to work out: the stand-in reads only the present."""

    @property
    def history_floor(self) -> int:
        """The first day the past can be read at."""
        return self.state["floor"]

    def _check_as_of(self, as_of, known=None) -> None:
        if as_of is not None and not self.state["floor"] <= as_of <= self.state["day"]:
            raise DomainError(422, "validation_failed", "as_of out of range")
        if known is not None and not as_of <= known <= self.state["day"]:
            raise DomainError(422, "validation_failed", "known out of range")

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

    def release(self, ecosystem: str, package: str, version: str, day: int,  # pylint: disable=too-many-arguments
                requires=None) -> dict:
        """Publish a release."""
        self.check_day(day)
        if [ecosystem, package, version] in self.state["releases"]:
            raise DomainError(409, "already_released", "released")
        self.state["releases"].append([ecosystem, package, version])
        self.accept_day(day)
        return {"ecosystem": ecosystem, "package": package, "version": version, "day": day,
                "requires": list(requires or [])}

    def yank(self, ecosystem: str, package: str, version: str, day: int) -> dict:
        """Yank a release."""
        self.check_day(day)
        if [ecosystem, package, version] not in self.state["releases"]:
            raise DomainError(409, "unknown_release", "unknown")
        if [ecosystem, package, version] in self.state["yanks"]:
            raise DomainError(409, "already_yanked", "yanked")
        self.state["yanks"].append([ecosystem, package, version])
        self.accept_day(day)
        return {"ecosystem": ecosystem, "package": package, "version": version, "day": day}

    def freeze(self, deployment_id: str, from_day: int, until_day: int, day: int) -> dict:
        """Freeze a deployment."""
        self.check_day(day)
        record = {"deployment_id": deployment_id, "from": from_day, "until": until_day,
                  "day": day}
        self.state["freezes"].append(record)
        self.accept_day(day)
        return dict(record)

    def advise(self, advisory_id, ecosystem, package, ranges, severity, likelihood, day) -> dict:  # pylint: disable=too-many-arguments,too-many-positional-arguments
        """Publish an advisory and open its exposures."""
        self.check_day(day)
        if advisory_id in self.state["advisories"]:
            raise DomainError(409, "already_exists", "exists")
        self.state["advisories"][advisory_id] = {
            "advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": ranges, "severity": severity, "likelihood": likelihood,
            "published_day": day, "exploited_day": None}
        self.accept_day(day)
        self._refresh(day)
        return dict(self.state["advisories"][advisory_id])

    def flag_exploited(self, advisory_id: str, day: int, since=None) -> dict:
        """Flag an advisory exploited."""
        self.check_day(day)
        advisory = self.state["advisories"][advisory_id]
        if advisory.get("withdrawn_day") is not None:
            raise DomainError(409, "withdrawn", "withdrawn")
        if advisory["exploited_day"] is not None:
            raise DomainError(409, "already_exploited", "flagged")
        if since is not None and since < advisory["published_day"]:
            raise DomainError(409, "before_publication", "before publication")
        advisory["exploited_day"] = day if since is None else since
        self.accept_day(day)
        return dict(advisory)

    def amend(self, advisory_id: str, day: int, ranges=None, severity=None) -> dict:
        """Amend an advisory."""
        self.check_day(day)
        advisory = self.state["advisories"][advisory_id]
        if advisory.get("withdrawn_day") is not None:
            raise DomainError(409, "withdrawn", "withdrawn")
        if ranges is not None:
            advisory["ranges"] = ranges
        if severity is not None:
            advisory["severity"] = severity
        advisory["amended_day"] = day
        self.accept_day(day)
        return dict(advisory)

    def withdraw(self, advisory_id: str, day: int) -> dict:
        """Withdraw an advisory."""
        self.check_day(day)
        advisory = self.state["advisories"][advisory_id]
        if advisory.get("withdrawn_day") is not None:
            raise DomainError(409, "withdrawn", "withdrawn")
        advisory["withdrawn_day"] = day
        self.accept_day(day)
        return dict(advisory)

    def accept(self, deployment_id: str, advisory_id: str, until: int, day: int) -> dict:
        """Accept the risk of an open exposure."""
        self.check_day(day)
        if f"{deployment_id}/{advisory_id}" not in self.state["exposures"]:
            raise DomainError(409, "not_exposed", "not exposed")
        self.accept_day(day)
        return {"deployment_id": deployment_id, "advisory_id": advisory_id, "from": day,
                "until": until}

    def scan(self, deployment_id: str, day: int, packages: list) -> dict:
        """Replace what a deployment runs."""
        self.check_day(day)
        for ecosystem, package, version in packages:
            if [ecosystem, package, version] not in self.state["releases"]:
                raise DomainError(409, "unknown_release", "unknown")
        row = self.state["deployments"][deployment_id]
        row["packages"] = [{"ecosystem": e, "package": p, "version": v}
                           for e, p, v in sorted(packages)]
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
                    if (advisory["ecosystem"], advisory["package"]) == \
                            (entry["ecosystem"], entry["package"]) and \
                            _inside(entry["ecosystem"], entry["version"], advisory["ranges"]):
                        key = f"{deployment_id}/{advisory['advisory_id']}"
                        before = self.state["exposures"].get(key)
                        held[key] = {"ecosystem": entry["ecosystem"],
                                     "package": entry["package"], "version": entry["version"],
                                     "opened_day": before["opened_day"] if before else day}
        self.state["exposures"] = held

    def get_deployment(self, deployment_id: str, as_of=None) -> dict:
        """The deployment record."""
        self._check_as_of(as_of)
        return copy.deepcopy(self.state["deployments"][deployment_id])

    def get_advisory(self, advisory_id: str) -> dict:
        """The advisory record."""
        return dict(self.state["advisories"][advisory_id])

    def summary(self, as_of=None, known=None) -> dict:
        """Counts only."""
        self._check_as_of(as_of, known)
        return {"day": self.state["day"], "open_exposures": len(self.state["exposures"]),
                "overdue": 0, "exploited_open": 0, "risk": 0}

    def list_exposures(self, team_id=None, deployment_id=None, ecosystem=None, limit=100,  # pylint: disable=too-many-arguments
                       after=None, as_of=None, known=None) -> dict:
        """Open exposures in order."""
        self._check_as_of(as_of, known)
        rows = []
        for key in sorted(self.state["exposures"], key=lambda k: tuple(k.split("/"))):
            d, a = key.split("/")
            held = self.state["exposures"][key]
            if (team_id is not None and self.team_of(d) != team_id) or \
                    (deployment_id is not None and d != deployment_id) or \
                    (ecosystem is not None and held["ecosystem"] != ecosystem) or \
                    (after is not None and (d, a) <= tuple(after)):
                continue
            rows.append({"deployment_id": d, "advisory_id": a, **held, "via": []})
        return {"exposures": rows[:limit], "has_more": len(rows) > limit}
