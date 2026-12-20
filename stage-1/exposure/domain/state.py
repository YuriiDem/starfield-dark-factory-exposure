"""The fleet as a JSON-able document and back (spec §13). The HTTP layer wraps it in its own
envelope (format, version, digest); this module only owns the fleet's sections.

`load` checks every field it reads and every cross-reference, and raises ValueError for
anything a `dump` could not have produced."""
from __future__ import annotations

from typing import Any, Callable

from .catalog import Advisory
from .deployments import Deployment
from .exposures import Exposure
from .versions import is_range, is_version

SECTIONS = ("highest_day", "teams", "deployments", "releases", "advisories", "exposures",
            "scans", "changes", "plans")


def dump(fleet) -> dict:
    """The fleet's state document."""
    return {
        "highest_day": fleet.highest_day,
        "teams": list(fleet.team_ids),
        "deployments": [fleet.deployments[d].state() for d in fleet.deployments],
        "releases": [{"package": p, "version": v, "day": day}
                     for p, versions in fleet.catalog.releases.items()
                     for v, day in versions.items()],
        "advisories": [a.record() for a in fleet.catalog.advisories.values()],
        "exposures": [e.state() for e in fleet.exposures.closed]
                     + [e.state() for e in fleet.exposures.all_open()],
        "scans": [{**s, "packages": [list(p) for p in s["packages"]]} for s in fleet.scans],
        "changes": [dict(c, windows=None if c["windows"] is None else list(c["windows"]))
                    for c in fleet.changes],
        "plans": [{**p, "upgrades": [dict(u) for u in p["upgrades"]]}
                  for p in fleet.plans.values()],
    }


def load(cls, document: Any):
    """The fleet of a state document. ValueError when it is not one."""
    try:
        return _load(cls, document)
    except (KeyError, TypeError, AttributeError) as error:
        raise ValueError(f"not a fleet state: {error!r}") from error


def _load(cls, document: Any):
    _require(isinstance(document, dict) and set(document) == set(SECTIONS), "sections")
    teams = document["teams"]
    _require(isinstance(teams, list) and all(isinstance(t, str) for t in teams)
             and len(set(teams)) == len(teams), "teams")
    fleet = cls(teams, [_deployment(row, set(teams)) for row in _rows(document, "deployments")])
    _require(len(fleet.deployments) == len(document["deployments"]), "duplicate deployment")
    for row in _rows(document, "releases"):
        _fields(row, {"package": _is_str, "version": is_version, "day": _is_day})
        _require(not fleet.catalog.is_released(row["package"], row["version"]), "release")
        fleet.catalog.add_release(row["package"], row["version"], row["day"])
    for row in _rows(document, "advisories"):
        fleet.catalog.add_advisory(_advisory(row, fleet))
    for deployment in fleet.deployments.values():
        for package, version in deployment.packages.items():
            _require(fleet.catalog.is_released(package, version), "running an unknown release")
            fleet.runners.setdefault(package, set()).add(deployment.deployment_id)
    for row in _rows(document, "exposures"):
        fleet.exposures.restore(_exposure(row, fleet))
    fleet.scans = [_scan(row, fleet) for row in _rows(document, "scans")]
    fleet.changes = [_change(row, fleet) for row in _rows(document, "changes")]
    for row in _rows(document, "plans"):
        plan = _plan(row, fleet)
        _require(plan["day"] not in fleet.plans, "two plans for a day")
        fleet.plans[plan["day"]] = plan
    _require(_is_day(document["highest_day"]), "highest_day")
    fleet.accept_day(document["highest_day"])
    return fleet


# ---- records ------------------------------------------------------------------------------

def _deployment(row: Any, teams: set[str]) -> Deployment:
    _fields(row, {"deployment_id": _is_str, "team_id": teams.__contains__,
                  "criticality": _is_criticality, "windows": _is_windows,
                  "packages": lambda p: isinstance(p, dict) and all(
                      isinstance(k, str) and is_version(v) for k, v in p.items()),
                  "last_scan_day": _is_optional_day})
    return Deployment(row["deployment_id"], row["team_id"], row["criticality"],
                      list(row["windows"]), dict(row["packages"]), row["last_scan_day"])


def _advisory(row: Any, fleet) -> Advisory:
    _fields(row, {"advisory_id": _is_str, "package": _is_str,
                  "ranges": lambda r: isinstance(r, list) and 1 <= len(r) <= 10
                  and all(is_range(x) for x in r),
                  "severity": lambda s: _is_int(s) and 0 <= s <= 100,
                  "likelihood": lambda s: _is_int(s) and 0 <= s <= 1000,
                  "published_day": _is_day, "exploited_day": _is_optional_day})
    _require(not fleet.has_advisory(row["advisory_id"]), "duplicate advisory")
    return Advisory(row["advisory_id"], row["package"], [dict(r) for r in row["ranges"]],
                    row["severity"], row["likelihood"], row["published_day"],
                    row["exploited_day"])


def _exposure(row: Any, fleet) -> Exposure:
    _fields(row, {"deployment_id": fleet.has_deployment, "advisory_id": fleet.has_advisory,
                  "package": _is_str, "version": is_version, "opened_day": _is_day,
                  "fix_by": _is_day, "closed_day": _is_optional_day})
    exposure = Exposure(**row)
    if exposure.closed_day is None:
        deployment = fleet.deployments[exposure.deployment_id]
        _require(exposure.advisory_id not in fleet.exposures.of(exposure.deployment_id)
                 and deployment.packages.get(exposure.package) == exposure.version
                 and exposure.advisory_id in fleet.catalog.covering(exposure.package,
                                                                    exposure.version),
                 "an open exposure that does not hold")
    return exposure


def _scan(row: Any, fleet) -> dict:
    _fields(row, {"deployment_id": fleet.has_deployment, "day": _is_day,
                  "packages": lambda p: isinstance(p, list) and all(
                      isinstance(x, list) and len(x) == 2 and _is_str(x[0])
                      and is_version(x[1]) for x in p)})
    return {**row, "packages": [list(p) for p in row["packages"]]}


def _change(row: Any, fleet) -> dict:
    _fields(row, {"deployment_id": fleet.has_deployment, "day": _is_day,
                  "criticality": lambda c: c is None or _is_criticality(c),
                  "windows": lambda w: w is None or _is_windows(w)})
    return {**row, "windows": None if row["windows"] is None else list(row["windows"])}


def _plan(row: Any, fleet) -> dict:
    _fields(row, {"day": _is_day, "slots": lambda s: _is_int(s) and 0 <= s <= 1000,
                  "upgrades": lambda u: isinstance(u, list) and len(u) <= row["slots"]})
    for upgrade in row["upgrades"]:
        _fields(upgrade, {"deployment_id": fleet.has_deployment, "package": _is_str,
                          "version": is_version})
    return {**row, "upgrades": [dict(u) for u in row["upgrades"]]}


# ---- checks -------------------------------------------------------------------------------

def _rows(document: dict, section: str) -> list:
    rows = document[section]
    _require(isinstance(rows, list), section)
    return rows


def _fields(row: Any, checks: dict[str, Callable[[Any], bool]]) -> None:
    _require(isinstance(row, dict) and set(row) == set(checks), f"fields {sorted(checks)}")
    for name, check in checks.items():
        _require(check(row[name]), f"field {name}")


def _require(condition: bool, what: str) -> None:
    if not condition:
        raise ValueError(f"not a fleet state: {what}")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_str(value: Any) -> bool:
    return isinstance(value, str) and value != ""


def _is_day(value: Any) -> bool:
    return _is_int(value) and value >= 0


def _is_optional_day(value: Any) -> bool:
    return value is None or _is_day(value)


def _is_criticality(value: Any) -> bool:
    return _is_int(value) and 1 <= value <= 5


def _is_windows(value: Any) -> bool:
    return (isinstance(value, list) and value != [] and all(_is_int(w) and 0 <= w <= 6
                                                            for w in value)
            and len(set(value)) == len(value))
