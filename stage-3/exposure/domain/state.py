"""The fleet as a JSON-able document and back (stage-1 spec §13, stage-2 Upgrades). The HTTP
layer wraps it in its own envelope (format, version, digest); this module only owns the
fleet's sections.

`load` reads this stage's document (version 2) or a stage-1 service's (version 1, every
package in `plain`, no yanks or freezes). It checks every field it reads and every
cross-reference, and raises ValueError for anything a `dump` could not have produced."""
from __future__ import annotations

from typing import Any, Callable

from .catalog import Advisory
from .deployments import Deployment
from .exposures import Exposure
from .versions import ECOSYSTEMS, is_range, is_version

SECTIONS_1 = ("highest_day", "teams", "deployments", "releases", "advisories", "exposures",
              "scans", "changes", "plans")
SECTIONS = SECTIONS_1 + ("yanks", "freezes")


def dump(fleet) -> dict:
    """The fleet's state document (version 2)."""
    return {
        "highest_day": fleet.highest_day,
        "teams": list(fleet.team_ids),
        "deployments": [fleet.deployments[d].state() for d in fleet.deployments],
        "releases": [{"ecosystem": e, "package": p, "version": r.version, "day": r.day}
                     for (e, p), releases in fleet.catalog.releases.items()
                     for r in releases.values()],
        "advisories": [a.record() for a in fleet.catalog.advisories.values()],
        "exposures": [e.state() for e in fleet.exposures.closed]
                     + [e.state() for e in fleet.exposures.all_open()],
        "scans": [{**s, "packages": [list(p) for p in s["packages"]]} for s in fleet.scans],
        "changes": [dict(c, windows=None if c["windows"] is None else list(c["windows"]))
                    for c in fleet.changes],
        "plans": [{**p, "upgrades": [dict(u) for u in p["upgrades"]]}
                  for p in fleet.plans.values()],
        "yanks": [dict(y) for y in fleet.catalog.yanks],
        "freezes": [dict(f) for f in fleet.freezes],
    }


def load(cls, document: Any, version: int = 2):
    """The fleet of a state document of `version` 1 or 2. ValueError when it is not one."""
    try:
        if version == 1:
            document = _from_stage_1(document)
        elif version != 2:
            raise ValueError(f"no state document version {version!r}")
        return _load(cls, document)
    except (KeyError, TypeError, AttributeError, IndexError) as error:
        raise ValueError(f"not a fleet state: {error!r}") from error


def _from_stage_1(document: Any) -> dict:
    """A stage-1 document as this stage's: every package in `plain`, no yanks or freezes.
    Only the shape is converted here; `_load` checks everything."""
    _require(isinstance(document, dict) and set(document) == set(SECTIONS_1), "sections")
    plain = "plain"
    converted = dict(document)
    converted["deployments"] = [
        {**row, "packages": [[plain, p, v] for p, v in row["packages"].items()]}
        if isinstance(row, dict) and isinstance(row.get("packages"), dict) else row
        for row in _rows(document, "deployments")]
    converted["releases"] = [_plain(row) for row in _rows(document, "releases")]
    converted["advisories"] = [_plain(row, after="advisory_id")
                               for row in _rows(document, "advisories")]
    converted["exposures"] = [_plain(row, after="advisory_id")
                              for row in _rows(document, "exposures")]
    converted["scans"] = [
        {**row, "packages": [[plain, *p] if isinstance(p, list) else p
                             for p in row["packages"]]}
        if isinstance(row, dict) and isinstance(row.get("packages"), list) else row
        for row in _rows(document, "scans")]
    converted["plans"] = [
        {**row, "upgrades": [_plain(u, after="deployment_id") for u in row["upgrades"]]}
        if isinstance(row, dict) and isinstance(row.get("upgrades"), list) else row
        for row in _rows(document, "plans")]
    converted["yanks"], converted["freezes"] = [], []
    return converted


def _plain(row: Any, after: str | None = None) -> Any:
    """`row` with `"ecosystem": "plain"` (after the field `after`, or first)."""
    if not isinstance(row, dict) or "ecosystem" in row:
        return row
    if after is None or after not in row:
        return {"ecosystem": "plain", **row}
    out = {}
    for name, value in row.items():
        out[name] = value
        if name == after:
            out["ecosystem"] = "plain"
    return out


def _load(cls, document: Any):
    _require(isinstance(document, dict) and set(document) == set(SECTIONS), "sections")
    teams = document["teams"]
    _require(isinstance(teams, list) and all(isinstance(t, str) for t in teams)
             and len(set(teams)) == len(teams), "teams")
    fleet = cls(teams, [_deployment(row, set(teams)) for row in _rows(document, "deployments")])
    _require(len(fleet.deployments) == len(document["deployments"]), "duplicate deployment")
    for row in _rows(document, "releases"):
        _fields(row, {"ecosystem": _is_ecosystem, "package": _is_str,
                      "version": lambda v: is_version(row["ecosystem"], v), "day": _is_day})
        key = (row["ecosystem"], row["package"])
        _require(not fleet.catalog.is_released(key, row["version"]), "release")
        fleet.catalog.add_release(key, row["version"], row["day"])
    for row in _rows(document, "yanks"):
        _fields(row, {"ecosystem": _is_ecosystem, "package": _is_str,
                      "version": lambda v: is_version(row["ecosystem"], v), "day": _is_day})
        key = (row["ecosystem"], row["package"])
        release = fleet.catalog.release_of(key, row["version"])
        _require(release is not None and release.yanked_day is None
                 and release.version == row["version"], "yank")
        fleet.catalog.yank(key, row["version"], row["day"])
    for row in _rows(document, "advisories"):
        fleet.catalog.add_advisory(_advisory(row, fleet))
    for deployment in fleet.deployments.values():
        for key, version in deployment.packages.items():
            _require(fleet.catalog.is_released(key, version), "running an unknown release")
            fleet.runners.setdefault(key, set()).add(deployment.deployment_id)
    for row in _rows(document, "exposures"):
        fleet.exposures.restore(_exposure(row, fleet))
    fleet.scans = [_scan(row, fleet) for row in _rows(document, "scans")]
    fleet.changes = [_change(row, fleet) for row in _rows(document, "changes")]
    for row in _rows(document, "freezes"):
        _fields(row, {"deployment_id": fleet.has_deployment, "from": _is_day,
                      "until": _is_day, "day": _is_day})
        _require(row["day"] <= row["from"] <= row["until"], "freeze days")
        fleet.deployments[row["deployment_id"]].freezes.append((row["from"], row["until"]))
        fleet.freezes.append(dict(row))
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
                  "packages": _is_running, "last_scan_day": _is_optional_day})
    packages = {(e, p): v for e, p, v in row["packages"]}
    _require(len(packages) == len(row["packages"]), "a package listed twice")
    return Deployment(row["deployment_id"], row["team_id"], row["criticality"],
                      list(row["windows"]), packages, row["last_scan_day"])


def _advisory(row: Any, fleet) -> Advisory:
    _fields(row, {"advisory_id": _is_str, "ecosystem": _is_ecosystem, "package": _is_str,
                  "ranges": lambda r: isinstance(r, list) and 1 <= len(r) <= 10
                  and all(is_range(row["ecosystem"], x) for x in r),
                  "severity": lambda s: _is_int(s) and 0 <= s <= 100,
                  "likelihood": lambda s: _is_int(s) and 0 <= s <= 1000,
                  "published_day": _is_day, "exploited_day": _is_optional_day})
    _require(not fleet.has_advisory(row["advisory_id"]), "duplicate advisory")
    return Advisory(row["advisory_id"], row["ecosystem"], row["package"],
                    [dict(r) for r in row["ranges"]], row["severity"], row["likelihood"],
                    row["published_day"], row["exploited_day"])


def _exposure(row: Any, fleet) -> Exposure:
    _fields(row, {"deployment_id": fleet.has_deployment, "advisory_id": fleet.has_advisory,
                  "ecosystem": _is_ecosystem, "package": _is_str,
                  "version": lambda v: is_version(row["ecosystem"], v),
                  "opened_day": _is_day, "fix_by": _is_day, "closed_day": _is_optional_day})
    exposure = Exposure(**row)
    if exposure.closed_day is None:
        deployment = fleet.deployments[exposure.deployment_id]
        _require(exposure.advisory_id not in fleet.exposures.of(exposure.deployment_id)
                 and deployment.packages.get(exposure.key) == exposure.version
                 and exposure.advisory_id in fleet.catalog.covering(exposure.key,
                                                                    exposure.version),
                 "an open exposure that does not hold")
    return exposure


def _scan(row: Any, fleet) -> dict:
    _fields(row, {"deployment_id": fleet.has_deployment, "day": _is_day,
                  "packages": _is_running})
    return {**row, "packages": [list(p) for p in row["packages"]]}


def _change(row: Any, fleet) -> dict:
    _fields(row, {"deployment_id": fleet.has_deployment, "day": _is_day,
                  "criticality": lambda c: c is None or _is_criticality(c),
                  "windows": lambda w: w is None or _is_windows(w)})
    return {**row, "windows": None if row["windows"] is None else list(row["windows"])}


def _plan(row: Any, fleet) -> dict:
    _fields(row, {"day": _is_day, "slots": lambda s: _is_int(s) and 0 <= s <= 1000,
                  "upgrades": lambda u: isinstance(u, list)})
    for upgrade in row["upgrades"]:
        _fields(upgrade, {"deployment_id": fleet.has_deployment, "ecosystem": _is_ecosystem,
                          "package": _is_str,
                          "version": lambda v, u=upgrade: is_version(u["ecosystem"], v)})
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


def _is_ecosystem(value: Any) -> bool:
    return value in ECOSYSTEMS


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


def _is_running(value: Any) -> bool:
    """[[ecosystem, package, version], ...] with valid versions."""
    return isinstance(value, list) and all(
        isinstance(x, list) and len(x) == 3 and _is_ecosystem(x[0]) and _is_str(x[1])
        and is_version(x[0], x[2]) for x in value)
