"""The fleet as a JSON-able document and back (stage-1 spec §13, stage-4 Upgrades). The HTTP
layer wraps it in its own envelope (format, version, digest); this module only owns the
fleet's sections.

This stage's document (version 4) holds the facts: deployments with their settings and their
scans by moment, releases, yanks, advisories with their revisions, withdrawal and exploit
flag, acceptances, changes, freezes, plans, and the sequence numbers. It also holds each
deployment's timeline (its exposures), which derives from the facts: storing it spares a
load from replaying every deployment.

`load` also reads a stage-3 service's document (version 3). It was never amended or
withdrawn and has no acceptances; its scans and publications get sequence numbers in day
order. No scan may then be dated, and no read of what was known may name a day, before its
highest day. Earlier stages' documents are not read here. `load` checks every field it reads
and raises ValueError for anything a `dump` could not have produced."""
from __future__ import annotations

from typing import Any, Callable

from .catalog import Advisory
from .deployments import Deployment
from .versions import ECOSYSTEMS, is_range, is_version

SECTIONS_3 = ("highest_day", "teams", "deployments", "releases", "advisories", "exposures",
              "scans", "changes", "plans", "yanks", "freezes", "history")
SECTIONS = ("highest_day", "teams", "deployments", "releases", "yanks", "advisories",
            "acceptances", "changes", "freezes", "plans", "sequence", "timelines")


def dump(fleet) -> dict:
    """The fleet's state document (version 4)."""
    return {
        "highest_day": fleet.highest_day,
        "teams": list(fleet.team_ids),
        "deployments": [fleet.deployments[d].state() for d in fleet.deployments],
        "releases": [{"ecosystem": e, "package": p, "version": r.version, "day": r.day,
                      "requires": [{"package": q["package"], "range": dict(q["range"])}
                                   for q in r.requires]}
                     for (e, p), releases in fleet.catalog.releases.items()
                     for r in releases.values()],
        "yanks": [dict(y) for y in fleet.catalog.yanks],
        "advisories": [_advisory_state(a) for a in fleet.catalog.advisories.values()],
        "acceptances": [[d, a, start, until, seq]
                        for (d, a), rows in sorted(fleet.acceptances.items())
                        for start, until, seq in rows],
        "changes": [dict(c, windows=None if c["windows"] is None else list(c["windows"]))
                    for c in fleet.changes],
        "freezes": [dict(f) for f in fleet.freezes],
        "plans": [{**p, "upgrades": [dict(u) for u in p["upgrades"]]}
                  for p in fleet.plans.values()],
        "sequence": {"seq": fleet.seq, "jumps": [list(j) for j in fleet.jumps],
                     "history_floor": fleet.history_floor, "scan_floor": fleet.scan_floor,
                     "known_floor": fleet.known_floor},
        "timelines": {d: t.state() for d, t in sorted(fleet.timelines.items())},
    }


def _advisory_state(advisory: Advisory) -> dict:
    return {"advisory_id": advisory.advisory_id, "ecosystem": advisory.ecosystem,
            "package": advisory.package, "likelihood": advisory.likelihood,
            "exploited_day": advisory.exploited_day, "flag_seq": advisory.flag_seq,
            "amended_day": advisory.amended_day,
            "revisions": [[d, s, [dict(r) for r in ranges], severity]
                          for d, s, ranges, severity in advisory.revisions],
            "withdrawn": None if advisory.withdrawn is None else list(advisory.withdrawn)}


def load(cls, document: Any, version: int = 4):
    """The fleet of a state document of `version` 3 or 4. ValueError when it is not one."""
    try:
        if version == 3:
            document = _from_stage_3(document)
        elif version != 4:
            raise ValueError(f"no state document version {version!r}")
        fleet = _load(cls, document)
        fleet.restored(document["timelines"])
        return fleet
    except (KeyError, TypeError, AttributeError, IndexError) as error:
        raise ValueError(f"not a fleet state: {error!r}") from error


def _from_stage_3(document: Any) -> dict:  # pylint: disable=too-many-locals
    """A stage-3 document as this stage's facts: its scans (in their order) and the
    advisories' publications and exploit flags numbered in day order, every advisory never
    amended or withdrawn, no acceptances, and the floors of scans and of reads of what was
    known at its highest day. Only the shape is converted here; `_load` checks the rest."""
    _require(isinstance(document, dict) and set(document) == set(SECTIONS_3), "sections")
    highest = document["highest_day"]
    events = []                           # (day, kind, position, row): kinds in day order
    for position, row in enumerate(_rows(document, "scans")):
        _fields(row, {"deployment_id": _is_str, "day": _is_day, "packages": _is_running})
        events.append((row["day"], 1, position, row))
    for position, row in enumerate(_rows(document, "advisories")):
        _require(isinstance(row, dict) and _is_day(row.get("published_day")), "advisory")
        events.append((row["published_day"], 0, position, row))
    scans: dict[str, list] = {}
    revision_of: dict[str, list] = {}
    seq = 0
    for day, kind, _, row in sorted(events, key=lambda e: e[:3]):
        seq += 1
        if kind == 1:
            scans.setdefault(row["deployment_id"], []).append(
                [day, seq, [list(p) for p in row["packages"]]])
        else:
            revision_of[row["advisory_id"]] = [day, seq, row["ranges"], row["severity"]]
    advisories = []
    for row in _rows(document, "advisories"):
        exploited = row["exploited_day"]
        flag_seq = None
        if exploited is not None:
            seq += 1
            flag_seq = seq
        advisories.append({
            "advisory_id": row["advisory_id"], "ecosystem": row["ecosystem"],
            "package": row["package"], "likelihood": row["likelihood"],
            "exploited_day": exploited, "flag_seq": flag_seq, "amended_day": None,
            "revisions": [revision_of[row["advisory_id"]]], "withdrawn": None})
    deployments = []
    for row in _rows(document, "deployments"):
        _require(isinstance(row, dict) and "deployment_id" in row and "settings" in row,
                 "deployment")
        deployments.append({"deployment_id": row["deployment_id"], "team_id": row["team_id"],
                            "settings": row["settings"],
                            "scans": scans.get(row["deployment_id"], [])})
    _require(set(scans) <= {row["deployment_id"] for row in deployments},
             "a scan of an unknown deployment")
    history = document["history"]
    _require(isinstance(history, dict) and _is_day(history.get("floor")), "history")
    return {"highest_day": highest, "teams": document["teams"], "deployments": deployments,
            "releases": document["releases"], "yanks": document["yanks"],
            "advisories": advisories, "acceptances": [], "changes": document["changes"],
            "freezes": document["freezes"], "plans": document["plans"],
            "sequence": {"seq": seq, "jumps": [], "history_floor": history["floor"],
                         "scan_floor": highest, "known_floor": highest},
            "timelines": None}                  # worked out from the facts on load


def _load(cls, document: Any):  # pylint: disable=too-many-locals,too-many-branches
    _require(isinstance(document, dict) and set(document) == set(SECTIONS), "sections")
    highest = document["highest_day"]
    _require(_is_day(highest), "highest_day")
    teams = document["teams"]
    _require(isinstance(teams, list) and all(isinstance(t, str) for t in teams)
             and len(set(teams)) == len(teams), "teams")
    fleet = cls(teams, [_deployment(row, set(teams)) for row in _rows(document, "deployments")])
    _require(len(fleet.deployments) == len(document["deployments"]), "duplicate deployment")
    for row in _rows(document, "releases"):
        _fields(row, {"ecosystem": _is_ecosystem, "package": _is_str,
                      "version": lambda v: is_version(row["ecosystem"], v), "day": _is_day,
                      "requires": lambda r: _is_requires(row["ecosystem"], row["package"], r)})
        key = (row["ecosystem"], row["package"])
        _require(not fleet.catalog.is_released(key, row["version"]), "release")
        fleet.catalog.add_release(key, row["version"], row["day"], row["requires"])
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
        for _, _, packages in deployment.scans:
            for key, version in packages.items():
                _require(fleet.catalog.is_released(key, version), "running an unknown release")
    for row in _rows(document, "acceptances"):
        _require(isinstance(row, list) and len(row) == 5 and fleet.has_deployment(row[0])
                 and fleet.has_advisory(row[1]) and all(_is_day(x) for x in row[2:])
                 and row[2] <= row[3], "acceptance")
        fleet.acceptances.setdefault((row[0], row[1]), []).append(tuple(row[2:]))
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
    _sequence(fleet, document["sequence"], highest)
    return fleet


def _sequence(fleet, sequence: Any, highest: int) -> None:
    _fields(sequence, {"seq": _is_day, "jumps": lambda j: isinstance(j, list) and all(
        isinstance(x, list) and len(x) == 2 and _is_day(x[0]) and _is_day(x[1]) for x in j),
        "history_floor": lambda f: _is_day(f) and f <= highest,
        "scan_floor": lambda f: _is_day(f) and f <= highest,
        "known_floor": lambda f: _is_day(f) and f <= highest})
    jumps = [tuple(j) for j in sequence["jumps"]]
    _require(jumps == sorted(jumps) and all(day <= highest and seq <= sequence["seq"]
                                            for day, seq in jumps), "jumps")
    fleet.seq, fleet.jumps = sequence["seq"], jumps
    fleet.history_floor = sequence["history_floor"]
    fleet.scan_floor, fleet.known_floor = sequence["scan_floor"], sequence["known_floor"]
    fleet._highest = highest                    # pylint: disable=protected-access


# ---- records ------------------------------------------------------------------------------

def _deployment(row: Any, teams: set[str]) -> Deployment:
    _fields(row, {"deployment_id": _is_str, "team_id": teams.__contains__,
                  "settings": lambda s: isinstance(s, list) and s != [] and all(
                      isinstance(x, list) and len(x) == 3 and _is_day(x[0])
                      and _is_criticality(x[1]) and _is_windows(x[2]) for x in s),
                  "scans": lambda s: isinstance(s, list) and all(
                      isinstance(x, list) and len(x) == 3 and _is_day(x[0]) and _is_day(x[1])
                      and _is_running(x[2]) for x in s)})
    settings = [(d, c, list(w)) for d, c, w in row["settings"]]
    _require([d for d, _, _ in settings] == sorted(d for d, _, _ in settings), "settings")
    _, criticality, windows = settings[-1]
    deployment = Deployment(row["deployment_id"], row["team_id"], criticality, list(windows),
                            settings=settings)
    for day, seq, packages in row["scans"]:
        running = {(e, p): v for e, p, v in packages}
        _require(len(running) == len(packages), "a package listed twice")
        deployment.scanned(day, seq, running)
    return deployment


def _advisory(row: Any, fleet) -> Advisory:
    _fields(row, {"advisory_id": _is_str, "ecosystem": _is_ecosystem, "package": _is_str,
                  "likelihood": lambda s: _is_int(s) and 0 <= s <= 1000,
                  "exploited_day": _is_optional_day, "flag_seq": _is_optional_day,
                  "amended_day": _is_optional_day,
                  "revisions": lambda r: isinstance(r, list) and r != [] and all(
                      isinstance(x, list) and len(x) == 4 and _is_day(x[0]) and _is_day(x[1])
                      and isinstance(x[2], list) and 1 <= len(x[2]) <= 10
                      and all(is_range(row["ecosystem"], y) for y in x[2])
                      and _is_int(x[3]) and 0 <= x[3] <= 100 for x in r),
                  "withdrawn": lambda w: w is None or (
                      isinstance(w, list) and len(w) == 2 and all(_is_day(x) for x in w))})
    _require(not fleet.has_advisory(row["advisory_id"]), "duplicate advisory")
    _require((row["exploited_day"] is None) == (row["flag_seq"] is None), "exploit flag")
    first = row["revisions"][0]
    advisory = Advisory(row["advisory_id"], row["ecosystem"], row["package"],
                        [dict(r) for r in first[2]], first[3], row["likelihood"], first[0],
                        row["exploited_day"], amended_day=row["amended_day"],
                        flag_seq=row["flag_seq"])
    for day, seq, ranges, severity in row["revisions"]:
        advisory.revise(day, seq, ranges, severity)
    advisory.withdrawn = None if row["withdrawn"] is None else tuple(row["withdrawn"])
    return advisory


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


def _is_pairs(value: Any) -> bool:
    return isinstance(value, list) and all(
        isinstance(x, list) and len(x) == 2 and _is_int(x[0]) and _is_int(x[1]) for x in value)


def _is_requires(ecosystem: str, package: str, value: Any) -> bool:
    if not isinstance(value, list) or len(value) > 10:
        return False
    names = [r.get("package") if isinstance(r, dict) else None for r in value]
    return package not in names and len(set(names)) == len(names) and all(
        isinstance(r, dict) and set(r) == {"package", "range"} and _is_str(r["package"])
        and is_range(ecosystem, r["range"]) for r in value)


def _is_running(value: Any) -> bool:
    """[[ecosystem, package, version], ...] with valid versions."""
    return isinstance(value, list) and all(
        isinstance(x, list) and len(x) == 3 and _is_ecosystem(x[0]) and _is_str(x[1])
        and is_version(x[0], x[2]) for x in value)
