"""Validation of every request body, header and query the service reads (spec §3-§12 and
stages 2 to 4: ecosystems, yanks, freezes, requirements, reading the past, amendments,
withdrawals, late exploit flags, acceptances and reading what was known).

Each `*_body` function takes the parsed JSON body and returns its values, or raises a 422
`validation_failed` `ApiError`. Integers are JSON integers only: booleans, floats (even `5.0`)
and strings are refused (decision D3). A body, or an object inside it, with a field not named
for it is refused (§4).
"""
from __future__ import annotations

import json
import re

from ..domain import versions
from .errors import invalid

PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
DEFAULT_ECOSYSTEM = "plain"
ROLES = ("feed", "scanner")
MOST_RANGES = 10
MOST_REQUIREMENTS = 10
MOST_SLOTS = 1000
MOST_KEY_LENGTH = 200
MOST_LIMIT = 500
DEFAULT_LIMIT = 100


# ---- JSON and its building blocks -----------------------------------------------------

def _no_duplicates(pairs: list) -> dict:
    found = {}
    for name, value in pairs:
        if name in found:
            raise invalid(f"field {name!r} is given twice")
        found[name] = value
    return found


def _no_constant(name: str):
    raise invalid(f"{name} is not JSON")


def parse_json(raw: bytes):
    """The JSON value of a request body. Refuses non-UTF-8, malformed JSON, NaN/Infinity and
    an object with a repeated field."""
    try:
        text = raw.decode("utf-8")
        return json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise invalid("the body is not valid JSON") from None


def fields(value, what: str, required: tuple, optional: tuple = ()) -> dict:
    """`value` as an object with every `required` field and no field beyond `optional`."""
    if not isinstance(value, dict):
        raise invalid(f"{what} must be an object")
    unknown = sorted(set(value) - set(required) - set(optional))
    if unknown:
        raise invalid(f"{what} has unknown fields: {', '.join(unknown)}")
    missing = [name for name in required if name not in value]
    if missing:
        raise invalid(f"{what} misses fields: {', '.join(missing)}")
    return value


def integer(value, name: str, low: int, high: int | None = None) -> int:
    """A JSON integer from `low` to `high` (unbounded when None)."""
    if type(value) is not int:  # pylint: disable=unidiomatic-typecheck  # bool is not an int here
        raise invalid(f"{name} must be an integer")
    if value < low or (high is not None and value > high):
        bound = f"from {low} to {high}" if high is not None else f"{low} or more"
        raise invalid(f"{name} must be {bound}")
    return value


def day(value) -> int:
    """A request's `day`: an integer 0 or more (§3)."""
    return integer(value, "day", 0)


def text(value, name: str, pattern: re.Pattern | None = None) -> str:
    """A non-empty string, matching `pattern` when given."""
    if not isinstance(value, str) or not value:
        raise invalid(f"{name} must be a non-empty string")
    if pattern is not None and not pattern.fullmatch(value):
        raise invalid(f"{name} {value!r} is not well formed")
    return value


def ident(value, name: str) -> str:
    """A team, deployment or advisory id (§3)."""
    return text(value, name, IDENT)


def package(value, name: str = "package") -> str:
    """A package name (§3)."""
    return text(value, name, PACKAGE)


def ecosystem(body: dict) -> str:
    """A body's optional `ecosystem`: absent is `plain`; otherwise one of the four names."""
    value = body.get("ecosystem", DEFAULT_ECOSYSTEM)
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        raise invalid(f"ecosystem must be one of {', '.join(ECOSYSTEMS)}")
    return value


def version(value, in_ecosystem: str, name: str = "version"):
    """A version of `in_ecosystem`, as the domain's comparable key (stage 2, Versions)."""
    if not isinstance(value, str):
        raise invalid(f"{name} must be a string")
    try:
        return versions.order_key(in_ecosystem, value)
    except ValueError:
        raise invalid(f"{name} {value[:80]!r} is not a {in_ecosystem} version") from None


def windows(value) -> list[int]:
    """A non-empty list of distinct integers from 0 to 6, in the order given."""
    if not isinstance(value, list) or not value:
        raise invalid("windows must be a non-empty list")
    for one in value:
        integer(one, "a window", 0, 6)
    if len(set(value)) != len(value):
        raise invalid("windows must be distinct")
    return list(value)


def criticality(value) -> int:
    """A deployment's criticality, 1 to 5."""
    return integer(value, "criticality", 1, 5)


# ---- request bodies -------------------------------------------------------------------

def _named_release(body, optional: tuple = ()) -> str:
    """The fields that name a release (an optional ecosystem, a package and a version) and
    `day`; returns the ecosystem."""
    fields(body, "the body", ("package", "version", "day"), ("ecosystem", *optional))
    in_ecosystem = ecosystem(body)
    package(body["package"])
    version(body["version"], in_ecosystem)
    day(body["day"])
    return in_ecosystem


def _requirements(value, own_package: str, in_ecosystem: str) -> None:
    """A release's `requires` (stage 3, decision F1): at most 10 objects of exactly `package`
    and `range`, each naming another package of the release's ecosystem at most once."""
    if not isinstance(value, list) or len(value) > MOST_REQUIREMENTS:
        raise invalid(f"requires must be a list of at most {MOST_REQUIREMENTS} requirements")
    named = set()
    for index, requirement in enumerate(value):
        what = f"requirement {index}"
        fields(requirement, what, ("package", "range"))
        name = package(requirement["package"], f"{what} package")
        if name == own_package:
            raise invalid(f"{what} names the release's own package")
        if name in named:
            raise invalid(f"{what} names {name!r} a second time")
        named.add(name)
        _range(requirement["range"], index, in_ecosystem, what=f"{what} range")


def release_body(body) -> dict:
    """POST /releases (§6; stage 3: the optional `requires`)."""
    in_ecosystem = _named_release(body, ("requires",))
    if "requires" in body:
        _requirements(body["requires"], body["package"], in_ecosystem)
    return body


def yank_body(body) -> dict:
    """POST /yanks: a release, named as for POST /releases."""
    _named_release(body)
    return body


def _range(value, index: int, in_ecosystem: str, what: str | None = None) -> dict:
    what = what or f"range {index}"
    fields(value, what, ("introduced", "fixed"))
    bounds = {}
    for end in ("introduced", "fixed"):
        if value[end] is not None:
            bounds[end] = version(value[end], in_ecosystem, f"{what} {end}")
    if len(bounds) == 2 and not bounds["introduced"] < bounds["fixed"]:
        raise invalid(f"{what}: introduced must be older than fixed")
    return value


def advisory_body(body) -> dict:
    """POST /advisories (§7)."""
    fields(body, "the body", ("advisory_id", "package", "ranges", "severity", "likelihood",
                              "day"), ("ecosystem",))
    ident(body["advisory_id"], "advisory_id")
    in_ecosystem = ecosystem(body)
    package(body["package"])
    ranges = body["ranges"]
    if not isinstance(ranges, list) or not 1 <= len(ranges) <= MOST_RANGES:
        raise invalid(f"ranges must be a list of 1 to {MOST_RANGES} ranges")
    for index, one in enumerate(ranges):
        _range(one, index, in_ecosystem)
    integer(body["severity"], "severity", 0, 100)
    integer(body["likelihood"], "likelihood", 0, 1000)
    day(body["day"])
    return body


def exploited_body(body) -> dict:
    """POST /advisories/{id}/exploited (§7; stage 4: the optional `since`, a day from 0 to
    the flag's `day`)."""
    fields(body, "the body", ("day",), ("since",))
    today = day(body["day"])
    if "since" in body:
        integer(body["since"], "since", 0, today)
    return body


def amendment_body(body) -> dict:
    """POST /advisories/{id}/amendments (stage 4): `day` and at least one of `ranges` and
    `severity`, each as in §7. The ranges are checked in the advisory's ecosystem by the
    endpoint, which knows it."""
    fields(body, "the body", ("day",), ("ranges", "severity"))
    day(body["day"])
    if "ranges" not in body and "severity" not in body:
        raise invalid("an amendment needs ranges or severity")
    if "ranges" in body and (not isinstance(body["ranges"], list)
                             or not 1 <= len(body["ranges"]) <= MOST_RANGES):
        raise invalid(f"ranges must be a list of 1 to {MOST_RANGES} ranges")
    if "severity" in body:
        integer(body["severity"], "severity", 0, 100)
    return body


def amendment_ranges(ranges: list, in_ecosystem: str) -> None:
    """An amendment's ranges, in its advisory's ecosystem."""
    for index, one in enumerate(ranges):
        _range(one, index, in_ecosystem)


def withdrawal_body(body) -> dict:
    """POST /advisories/{id}/withdrawal (stage 4): `day` only."""
    fields(body, "the body", ("day",))
    day(body["day"])
    return body


def acceptance_body(body) -> dict:
    """POST /acceptances (stage 4): `until` at least `day`."""
    fields(body, "the body", ("deployment_id", "advisory_id", "until", "day"))
    ident(body["deployment_id"], "deployment_id")
    ident(body["advisory_id"], "advisory_id")
    integer(body["until"], "until", day(body["day"]))
    return body


def scan_body(body) -> dict:
    """POST /deployments/{id}/scans (§8). A package (ecosystem and name) listed twice is
    refused, whatever its versions."""
    fields(body, "the body", ("day", "packages"))
    day(body["day"])
    listed = body["packages"]
    if not isinstance(listed, list):
        raise invalid("packages must be a list")
    seen = set()
    for index, one in enumerate(listed):
        fields(one, f"package entry {index}", ("package", "version"), ("ecosystem",))
        named = (ecosystem(one), package(one["package"]))
        version(one["version"], named[0])
        if named in seen:
            raise invalid(f"package {named[0]} {named[1]} is listed twice")
        seen.add(named)
    return body


def change_body(body) -> dict:
    """POST /deployments/{id}/changes (§8): `day` and at least one of `criticality` and
    `windows`."""
    fields(body, "the body", ("day",), ("criticality", "windows"))
    day(body["day"])
    if "criticality" not in body and "windows" not in body:
        raise invalid("a change needs criticality or windows")
    if "criticality" in body:
        criticality(body["criticality"])
    if "windows" in body:
        windows(body["windows"])
    return body


def token_body(body) -> dict:
    """POST /tokens (§5, decision D6): `token`, `day` and exactly one of `team_id` and
    `role` (feed or scanner)."""
    fields(body, "the body", ("token", "day"), ("team_id", "role"))
    text(body["token"], "token")
    day(body["day"])
    if ("team_id" in body) == ("role" in body):
        raise invalid("name exactly one of team_id and role")
    if "team_id" in body:
        ident(body["team_id"], "team_id")
    elif body["role"] not in ROLES:
        raise invalid(f"role must be one of {', '.join(ROLES)}")
    return body


def freeze_body(body) -> dict:
    """POST /freezes (stage 2, decision E6): `from` at least `day`, `until` at least
    `from`."""
    fields(body, "the body", ("deployment_id", "from", "until", "day"))
    ident(body["deployment_id"], "deployment_id")
    today = day(body["day"])
    start = integer(body["from"], "from", today)
    integer(body["until"], "until", start)
    return body


def plan_body(body) -> dict:
    """POST /plans (§10)."""
    fields(body, "the body", ("day", "slots"))
    day(body["day"])
    integer(body["slots"], "slots", 0, MOST_SLOTS)
    return body


def reset_body(body) -> dict:
    """POST /_test/reset (§4, decision D5)."""
    fields(body, "the body", ("teams", "deployments", "feed_token", "scanner_token",
                              "ops_token"))
    teams, deployments = body["teams"], body["deployments"]
    if not isinstance(teams, list) or not isinstance(deployments, list):
        raise invalid("teams and deployments must be lists")
    tokens = [text(body[f"{role}_token"], f"{role}_token")
              for role in ("feed", "scanner", "ops")]
    team_ids = set()
    for index, team in enumerate(teams):
        fields(team, f"team {index}", ("team_id", "token"))
        team_ids.add(ident(team["team_id"], "team_id"))
        tokens.append(text(team["token"], "token"))
    if len(team_ids) != len(teams):
        raise invalid("team ids must be unique")
    if len(set(tokens)) != len(tokens):
        raise invalid("tokens must be unique")
    deployment_ids = set()
    for index, row in enumerate(deployments):
        fields(row, f"deployment {index}", ("deployment_id", "team_id", "criticality",
                                            "windows"))
        deployment_ids.add(ident(row["deployment_id"], "deployment_id"))
        if row["team_id"] not in team_ids:
            raise invalid(f"deployment {index} names a team that is not listed")
        criticality(row["criticality"])
        windows(row["windows"])
    if len(deployment_ids) != len(deployments):
        raise invalid("deployment ids must be unique")
    return body


# ---- headers and queries --------------------------------------------------------------

def idempotency_key(value: str | None) -> str:
    """The `Idempotency-Key` header: 1 to 200 characters (§12)."""
    if value is None or not 1 <= len(value) <= MOST_KEY_LENGTH:
        raise invalid(f"Idempotency-Key must be 1 to {MOST_KEY_LENGTH} characters")
    return value


def single(query: dict, name: str) -> str | None:
    """A query parameter given at most once (decision D12)."""
    values = query.get(name)
    if values is None:
        return None
    if len(values) != 1:
        raise invalid(f"{name} is given more than once")
    return values[0]


def limit(value: str | None) -> int:
    """`limit`: decimal digits, 1 to 500, default 100 (§9)."""
    if value is None:
        return DEFAULT_LIMIT
    if not value.isascii() or not value.isdigit() or not 1 <= int(value) <= MOST_LIMIT:
        raise invalid(f"limit must be an integer from 1 to {MOST_LIMIT}")
    return int(value)


def ecosystem_filter(value: str | None) -> str | None:
    """`ecosystem` of GET /exposures: one of the four, or absent."""
    if value is not None and value not in ECOSYSTEMS:
        raise invalid(f"ecosystem must be one of {', '.join(ECOSYSTEMS)}")
    return value


def as_of(value: str | None) -> int | None:
    """`as_of` (stage 3): a day, written in decimal digits. Whether it lies between the
    history's first day and the highest accepted day is the domain's check (decision F2)."""
    if value is None:
        return None
    if not value.isascii() or not value.isdigit():
        raise invalid("as_of must be a day: an integer from 0 to the highest accepted day")
    return int(value)


def known(value: str | None, with_as_of: int | None) -> int | None:
    """`known` (stage 4): a day, in decimal digits, only together with `as_of`. Whether it
    lies from `as_of` to the highest accepted day is the domain's check."""
    if value is None:
        return None
    if with_as_of is None:
        raise invalid("known needs as_of")
    if not value.isascii() or not value.isdigit():
        raise invalid("known must be a day from as_of to the highest accepted day")
    return int(value)


def after(value: str | None) -> tuple[str, str] | None:
    """`after`: `<deployment_id>/<advisory_id>` (§9)."""
    if value is None:
        return None
    parts = value.split("/")
    if len(parts) != 2 or not all(IDENT.fullmatch(part) for part in parts):
        raise invalid("after must be <deployment_id>/<advisory_id>")
    return parts[0], parts[1]
