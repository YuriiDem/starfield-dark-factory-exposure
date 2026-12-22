"""The endpoints of the API: who may call each (§5, decisions D1 and E6), how its path ids are
found, how its body is validated, and what it does to the state.

`run` functions take the state, the caller, the path ids and the validated body (POST) or the
query (GET), and return `(status, response body)`. They raise `ApiError` or `DomainError`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from . import validation as v
from .errors import ApiError, not_found
from .state import State
from .tokens import OPS, team_caller, team_of_caller


@dataclass(frozen=True)
class Endpoint:
    """One method and path of the API."""
    name: str
    method: str
    pattern: tuple[str, ...]          # path segments; "{name}" is a path id
    callers: frozenset[str]           # roles allowed: feed, scanner, ops, team
    run: Callable
    validate: Callable | None = None  # the body validator of a POST
    retried: bool = False             # needs an Idempotency-Key (§12)
    body_ids: tuple[str, ...] = ()    # ids named in the body, checked like path ids once the
                                      # body is valid (decision E6)
    body_check: Callable | None = None  # (state, path ids, body): checks of the body that
                                        # need the state, still at the body step (422)


# ---- path ids -------------------------------------------------------------------------

def find_ids(state: State, caller: str, ids: dict) -> None:
    """404 for a path id that is unknown, or that is another team's deployment to a team."""
    fleet = state.fleet
    if "deployment_id" in ids:
        deployment_id = ids["deployment_id"]
        team = team_of_caller(caller)
        if not v.IDENT.fullmatch(deployment_id) or not fleet.has_deployment(deployment_id) or \
                (team is not None and fleet.team_of(deployment_id) != team):
            raise not_found(f"no deployment {deployment_id!r}")
    if "advisory_id" in ids:
        advisory_id = ids["advisory_id"]
        if not v.IDENT.fullmatch(advisory_id) or not fleet.has_advisory(advisory_id):
            raise not_found(f"no advisory {advisory_id!r}")


# ---- feed -----------------------------------------------------------------------------

def ecosystem_of(body: dict) -> str:
    """The ecosystem a validated body names: `plain` when it names none."""
    return body.get("ecosystem", v.DEFAULT_ECOSYSTEM)


def post_release(state: State, _caller, _ids, body) -> tuple[int, dict]:
    """POST /releases (§6)."""
    release = state.fleet.release(ecosystem_of(body), body["package"], body["version"],
                                  body["day"], requires=body.get("requires"))
    return 201, {"release": release}


def post_yank(state: State, _caller, _ids, body) -> tuple[int, dict]:
    """POST /yanks (stage 2)."""
    yank = state.fleet.yank(ecosystem_of(body), body["package"], body["version"], body["day"])
    return 200, {"yank": yank}


def post_advisory(state: State, _caller, _ids, body) -> tuple[int, dict]:
    """POST /advisories (§7)."""
    advisory = state.fleet.advise(body["advisory_id"], ecosystem_of(body), body["package"],
                                  body["ranges"], body["severity"], body["likelihood"],
                                  body["day"])
    return 201, {"advisory": advisory}


def post_exploited(state: State, _caller, ids, body) -> tuple[int, dict]:
    """POST /advisories/{advisory_id}/exploited (§7; stage 4: `since`)."""
    advisory = state.fleet.flag_exploited(ids["advisory_id"], body["day"],
                                          since=body.get("since"))
    return 200, {"advisory": advisory}


def amendment_ranges(state: State, ids, body) -> None:
    """An amendment's ranges are checked in its advisory's ecosystem (the path names it)."""
    if "ranges" in body:
        ecosystem = state.fleet.catalog.advisories[ids["advisory_id"]].ecosystem
        v.amendment_ranges(body["ranges"], ecosystem)


def post_amendment(state: State, _caller, ids, body) -> tuple[int, dict]:
    """POST /advisories/{advisory_id}/amendments (stage 4)."""
    advisory = state.fleet.amend(ids["advisory_id"], body["day"], ranges=body.get("ranges"),
                                 severity=body.get("severity"))
    return 200, {"advisory": advisory}


def post_withdrawal(state: State, _caller, ids, body) -> tuple[int, dict]:
    """POST /advisories/{advisory_id}/withdrawal (stage 4)."""
    return 200, {"advisory": state.fleet.withdraw(ids["advisory_id"], body["day"])}


def post_acceptance(state: State, _caller, _ids, body) -> tuple[int, dict]:
    """POST /acceptances (stage 4)."""
    acceptance = state.fleet.accept(body["deployment_id"], body["advisory_id"], body["until"],
                                    body["day"])
    return 201, {"acceptance": acceptance}


# ---- scanner and ops ------------------------------------------------------------------

def post_scan(state: State, _caller, ids, body) -> tuple[int, dict]:
    """POST /deployments/{deployment_id}/scans (§8)."""
    packages = [(ecosystem_of(row), row["package"], row["version"])
                for row in body["packages"]]
    return 200, {"deployment": state.fleet.scan(ids["deployment_id"], body["day"], packages)}


def post_change(state: State, _caller, ids, body) -> tuple[int, dict]:
    """POST /deployments/{deployment_id}/changes (§8)."""
    deployment = state.fleet.change(ids["deployment_id"], body["day"],
                                    criticality=body.get("criticality"),
                                    windows=body.get("windows"))
    return 200, {"deployment": deployment}


def post_freeze(state: State, _caller, _ids, body) -> tuple[int, dict]:
    """POST /freezes (stage 2)."""
    freeze = state.fleet.freeze(body["deployment_id"], body["from"], body["until"],
                                body["day"])
    return 201, {"freeze": freeze}


def post_token(state: State, _caller, _ids, body) -> tuple[int, dict]:
    """POST /tokens (§5, decision D6): the day first, then the team, then the token."""
    fleet = state.fleet
    fleet.check_day(body["day"])
    if "team_id" in body:
        if not fleet.has_team(body["team_id"]):
            raise not_found(f"no team {body['team_id']!r}")
        holder, named = team_caller(body["team_id"]), {"team_id": body["team_id"]}
    else:
        holder, named = body["role"], {"role": body["role"]}
    state.tokens.give(holder, body["token"])
    fleet.accept_day(body["day"])
    return 200, {"token": {**named, "day": body["day"]}}


def post_plan(state: State, _caller, _ids, body) -> tuple[int, dict]:
    """POST /plans (§10)."""
    return 201, {"plan": state.fleet.plan(body["day"], body["slots"])}


# ---- reads ----------------------------------------------------------------------------

def get_deployment(state: State, _caller, ids, query) -> tuple[int, dict]:
    """GET /deployments/{deployment_id} (§8; stage 3: `as_of`)."""
    as_of = v.as_of(v.single(query, "as_of"))
    return 200, {"deployment": state.fleet.get_deployment(ids["deployment_id"], as_of=as_of)}


def get_advisory(state: State, _caller, ids, _query) -> tuple[int, dict]:
    """GET /advisories/{advisory_id} (§7)."""
    return 200, {"advisory": state.fleet.get_advisory(ids["advisory_id"])}


def get_summary(state: State, _caller, _ids, query) -> tuple[int, dict]:
    """GET /summary (§11; stage 3: `as_of`; stage 4: `known`, checked after `as_of`)."""
    as_of = v.as_of(v.single(query, "as_of"))
    known = v.known(v.single(query, "known"), as_of)
    return 200, state.fleet.summary(as_of=as_of, known=known)


def get_exposures(state: State, caller, _ids, query) -> tuple[int, dict]:
    """GET /exposures (§9, decisions D12, S-R4, F2 and U-R5): `deployment_id` is checked
    before `limit`, `after`, `ecosystem`, `as_of` and `known`."""
    deployment_id = v.single(query, "deployment_id")
    if deployment_id is not None:
        find_ids(state, caller, {"deployment_id": deployment_id})
    limit = v.limit(v.single(query, "limit"))
    after = v.after(v.single(query, "after"))
    ecosystem = v.ecosystem_filter(v.single(query, "ecosystem"))
    as_of = v.as_of(v.single(query, "as_of"))
    known = v.known(v.single(query, "known"), as_of)
    listed = state.fleet.list_exposures(team_id=team_of_caller(caller),
                                        deployment_id=deployment_id, ecosystem=ecosystem,
                                        limit=limit, after=after, as_of=as_of, known=known)
    return 200, listed


FEED_ONLY = frozenset({"feed"})
OPS_ONLY = frozenset({OPS})
OPS_AND_TEAM = frozenset({OPS, "team"})

ENDPOINTS = (
    Endpoint("release", "POST", ("releases",), FEED_ONLY, post_release, v.release_body, True),
    Endpoint("yank", "POST", ("yanks",), FEED_ONLY, post_yank, v.yank_body, True),
    Endpoint("advisory", "POST", ("advisories",), FEED_ONLY, post_advisory, v.advisory_body,
             True),
    Endpoint("exploited", "POST", ("advisories", "{advisory_id}", "exploited"), FEED_ONLY,
             post_exploited, v.exploited_body, True),
    Endpoint("amendment", "POST", ("advisories", "{advisory_id}", "amendments"), FEED_ONLY,
             post_amendment, v.amendment_body, True, body_check=amendment_ranges),
    Endpoint("withdrawal", "POST", ("advisories", "{advisory_id}", "withdrawal"), FEED_ONLY,
             post_withdrawal, v.withdrawal_body, True),
    Endpoint("scan", "POST", ("deployments", "{deployment_id}", "scans"),
             frozenset({"scanner"}), post_scan, v.scan_body, True),
    Endpoint("change", "POST", ("deployments", "{deployment_id}", "changes"), OPS_ONLY,
             post_change, v.change_body, True),
    Endpoint("freeze", "POST", ("freezes",), OPS_AND_TEAM, post_freeze, v.freeze_body, True,
             body_ids=("deployment_id",)),
    Endpoint("acceptance", "POST", ("acceptances",), OPS_AND_TEAM, post_acceptance,
             v.acceptance_body, True, body_ids=("deployment_id",)),
    Endpoint("token", "POST", ("tokens",), OPS_ONLY, post_token, v.token_body, True),
    Endpoint("plan", "POST", ("plans",), OPS_ONLY, post_plan, v.plan_body, True),
    Endpoint("get_deployment", "GET", ("deployments", "{deployment_id}"), OPS_AND_TEAM,
             get_deployment),
    Endpoint("get_advisory", "GET", ("advisories", "{advisory_id}"), OPS_ONLY, get_advisory),
    Endpoint("summary", "GET", ("summary",), OPS_ONLY, get_summary),
    Endpoint("exposures", "GET", ("exposures",), OPS_AND_TEAM, get_exposures),
)
BY_NAME = {endpoint.name: endpoint for endpoint in ENDPOINTS}


def match(pattern: tuple[str, ...], segments: list[str]) -> dict | None:
    """The path ids of `segments` if they fit `pattern`, else None."""
    if len(pattern) != len(segments):
        return None
    ids = {}
    for part, segment in zip(pattern, segments):
        if part.startswith("{"):
            ids[part[1:-1]] = segment
        elif part != segment:
            return None
    return ids


def route(method: str, segments: list[str]) -> tuple[Endpoint, dict]:
    """The endpoint and path ids of a request: 404 for an unknown path, 405 for a known path
    with another method (decision D2)."""
    allowed = False
    for endpoint in ENDPOINTS:
        ids = match(endpoint.pattern, segments)
        if ids is None:
            continue
        if endpoint.method == method:
            return endpoint, ids
        allowed = True
    if allowed:
        raise ApiError(405, "method_not_allowed", f"{method} is not allowed here")
    raise not_found("no such endpoint")
