"""A stand-in for the HTTP service that the challenge's simulator (`world_<n>.World`) can play
against in-process: each request goes straight to a `Fleet`. It routes only the requests the
simulator makes and checks no tokens, so it measures plans and the domain, not the API."""
from __future__ import annotations

import time
from typing import Callable

from exposure.domain.fleet import DomainError, Fleet


class InProcessService:
    """`world_<n>.World`'s service interface (`reset`, `post`, `get`) over a Fleet."""

    def __init__(self, planner: Callable | None = None):
        self.planner = planner
        self.fleet: Fleet | None = None
        self.calls = 0
        self.slowest = 0.0           # seconds, slowest request
        self.slowest_plan = 0.0      # seconds, slowest POST /plans

    def reset(self, body: dict) -> None:
        """POST /_test/reset."""
        self.fleet = Fleet.from_reset(body)
        if self.planner is not None:
            self.fleet.planner = self.planner

    def post(self, path: str, token: str, body: dict, key: str) -> tuple[int, dict]:  # pylint: disable=unused-argument
        """A POST, answered as (status, JSON body)."""
        started = time.perf_counter()
        try:
            status, answer = self._post(path.strip("/").split("/"), body)
        except DomainError as error:
            status, answer = error.status, {"error": {"code": error.code,
                                                      "message": error.message}}
        spent = time.perf_counter() - started
        self.calls += 1
        self.slowest = max(self.slowest, spent)
        if path == "/plans":
            self.slowest_plan = max(self.slowest_plan, spent)
        return status, answer

    def get(self, path: str, token: str, **params) -> dict:  # pylint: disable=unused-argument
        """A GET's JSON body."""
        self.calls += 1
        fleet, parts = self.fleet, path.strip("/").split("/")
        as_of = int(params["as_of"]) if "as_of" in params else None
        known = int(params["known"]) if "known" in params else None
        if parts == ["exposures"]:
            after = params.get("after")
            return fleet.list_exposures(ecosystem=params.get("ecosystem"),
                                        limit=int(params.get("limit", 100)),
                                        after=tuple(after.split("/")) if after else None,
                                        as_of=as_of, known=known)
        if parts == ["summary"]:
            return fleet.summary(as_of, known)
        if parts[0] == "deployments":
            return {"deployment": fleet.get_deployment(parts[1], as_of)}
        if parts[0] == "advisories":
            return {"advisory": fleet.get_advisory(parts[1])}
        raise ValueError(f"not routed: GET {path}")

    def _post(self, parts: list[str], body: dict) -> tuple[int, dict]:  # pylint: disable=too-many-return-statements
        fleet, day = self.fleet, body.get("day")
        if parts == ["releases"]:
            return 201, {"release": fleet.release(_ecosystem(body), body["package"],
                                                  body["version"], day, body.get("requires"))}
        if parts == ["yanks"]:
            return 200, {"yank": fleet.yank(_ecosystem(body), body["package"], body["version"],
                                            day)}
        if parts == ["freezes"]:
            return 201, {"freeze": fleet.freeze(body["deployment_id"], body["from"],
                                                body["until"], day)}
        if parts == ["advisories"]:
            return 201, {"advisory": fleet.advise(
                body["advisory_id"], _ecosystem(body), body["package"], body["ranges"],
                body["severity"], body["likelihood"], day)}
        if parts == ["plans"]:
            return 201, {"plan": fleet.plan(day, body["slots"])}
        if parts == ["tokens"]:
            fleet.check_day(day)
            fleet.accept_day(day)
            return 200, {"token": {k: v for k, v in body.items() if k != "token"}}
        if parts[0] == "advisories" and parts[2:] == ["exploited"]:
            return 200, {"advisory": fleet.flag_exploited(parts[1], day, body.get("since"))}
        if parts[0] == "advisories" and parts[2:] == ["amendments"]:
            return 200, {"advisory": fleet.amend(parts[1], day, body.get("ranges"),
                                                 body.get("severity"))}
        if parts[0] == "advisories" and parts[2:] == ["withdrawal"]:
            return 200, {"advisory": fleet.withdraw(parts[1], day)}
        if parts == ["acceptances"]:
            return 201, {"acceptance": fleet.accept(body["deployment_id"], body["advisory_id"],
                                                    body["until"], day)}
        if parts[0] == "deployments" and parts[2:] == ["scans"]:
            packages = [(_ecosystem(p), p["package"], p["version"]) for p in body["packages"]]
            return 200, {"deployment": fleet.scan(parts[1], day, packages)}
        if parts[0] == "deployments" and parts[2:] == ["changes"]:
            return 200, {"deployment": fleet.change(parts[1], day, body.get("criticality"),
                                                    body.get("windows"))}
        raise ValueError(f"not routed: POST /{'/'.join(parts)}")


def _ecosystem(row: dict) -> str:
    return row.get("ecosystem", "plain")
