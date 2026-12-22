"""The request pipeline: routing, the checks of §4 in their order, retries (§12), the test
endpoints (§4, §13) and durability (§2).

A request is checked in this order, and the first failure is the response: the route (404 /
405), the token (401), what the caller may do (403), the ids in the path (404), the body and
the `Idempotency-Key` (422), ids named in the body (404, decision E6), a repeated key (the first response again, or 409
`idempotency_key_reuse`), then `stale_time` and the state the request needs, which the domain
checks in that order. Every response from the repeat step on is recorded and journaled.

One lock serialises every read and change of the state; the journal's `fsync` happens outside
it, so concurrent requests share one disk flush.
"""
from __future__ import annotations

import copy
import json
import os
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from urllib.parse import unquote

from ..domain.errors import DomainError
from ..domain.fleet import Fleet
from . import dashboard, memory, validation
from .endpoints import BY_NAME, Endpoint, find_ids, route
from .errors import ApiError, invalid, not_found
from .journal import Journal
from .retries import Record, Retries, body_digest
from .state import State, canonical, seal
from .tokens import Tokens, role_of

SLOW_REQUEST = 0.25        # seconds; slower answers are logged with where the time went
CHECKPOINT_EVERY = 4000    # journal lines between checkpoints: each one writes 15-30 MB at
                           # full volume, and a restart replays at most this many lines
BEARER = "bearer "          # the scheme is case-insensitive (RFC 9110 §11.1)


@dataclass
class Request:
    """An HTTP request as the pipeline reads it."""
    method: str
    path: str
    query: dict = field(default_factory=dict)       # name -> [values]
    headers: dict = field(default_factory=dict)     # lower-case name -> value
    body: bytes = b""


@dataclass
class Response:
    """An HTTP response: a status and a JSON body, no body, or `raw` bytes of
    `content_type` (the dashboard's files)."""
    status: int
    body: dict | None = None
    raw: bytes | None = None
    content_type: str = "application/json"
    headers: dict = field(default_factory=dict)


def empty_state() -> State:
    """The state before the first reset: no teams, no tokens."""
    return State(Fleet.from_reset({"teams": [], "deployments": []}), Tokens({}, set()),
                 Retries())


def segments_of(path: str) -> list[str]:
    """The decoded segments of a path: `/deployments/d1/scans` -> [deployments, d1, scans]."""
    if not path.startswith("/"):
        raise not_found("no such endpoint")
    return [unquote(part) for part in path[1:].split("/")]


def execute(state: State, endpoint: Endpoint, caller: str, ids: dict, body) -> Response:
    """Run a validated request against the state; a refusal is a response too."""
    try:
        status, answer = endpoint.run(state, caller, ids, body)
        return Response(status, answer)
    except (ApiError, DomainError) as refusal:
        return Response(refusal.status, {"error": {"code": refusal.code,
                                                   "message": refusal.message}})


class Service:
    """The service: its state, its journal and the request pipeline."""

    def __init__(self, folder: str):
        self.lock = threading.Lock()
        self.assets = dashboard.load_assets()
        self.journal = Journal(folder)
        self.state = self._load()
        memory.settle()

    # ---- start: rebuild the state from disk ---------------------------------------------

    def _load(self) -> State:
        document, checkpoint, lines = self.journal.load()
        state = State.from_document(document) if document is not None else empty_state()
        replayed_from = 0
        if checkpoint is not None:
            state.fleet = Fleet.from_state(checkpoint["state"]["fleet"])
            state.tokens = Tokens.from_state(checkpoint["state"]["tokens"])
            replayed_from = checkpoint["seq"]
        for line in lines:
            state.retries.remember(line["caller"], line["key"], Record(
                line["path"], line["digest"], line["status"], line["response"]))
            if line["seq"] > replayed_from:
                again = execute(state, BY_NAME[line["endpoint"]], line["caller"], line["ids"],
                                line["body"])
                if (again.status, again.body) != (line["status"], line["response"]):
                    print(f"journal line {line['seq']} replayed as {again.status}, first "
                          f"{line['status']}", file=sys.stderr)
        state.fleet.prepare_reads()        # reads of the past cost nothing extra later
        return state

    # ---- the pipeline -------------------------------------------------------------------

    def handle(self, request: Request) -> Response:
        """Answer one request."""
        try:
            segments = segments_of(request.path)
            if segments[0] == "dashboard":
                return self._dashboard(request, segments[1:])
            if segments[0] in ("health", "_test"):
                return self._outside_api(request, segments)
            endpoint, ids = route(request.method, segments)
            started = time.monotonic()
            with self.lock:
                locked = time.monotonic()
                response, seq = self._serve(endpoint, ids, request)
            served = time.monotonic()
            self.journal.sync(seq)
            done = time.monotonic()
            if done - started > SLOW_REQUEST:
                print(f"slow {request.method} {request.path}: {done - started:.3f} s (lock wait "
                      f"{locked - started:.3f}, work {served - locked:.3f}, disk "
                      f"{done - served:.3f})", file=sys.stderr, flush=True)
            return response
        except ApiError as refusal:
            return Response(refusal.status, refusal.body())
        except Exception:  # pylint: disable=broad-exception-caught
            traceback.print_exc()
            return Response(500, {"error": {"code": "internal_error",
                                            "message": "the service failed"}})

    def _caller(self, request: Request) -> str:
        header = request.headers.get("authorization")
        scheme_ok = header is not None and header[:len(BEARER)].lower() == BEARER
        token = header[len(BEARER):] if scheme_ok else None
        caller = self.state.tokens.caller(token)
        if caller is None:
            raise ApiError(401, "unauthenticated", "a known bearer token is required")
        return caller

    def _serve(self, endpoint: Endpoint, ids: dict, request: Request) -> tuple[Response, int]:
        """The checks of §4 in order, then the request; returns the response and the journal
        line it must wait for. Call under the lock."""
        state = self.state
        caller = self._caller(request)
        if role_of(caller) not in endpoint.callers:
            raise ApiError(403, "forbidden", "this caller may not make this request")
        find_ids(state, caller, ids)
        if endpoint.validate is None:
            return execute(state, endpoint, caller, ids, request.query), self.journal.flushed
        body = endpoint.validate(validation.parse_json(request.body))
        key = validation.idempotency_key(request.headers.get("idempotency-key"))
        if endpoint.body_check is not None:
            endpoint.body_check(state, ids, body)
        find_ids(state, caller, {name: body[name] for name in endpoint.body_ids})
        digest = body_digest(body)
        first = state.retries.find(caller, key, request.path, digest)
        if first is not None:
            return Response(first.status, first.response), self.journal.flushed
        response = execute(state, endpoint, caller, ids, copy.deepcopy(body))
        seq = self.journal.append({
            "endpoint": endpoint.name, "caller": caller, "key": key, "path": request.path,
            "ids": ids, "body": body, "digest": digest, "status": response.status,
            "response": response.body})
        state.retries.remember(caller, key, Record(request.path, digest, response.status,
                                                   response.body))
        if seq % CHECKPOINT_EVERY == 0:
            self._checkpoint(seq)
        if seq % memory.SETTLE_EVERY == 0:
            memory.settle()
        return response, seq

    def _checkpoint(self, seq: int) -> None:
        state = self.state
        if hasattr(os, "fork"):
            self.journal.checkpoint_in_child(seq, lambda: {
                "fleet": state.fleet.to_state(), "tokens": state.tokens.to_state()})
            return
        # Without fork: `to_state` returns fresh objects (the Fleet contract), so they are
        # written out in the background while later requests change the fleet.
        snapshot = {"fleet": state.fleet.to_state(), "tokens": state.tokens.to_state()}
        threading.Thread(target=self.journal.checkpoint,
                         args=(self.journal.generation, seq, snapshot), daemon=True).start()

    # ---- /health and /_test/ ------------------------------------------------------------

    def _outside_api(self, request: Request, segments: list[str]) -> Response:
        routes = {("health",): ("GET", self._health),
                  ("_test", "reset"): ("POST", self._reset),
                  ("_test", "export"): ("GET", self._export),
                  ("_test", "import"): ("POST", self._import)}
        found = routes.get(tuple(segments))
        if found is None:
            raise not_found("no such endpoint")
        method, serve = found
        if request.method != method:
            raise ApiError(405, "method_not_allowed", f"{request.method} is not allowed here")
        return serve(request)

    def _dashboard(self, request: Request, rest: list[str]) -> Response:
        found = self.assets.get(tuple(rest))
        if found is None:
            raise not_found("no such page")
        if request.method != "GET":
            raise ApiError(405, "method_not_allowed", f"{request.method} is not allowed here")
        data, kind = found
        return Response(200, raw=data, content_type=kind, headers=dashboard.HEADERS)

    def _health(self, _request: Request) -> Response:
        return Response(200, {"status": "ok"})

    def _reset(self, request: Request) -> Response:
        body = validation.reset_body(validation.parse_json(request.body))
        state = State.from_reset(body)
        with self.lock:
            self.journal.rebase([canonical(state.to_document())])
            self.state = state
        memory.start_over()
        return Response(204)

    def _export(self, _request: Request) -> Response:
        with self.lock:
            document = self.state.sections()
            seq = self.journal.flushed
        self.journal.sync(seq)
        return Response(200, seal(document))

    def _import(self, request: Request) -> Response:
        document = validation.parse_json(request.body)
        try:
            state = State.from_document(document)
        except ValueError as error:
            raise invalid(f"not a document this service exported: {error}") from None
        state.fleet.prepare_reads()
        with self.lock:
            self.journal.rebase([json.dumps(document, separators=(",", ":"),
                                            ensure_ascii=False).encode("utf-8")])
            self.state = state
        memory.start_over()
        return Response(204)
