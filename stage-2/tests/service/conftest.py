"""Checks of the service layer against a stand-in fleet: `service(folder)` builds a service
whose state lives in `folder`, and `call` sends it one request."""
from __future__ import annotations

import json
import pathlib
import re
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from exposure.domain import versions  # noqa: E402
from exposure.service import app as app_module  # noqa: E402
from exposure.service import state as state_module  # noqa: E402
from fake_fleet import FakeFleet  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"
RESET = {
    "teams": [{"team_id": "t1", "token": "team-1"}, {"team_id": "t2", "token": "team-2"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1]}],
    "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
}


PLAIN = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
OTHER = re.compile(r"[0-9][0-9A-Za-z.+~:!-]{0,63}")


def stand_in_order_key(ecosystem: str, text: str) -> tuple:
    """Version keys for these checks: `plain` as the spec orders it; other ecosystems accept
    text that starts with a digit and order it as text. The real orders are the domain's."""
    if ecosystem == "plain" and PLAIN.fullmatch(text):
        return tuple(int(part) for part in text.split("."))
    if ecosystem != "plain" and OTHER.fullmatch(text) and text.isascii():
        return (text,)
    raise ValueError(f"not a {ecosystem} version: {text!r}")


@pytest.fixture(autouse=True)
def fake_fleet(monkeypatch):
    """Every service in these checks uses the stand-in fleet and version keys."""
    monkeypatch.setattr(state_module, "Fleet", FakeFleet)
    monkeypatch.setattr(app_module, "Fleet", FakeFleet)
    monkeypatch.setattr(versions, "order_key", stand_in_order_key, raising=False)


class Client:
    """Sends requests to a service in-process, as the HTTP server would."""

    def __init__(self, folder):
        self.folder = str(folder)
        self.service = app_module.Service(self.folder)
        self.keys = 0

    def restart(self) -> "Client":
        """A new service on the same folder, as after a kill and a start."""
        again = Client(self.folder)
        again.keys = self.keys
        return again

    def call(self, method, path, body=None, token=None, key="auto", query=None, raw=None):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        """One request; returns (status, body)."""
        headers = {}
        if token is not None:
            headers["authorization"] = f"Bearer {token}"
        if method == "POST" and key is not None and not path.startswith("/_test"):
            if key == "auto":
                self.keys += 1
                key = f"k{self.keys}"
            headers["idempotency-key"] = key
        data = raw if raw is not None else (b"" if body is None else json.dumps(body).encode())
        got = self.service.handle(app_module.Request(method, path, query or {}, headers, data))
        return got.status, got.body

    def post(self, path, body, token, key="auto"):
        """POST as `token`."""
        return self.call("POST", path, body, token, key)

    def get(self, path, token, **query):
        """GET as `token`."""
        return self.call("GET", path, None, token, query={k: [v] for k, v in query.items()})


@pytest.fixture
def client(tmp_path):
    """A service reset to the small fleet of `RESET`."""
    made = Client(tmp_path / "data")
    assert made.call("POST", "/_test/reset", RESET) == (204, None)
    return made


def code(answer) -> tuple:
    """(status, error code) of an answer."""
    status, body = answer
    return status, (body or {}).get("error", {}).get("code")
