"""Routing, callers, the check order of §4 and body validation."""
import pytest
from conftest import FEED, OPS, SCANNER, code

from exposure.service.app import Request

RELEASE = {"package": "libz", "version": "1.0.0", "day": 0}


def test_health_needs_no_token(client):
    assert client.call("GET", "/health") == (200, {"status": "ok"})


def test_unknown_route_and_wrong_method(client):
    assert code(client.call("GET", "/nothing", token=OPS)) == (404, "not_found")
    assert code(client.call("GET", "/releases", token=FEED)) == (405, "method_not_allowed")
    assert code(client.call("GET", "/deployments/d1/scans/", token=OPS)) == (404, "not_found")


def summary_with(client, authorization):
    return client.service.handle(Request("GET", "/summary", {},
                                         {"authorization": authorization})).status


def test_the_bearer_scheme_is_case_insensitive(client):
    for scheme in ("Bearer", "bearer", "BEARER", "BeArEr"):
        assert summary_with(client, f"{scheme} {OPS}") == 200
    for other in (f"Basic {OPS}", OPS, f"Bearer{OPS}", f"Bearer  {OPS}"):
        assert summary_with(client, other) == 401


def test_missing_or_unknown_token_is_401(client):
    assert code(client.call("GET", "/summary")) == (401, "unauthenticated")
    assert code(client.get("/summary", "nope")) == (401, "unauthenticated")
    assert code(client.call("GET", "/summary", raw=None, token="")) == (401, "unauthenticated")


@pytest.mark.parametrize("method,path,token", [
    ("POST", "/releases", OPS), ("POST", "/advisories", SCANNER),
    ("POST", "/deployments/d1/scans", OPS), ("POST", "/plans", FEED),
    ("POST", "/tokens", "team-1"), ("POST", "/deployments/d1/changes", SCANNER),
    ("GET", "/summary", "team-1"), ("GET", "/advisories/A1", "team-1"),
    ("GET", "/exposures", FEED), ("GET", "/deployments/d1", SCANNER)])
def test_a_caller_outside_its_rights_is_403(client, method, path, token):
    assert code(client.call(method, path, {}, token)) == (403, "forbidden")


def test_403_comes_before_404(client):
    assert code(client.post("/deployments/nope/scans", {}, OPS)) == (403, "forbidden")


def test_path_ids_come_before_the_body(client):
    assert code(client.post("/deployments/nope/scans", {"bad": 1}, SCANNER)) == \
        (404, "not_found")
    assert code(client.post("/advisories/A9/exploited", {"bad": 1}, FEED)) == \
        (404, "not_found")
    assert code(client.post("/deployments/d1/scans", {"bad": 1}, SCANNER, key=None)) == \
        (422, "validation_failed")


def test_another_teams_deployment_is_404_to_a_team(client):
    assert client.get("/deployments/d1", "team-1")[0] == 200
    assert code(client.get("/deployments/d1", "team-2")) == (404, "not_found")
    assert code(client.get("/exposures", "team-2", deployment_id="d1")) == (404, "not_found")
    assert client.get("/deployments/d1", OPS)[0] == 200


@pytest.mark.parametrize("raw", [b"", b"{", b"[1]", b"null", b'{"day": NaN}',
                                 b'{"day": 1, "day": 2}', b"\xff\xfe"])
def test_malformed_bodies_are_422(client, raw):
    assert code(client.call("POST", "/plans", token=OPS, raw=raw)) == (422, "validation_failed")


@pytest.mark.parametrize("body", [
    {"package": "libz", "version": "1.0.0"},
    {"package": "libz", "version": "1.0.0", "day": 0, "extra": 1},
    {"package": "Libz", "version": "1.0.0", "day": 0},
    {"package": "-libz", "version": "1.0.0", "day": 0},
    {"package": "libz", "version": "01.0.0", "day": 0},
    {"package": "libz", "version": "1.0", "day": 0},
    {"package": "libz", "version": "1.0.0-rc1", "day": 0},
    {"package": "libz", "version": "1.0.1234567890", "day": 0},
    {"package": "libz", "version": " 1.0.0", "day": 0},
    {"package": "libz", "version": "1.0.0", "day": -1},
    {"package": "libz", "version": "1.0.0", "day": 1.0},
    {"package": "libz", "version": "1.0.0", "day": True},
    {"package": "libz", "version": "1.0.0", "day": "1"},
    {"package": "libz", "version": 100, "day": 0}])
def test_release_validation(client, body):
    assert code(client.post("/releases", body, FEED)) == (422, "validation_failed")


def test_largest_version_and_day_are_fine(client):
    big = {"package": "a", "version": "999999999.0.999999999", "day": 10 ** 30}
    assert client.post("/releases", big, FEED)[0] == 201


def advisory(**changes):
    body = {"advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 120, "day": 0}
    return {**body, **changes}


@pytest.mark.parametrize("body", [
    advisory(ranges=[]), advisory(ranges=[{"introduced": None, "fixed": None}] * 11),
    advisory(ranges=[{"introduced": "1.2.0", "fixed": "1.2.0"}]),
    advisory(ranges=[{"introduced": "1.10.0", "fixed": "1.9.0"}]),
    advisory(ranges=[{"introduced": None}]),
    advisory(ranges=[{"introduced": None, "fixed": None, "x": 1}]),
    advisory(ranges=[{"introduced": "1", "fixed": None}]),
    advisory(ranges={"introduced": None, "fixed": None}),
    advisory(severity=101), advisory(severity=-1), advisory(likelihood=1001),
    advisory(advisory_id="A 1"), advisory(advisory_id="x" * 65), advisory(advisory_id=""),
    advisory(published_day=0)])
def test_advisory_validation(client, body):
    assert code(client.post("/advisories", body, FEED)) == (422, "validation_failed")


def test_advisory_bounds_are_accepted(client):
    body = advisory(ranges=[{"introduced": None, "fixed": None}] * 10, severity=100,
                    likelihood=1000, advisory_id="a.B_c:d-" + "x" * 56)
    status, answer = client.post("/advisories", body, FEED)
    assert status == 201 and answer["advisory"]["advisory_id"] == body["advisory_id"]


@pytest.mark.parametrize("body", [
    {"day": 0, "packages": [{"package": "a", "version": "1.0.0"},
                            {"package": "a", "version": "1.1.0"}]},
    {"day": 0, "packages": [{"package": "a", "version": "1.0.0", "extra": 1}]},
    {"day": 0, "packages": {"a": "1.0.0"}}, {"day": 0}, {"packages": []}])
def test_scan_validation(client, body):
    assert code(client.post("/deployments/d1/scans", body, SCANNER)) == \
        (422, "validation_failed")


@pytest.mark.parametrize("body", [
    {"day": 1}, {"day": 1, "criticality": 0}, {"day": 1, "criticality": 6},
    {"day": 1, "windows": []}, {"day": 1, "windows": [7]}, {"day": 1, "windows": [1, 1]},
    {"day": 1, "windows": [True]}, {"day": 1, "criticality": 2, "team_id": "t1"}])
def test_change_validation(client, body):
    assert code(client.post("/deployments/d1/changes", body, OPS)) == (422, "validation_failed")


@pytest.mark.parametrize("body", [
    {"day": 0, "slots": 1001}, {"day": 0, "slots": -1}, {"day": 0}, {"slots": 1},
    {"day": 0, "slots": 1, "x": None}])
def test_plan_validation(client, body):
    assert code(client.post("/plans", body, OPS)) == (422, "validation_failed")


def test_plan_slot_bounds(client):
    assert client.post("/plans", {"day": 0, "slots": 0}, OPS)[0] == 201
    assert client.post("/plans", {"day": 1, "slots": 1000}, OPS)[0] == 201


@pytest.mark.parametrize("key", ["", "k" * 201, None])
def test_idempotency_key_is_required(client, key):
    assert code(client.post("/releases", RELEASE, FEED, key=key)) == (422, "validation_failed")


def test_a_200_character_key_is_fine(client):
    assert client.post("/releases", RELEASE, FEED, key="k" * 200)[0] == 201


@pytest.mark.parametrize("query", [{"limit": ["0"]}, {"limit": ["501"]}, {"limit": ["x"]},
                                   {"limit": ["1.5"]}, {"limit": ["-1"]}, {"after": ["d1"]},
                                   {"after": ["d1/A1/x"]}, {"after": ["d1/"]},
                                   {"limit": ["5", "6"]}])
def test_exposure_query_validation(client, query):
    assert code(client.call("GET", "/exposures", token=OPS, query=query)) == \
        (422, "validation_failed")


def test_exposure_query_accepts_bounds(client):
    for query in ({"limit": ["1"]}, {"limit": ["500"]}, {"after": ["d1/A1"]},
                  {"unknown": ["x"]}):
        status, body = client.call("GET", "/exposures", token=OPS, query=query)
        assert status == 200 and body == {"exposures": [], "has_more": False}


def test_unknown_deployment_filter_is_404_before_a_bad_limit(client):
    assert code(client.call("GET", "/exposures", token=OPS,
                            query={"deployment_id": ["nope"], "limit": ["0"]})) == \
        (404, "not_found")
