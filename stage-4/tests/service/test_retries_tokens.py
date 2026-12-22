"""Retries (§12), stale days (§3), new tokens (§5) and reset (§4)."""
import pytest
from conftest import FEED, OPS, RESET, SCANNER, code

RELEASE = {"package": "libz", "version": "1.0.0", "day": 3}


def test_a_repeat_gets_the_first_response_and_changes_nothing(client):
    first = client.post("/releases", RELEASE, FEED, key="r1")
    assert first[0] == 201
    assert client.post("/releases", dict(reversed(list(RELEASE.items()))), FEED,
                       key="r1") == first
    assert code(client.post("/releases", RELEASE, FEED, key="r2")) == (409, "already_released")


def test_a_refusal_is_repeated_too(client):
    client.post("/releases", RELEASE, FEED)
    refused = client.post("/releases", RELEASE, FEED, key="again")
    assert code(refused) == (409, "already_released")
    assert client.post("/releases", RELEASE, FEED, key="again") == refused


def test_same_key_with_another_body_or_path_is_reuse(client):
    client.post("/releases", RELEASE, FEED, key="r1")
    assert code(client.post("/releases", {**RELEASE, "version": "1.1.0"}, FEED, key="r1")) == \
        (409, "idempotency_key_reuse")
    assert code(client.post("/advisories/A1/exploited", {"day": 3}, FEED, key="r1")) == \
        (404, "not_found")
    client.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [
        {"introduced": None, "fixed": None}], "severity": 1, "likelihood": 1, "day": 3}, FEED)
    assert code(client.post("/advisories/A1/exploited", {"day": 3}, FEED, key="r1")) == \
        (409, "idempotency_key_reuse")


def test_failures_before_the_key_step_are_not_recorded(client):
    assert code(client.post("/releases", {"bad": 1}, FEED, key="r1")) == \
        (422, "validation_failed")
    assert client.post("/releases", RELEASE, FEED, key="r1")[0] == 201


def test_keys_belong_to_the_caller(client):
    client.post("/releases", RELEASE, FEED, key="shared")
    assert client.post("/deployments/d1/scans", {"day": 3, "packages": []}, SCANNER,
                       key="shared")[0] == 200


def test_a_stale_day_is_refused_and_changes_nothing(client):
    client.post("/releases", RELEASE, FEED)
    stale = client.post("/releases", {**RELEASE, "version": "2.0.0", "day": 2}, FEED,
                        key="old")
    assert code(stale) == (409, "stale_time")
    assert client.get("/summary", OPS)[1]["day"] == 3
    assert client.post("/releases", {**RELEASE, "version": "2.0.0", "day": 2}, FEED,
                       key="old") == stale


def test_a_repeat_is_recognised_before_stale_time(client):
    first = client.post("/releases", RELEASE, FEED, key="early")
    client.post("/releases", {**RELEASE, "version": "2.0.0", "day": 9}, FEED)
    assert client.post("/releases", RELEASE, FEED, key="early") == first


def test_stale_time_comes_before_the_state(client):
    client.post("/releases", {**RELEASE, "day": 5}, FEED)
    assert code(client.post("/releases", {**RELEASE, "day": 4}, FEED)) == (409, "stale_time")
    assert code(client.post("/tokens", {"team_id": "nope", "token": "x", "day": 4}, OPS)) == \
        (409, "stale_time")


def test_a_new_token_replaces_the_old_one(client):
    answer = client.post("/tokens", {"role": "feed", "token": "feed-2", "day": 4}, OPS)
    assert answer == (200, {"token": {"role": "feed", "day": 4}})
    assert code(client.post("/releases", {**RELEASE, "day": 4}, FEED)) == \
        (401, "unauthenticated")
    assert client.post("/releases", {**RELEASE, "day": 4}, "feed-2")[0] == 201
    assert client.get("/summary", OPS)[1]["day"] == 4


def test_a_team_token(client):
    answer = client.post("/tokens", {"team_id": "t1", "token": "new-1", "day": 0}, OPS)
    assert answer == (200, {"token": {"team_id": "t1", "day": 0}})
    assert code(client.get("/deployments/d1", "team-1")) == (401, "unauthenticated")
    assert client.get("/deployments/d1", "new-1")[0] == 200
    assert code(client.get("/deployments/d2", "new-1")) == (404, "not_found")


@pytest.mark.parametrize("token", [OPS, SCANNER, "team-2", FEED])
def test_a_held_token_is_taken(client, token):
    assert code(client.post("/tokens", {"team_id": "t1", "token": token, "day": 0}, OPS)) == \
        (409, "token_taken")


def test_a_replaced_token_stays_taken(client):
    client.post("/tokens", {"role": "scanner", "token": "scan-2", "day": 0}, OPS)
    assert code(client.post("/tokens", {"team_id": "t1", "token": SCANNER, "day": 0}, OPS)) \
        == (409, "token_taken")


def test_unknown_team_is_404(client):
    assert code(client.post("/tokens", {"team_id": "t9", "token": "x", "day": 0}, OPS)) == \
        (404, "not_found")


@pytest.mark.parametrize("body", [
    {"token": "x", "day": 0}, {"role": "ops", "token": "x", "day": 0},
    {"role": "team", "token": "x", "day": 0},
    {"role": "feed", "team_id": "t1", "token": "x", "day": 0},
    {"feed": True, "token": "x", "day": 0}, {"role": "feed", "token": "", "day": 0},
    {"role": "feed", "token": 5, "day": 0}, {"role": "feed", "day": 0}])
def test_token_body_validation(client, body):
    assert code(client.post("/tokens", body, OPS)) == (422, "validation_failed")


def test_keys_survive_a_new_token(client):
    first = client.post("/releases", RELEASE, FEED, key="before")
    client.post("/tokens", {"role": "feed", "token": "feed-2", "day": 3}, OPS)
    assert client.post("/releases", RELEASE, "feed-2", key="before") == first


def bad_reset(**changes):
    return {**RESET, **changes}


@pytest.mark.parametrize("body", [
    bad_reset(feed_token=OPS),
    bad_reset(teams=[{"team_id": "t1", "token": FEED}]),
    bad_reset(teams=[{"team_id": "t1", "token": "a"}, {"team_id": "t1", "token": "b"}]),
    bad_reset(deployments=[{"deployment_id": "d1", "team_id": "t9", "criticality": 3,
                            "windows": [0]}]),
    bad_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                            "windows": [0, 0]}]),
    bad_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 0,
                            "windows": [0]}]),
    bad_reset(deployments=[{"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                            "windows": [0]}] * 2),
    bad_reset(ops_token=""), bad_reset(extra=1),
    {k: v for k, v in RESET.items() if k != "scanner_token"}])
def test_an_invalid_reset_changes_nothing(client, body):
    client.post("/releases", RELEASE, FEED)
    assert code(client.call("POST", "/_test/reset", body)) == (422, "validation_failed")
    assert client.get("/summary", OPS)[1]["day"] == 3


def test_a_reset_starts_over(client):
    client.post("/releases", RELEASE, FEED, key="r1")
    client.post("/tokens", {"role": "feed", "token": "feed-2", "day": 3}, OPS)
    assert client.call("POST", "/_test/reset", RESET) == (204, None)
    assert client.get("/summary", OPS)[1]["day"] == 0
    assert client.post("/releases", RELEASE, FEED, key="r1")[0] == 201
    assert client.post("/tokens", {"role": "scanner", "token": "feed-2", "day": 3}, OPS)[0] \
        == 200


def test_an_empty_fleet_is_a_valid_reset(client):
    body = {**RESET, "teams": [], "deployments": []}
    assert client.call("POST", "/_test/reset", body) == (204, None)
