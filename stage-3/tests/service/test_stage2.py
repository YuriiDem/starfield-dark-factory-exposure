"""Stage 2 at the service: ecosystems in bodies and queries, yanks, freezes, and importing a
stage-1 export."""
import pytest
from conftest import FEED, OPS, SCANNER, code

from exposure.service.state import digest_of


def release(client, version="1.0.0", ecosystem=None, package="libz", day=0, key="auto"):
    body = {"package": package, "version": version, "day": day}
    if ecosystem is not None:
        body["ecosystem"] = ecosystem
    return client.post("/releases", body, FEED, key=key)


# ---- ecosystems ---------------------------------------------------------------------------

@pytest.mark.parametrize("ecosystem", ["pip", "", "Plain", None, 5, ["wren"]])
def test_an_unknown_ecosystem_is_422(client, ecosystem):
    assert code(client.post("/releases", {"ecosystem": ecosystem, "package": "libz",
                                          "version": "1.0.0", "day": 0}, FEED)) == \
        (422, "validation_failed")


def test_no_ecosystem_is_plain(client):
    assert release(client) == (201, {"release": {"ecosystem": "plain", "package": "libz",
                                                 "version": "1.0.0", "day": 0, "requires": []}})
    assert release(client, ecosystem="wren")[0] == 201


@pytest.mark.parametrize("ecosystem, version", [
    ("plain", "1.0"), ("plain", "1.0.0-rc.1"), ("heron", "x1.0"), ("crane", "1" * 65)])
def test_a_version_is_checked_in_its_ecosystem(client, ecosystem, version):
    assert code(release(client, version, ecosystem)) == (422, "validation_failed")


def test_range_bounds_are_versions_of_the_advisorys_ecosystem(client):
    body = {"advisory_id": "A1", "package": "libz", "severity": 5, "likelihood": 5, "day": 0,
            "ranges": [{"introduced": None, "fixed": "2.0"}]}
    assert code(client.post("/advisories", body, FEED)) == (422, "validation_failed")
    status, answer = client.post("/advisories", {**body, "ecosystem": "heron"}, FEED)
    assert status == 201 and answer["advisory"]["ecosystem"] == "heron"


def test_a_package_twice_in_one_ecosystem_is_422_and_twice_across_two_is_fine(client):
    for ecosystem in ("plain", "wren"):
        release(client, "1.0.0", ecosystem)
    twice = [{"package": "libz", "version": "1.0.0"},
             {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]
    assert code(client.post("/deployments/d1/scans", {"day": 0, "packages": twice},
                            SCANNER)) == (422, "validation_failed")
    both = [{"package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}]
    status, answer = client.post("/deployments/d1/scans", {"day": 0, "packages": both}, SCANNER)
    assert status == 200
    assert [(p["ecosystem"], p["package"]) for p in answer["deployment"]["packages"]] == \
        [("plain", "libz"), ("wren", "libz")]


@pytest.mark.parametrize("value", ["pip", "", "PLAIN"])
def test_the_exposure_filter_is_checked(client, value):
    assert code(client.get("/exposures", OPS, ecosystem=value)) == (422, "validation_failed")


def test_the_exposure_filter(client):
    release(client, "1.0.0")
    client.post("/advisories", {"advisory_id": "A1", "package": "libz", "severity": 5,
                                "likelihood": 5, "day": 0,
                                "ranges": [{"introduced": None, "fixed": "2.0.0"}]}, FEED)
    client.post("/deployments/d1/scans", {"day": 0, "packages": [
        {"package": "libz", "version": "1.0.0"}]}, SCANNER)
    assert len(client.get("/exposures", OPS, ecosystem="plain")[1]["exposures"]) == 1
    assert client.get("/exposures", OPS, ecosystem="wren")[1]["exposures"] == []
    assert code(client.call("GET", "/exposures", token=OPS,
                            query={"ecosystem": ["plain", "wren"]})) == (422, "validation_failed")


# ---- yanks --------------------------------------------------------------------------------

def yank(client, version="1.0.0", ecosystem="wren", token=FEED, key="auto", day=0):
    return client.post("/yanks", {"ecosystem": ecosystem, "package": "libz",
                                  "version": version, "day": day}, token, key=key)


def test_a_yank_answers_the_release(client):
    release(client, "1.0.0", "wren")
    assert yank(client, key="y1") == (200, {"yank": {"ecosystem": "wren", "package": "libz",
                                                     "version": "1.0.0", "day": 0}})
    assert code(yank(client)) == (409, "already_yanked")
    assert yank(client, key="y1")[0] == 200
    assert code(yank(client, "9.9.9")) == (409, "unknown_release")


@pytest.mark.parametrize("token", [OPS, SCANNER, "team-1"])
def test_only_the_feed_yanks(client, token):
    assert code(yank(client, token=token)) == (403, "forbidden")


def test_a_yank_is_validated_like_a_release(client):
    assert code(client.post("/yanks", {"package": "libz", "version": "1.0.0"}, FEED)) == \
        (422, "validation_failed")
    assert code(yank(client, "1.0", ecosystem="plain")) == (422, "validation_failed")
    assert code(yank(client, key=None)) == (422, "validation_failed")


def test_a_stale_yank_is_refused_before_the_state(client):
    release(client, "1.0.0", "wren", day=5)
    assert code(yank(client, "9.9.9", day=4)) == (409, "stale_time")


# ---- freezes ------------------------------------------------------------------------------

def freeze(client, token, deployment_id="d1", start=2, until=4, day=1, key="auto"):
    return client.post("/freezes", {"deployment_id": deployment_id, "from": start,
                                    "until": until, "day": day}, token, key=key)


def test_a_team_freezes_its_own_deployment(client):
    assert freeze(client, "team-1") == (201, {"freeze": {
        "deployment_id": "d1", "from": 2, "until": 4, "day": 1}})
    assert freeze(client, OPS, "d2", 1, 1)[0] == 201
    assert client.get("/summary", OPS)[1]["day"] == 1


def test_another_teams_or_an_unknown_deployment_is_404(client):
    assert code(freeze(client, "team-2", "d1")) == (404, "not_found")
    assert code(freeze(client, OPS, "nope")) == (404, "not_found")


@pytest.mark.parametrize("token", [FEED, SCANNER])
def test_feed_and_scanner_may_not_freeze(client, token):
    assert code(freeze(client, token)) == (403, "forbidden")


@pytest.mark.parametrize("start, until, day", [(0, 4, 1), (3, 2, 1), (-1, 2, -1),
                                               (2.0, 4, 1), (2, None, 1)])
def test_freeze_days_are_checked(client, start, until, day):
    assert code(freeze(client, OPS, "d1", start, until, day)) == (422, "validation_failed")


def test_freeze_bounds(client):
    assert freeze(client, OPS, "d1", 1, 1, 1)[0] == 201


def test_freeze_checks_the_body_then_the_deployment_then_the_key(client):
    assert code(freeze(client, OPS, "nope", 0, 4, 1)) == (422, "validation_failed")
    assert freeze(client, OPS, key="f1")[0] == 201
    assert code(freeze(client, OPS, "nope", key="f1")) == (404, "not_found")
    assert code(freeze(client, OPS, "d2", key="f1")) == (409, "idempotency_key_reuse")
    assert code(freeze(client, OPS, "d1", day=0, key="f2")) == (409, "stale_time")


def test_team_and_ops_keys_are_their_own(client):
    first = freeze(client, "team-1", key="same")
    assert freeze(client, OPS, "d2", key="same")[0] == 201
    assert freeze(client, "team-1", key="same") == first


# ---- import of a stage-1 export -----------------------------------------------------------

def test_a_stage1_document_is_imported_and_its_responses_repeat(client, tmp_path):
    first = release(client, "1.0.0", key="before")
    document = client.call("GET", "/_test/export")[1]
    old = {k: v for k, v in document.items() if k != "digest"}
    old["version"] = 1
    old["fleet"] = {k: v for k, v in old["fleet"].items() if k not in ("yanks", "freezes")}
    old["digest"] = digest_of(old)
    assert client.call("POST", "/_test/import", old) == (204, None)
    assert release(client, "1.0.0", key="before") == first
    assert client.call("GET", "/_test/export")[1]["version"] == 3
    tampered = {**old, "version": 1, "digest": "0" * 64}
    assert code(client.call("POST", "/_test/import", tampered)) == (422, "validation_failed")
    assert code(client.call("POST", "/_test/import", {**old, "version": True})) == \
        (422, "validation_failed")
