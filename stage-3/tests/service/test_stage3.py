"""Stage 3 at the service: `requires` on releases, `as_of` on reads, and importing a stage-2
export."""
import pytest
from conftest import FEED, OPS, code

from exposure.service.state import digest_of


def release(client, requires, package="api", version="1.0.0", ecosystem="wren"):
    body = {"ecosystem": ecosystem, "package": package, "version": version, "day": 0,
            "requires": requires}
    return client.post("/releases", body, FEED)


def needs(package="libz", introduced="1.0.0", fixed="2.0.0"):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


# ---- requires -----------------------------------------------------------------------------

def test_requires_is_shown_as_published(client):
    status, answer = release(client, [needs(), needs("cli", None, None)])
    assert status == 201
    assert answer["release"]["requires"] == [needs(), needs("cli", None, None)]


def test_ten_requirements_are_fine(client):
    assert release(client, [needs(f"lib{i}") for i in range(10)])[0] == 201


@pytest.mark.parametrize("requires", [
    None, {}, "libz", [needs(f"lib{i}") for i in range(11)],
    [needs("api")],                                      # the release's own package
    [needs(), needs(fixed=None)],                        # libz twice
    [{"package": "libz"}],
    [{"package": "libz", "range": {"introduced": None}}],
    [{**needs(), "ecosystem": "wren"}],
    [{"package": "Libz", "range": {"introduced": None, "fixed": None}}],
    [needs(introduced="2.0.0", fixed="2.0.0")],
    [needs(introduced="2.0.0", fixed="1.0.0")],
    [needs(introduced="1.0")],                           # not a wren version
    [{"package": "libz", "range": None}],
    ["libz"]])
def test_bad_requirements_are_422(client, requires):
    assert code(release(client, requires)) == (422, "validation_failed")


def test_range_bounds_follow_the_releases_ecosystem(client):
    assert release(client, [needs(introduced="1.0", fixed="2.0")], ecosystem="heron")[0] == 201


def test_a_yank_takes_no_requires(client):
    release(client, [])
    assert code(client.post("/yanks", {"ecosystem": "wren", "package": "api",
                                       "version": "1.0.0", "day": 0, "requires": []},
                            FEED)) == (422, "validation_failed")


# ---- as_of --------------------------------------------------------------------------------

def advance(client, day):
    release(client, [], package="zz", version=f"1.0.{day}")
    client.post("/releases", {"package": "zz", "version": f"2.0.{day}", "day": day}, FEED)


@pytest.mark.parametrize("value", ["", "x", "-1", "1.0", "true", "+1", "1e2", "٣", " 1"])
@pytest.mark.parametrize("path", ["/exposures", "/summary", "/deployments/d1"])
def test_as_of_must_be_a_day(client, path, value):
    advance(client, 5)
    assert code(client.get(path, OPS, as_of=value)) == (422, "validation_failed")


@pytest.mark.parametrize("path", ["/exposures", "/summary", "/deployments/d1"])
def test_as_of_between_zero_and_the_highest_day(client, path):
    advance(client, 5)
    for day in ("0", "5"):
        assert client.get(path, OPS, as_of=day)[0] == 200
    assert code(client.get(path, OPS, as_of="6")) == (422, "validation_failed")


def test_as_of_comes_after_the_other_checks(client):
    advance(client, 5)
    assert code(client.call("GET", "/exposures", token=OPS, query={
        "deployment_id": ["nope"], "as_of": ["x"]})) == (404, "not_found")
    assert code(client.call("GET", "/deployments/nope", token=OPS,
                            query={"as_of": ["x"]})) == (404, "not_found")
    assert code(client.call("GET", "/exposures", token=OPS,
                            query={"as_of": ["1", "2"]})) == (422, "validation_failed")
    assert code(client.call("GET", "/summary", token="team-1",
                            query={"as_of": ["1"]})) == (403, "forbidden")


def test_a_team_reads_its_own_past(client):
    advance(client, 5)
    assert client.get("/exposures", "team-1", as_of="3")[0] == 200
    assert client.get("/deployments/d1", "team-1", as_of="3")[0] == 200
    assert code(client.get("/deployments/d2", "team-1", as_of="3")) == (404, "not_found")


# ---- import of a stage-2 export -----------------------------------------------------------

def test_a_stage2_document_sets_the_floor(client):
    advance(client, 7)
    first = client.post("/releases", {"package": "zz", "version": "9.0.0", "day": 7}, FEED,
                        key="before")
    document = client.call("GET", "/_test/export")[1]
    old = {k: v for k, v in document.items() if k != "digest"}
    old["version"] = 2
    old["digest"] = digest_of(old)
    assert client.call("POST", "/_test/import", old) == (204, None)
    assert client.post("/releases", {"package": "zz", "version": "9.0.0", "day": 7}, FEED,
                       key="before") == first
    assert code(client.get("/summary", OPS, as_of="6")) == (422, "validation_failed")
    assert client.get("/summary", OPS, as_of="7")[0] == 200
    assert client.call("GET", "/_test/export")[1]["version"] == 3
