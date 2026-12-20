"""State and completed responses survive a restart (§2, §12) and move by export/import (§13)."""
import os
import threading

from conftest import FEED, OPS, RESET, SCANNER, Client, code

from exposure.service import app as app_module
from exposure.service.journal import JOURNAL

RELEASE = {"package": "libz", "version": "1.0.0", "day": 1}


def play(client):
    """A few changes of every kind; returns the answers."""
    return [client.post("/releases", RELEASE, FEED, key="a"),
            client.post("/advisories", {"advisory_id": "A1", "package": "libz", "ranges": [
                {"introduced": None, "fixed": "1.1.0"}], "severity": 80, "likelihood": 5,
                "day": 1}, FEED, key="b"),
            client.post("/deployments/d1/scans", {"day": 2, "packages": [
                {"package": "libz", "version": "1.0.0"}]}, SCANNER, key="c"),
            client.post("/tokens", {"team_id": "t1", "token": "t1-new", "day": 2}, OPS,
                        key="d"),
            client.post("/plans", {"day": 2, "slots": 3}, OPS, key="e"),
            client.post("/releases", {**RELEASE, "day": 0}, FEED, key="f")]


def test_a_restart_keeps_state_and_responses(client):
    answers = play(client)
    exported = client.call("GET", "/_test/export")[1]
    again = client.restart()
    assert again.call("GET", "/_test/export")[1] == exported
    assert again.get("/deployments/d1", "t1-new")[0] == 200
    for key, answer in zip("abcdef", answers):
        path_body = {"a": ("/releases", RELEASE)}.get(key)
        if path_body:
            assert again.post(path_body[0], path_body[1], FEED, key=key) == answer
    assert code(again.post("/plans", {"day": 2, "slots": 3}, OPS, key="e2")) == \
        (409, "already_planned")


def test_a_torn_last_line_is_dropped(client):
    play(client)
    exported = client.call("GET", "/_test/export")[1]
    with open(os.path.join(client.folder, JOURNAL), "ab") as journal:
        journal.write(b'{"endpoint":"release","cal')
    again = client.restart()
    assert again.call("GET", "/_test/export")[1] == exported
    assert again.post("/releases", {**RELEASE, "version": "3.0.0", "day": 2}, FEED)[0] == 201
    assert again.restart().get("/summary", OPS)[1]["day"] == 2


def test_a_restart_after_a_checkpoint(client, monkeypatch):
    monkeypatch.setattr(app_module, "CHECKPOINT_EVERY", 2)
    play(client)
    client.post("/releases", {**RELEASE, "version": "2.0.0", "day": 3}, FEED, key="g")
    exported = client.call("GET", "/_test/export")[1]
    for thread in list(threading.enumerate()):
        if thread.daemon and thread.name != "MainThread":
            thread.join(5)
    assert os.path.exists(os.path.join(client.folder, "checkpoint.json"))
    assert client.restart().call("GET", "/_test/export")[1] == exported


def test_a_reset_survives_a_restart(client):
    play(client)
    client.call("POST", "/_test/reset", {**RESET, "teams": [], "deployments": []})
    again = client.restart()
    assert again.get("/summary", OPS)[1]["day"] == 0
    assert code(again.get("/deployments/d1", OPS)) == (404, "not_found")


def test_export_then_import_elsewhere(client, tmp_path):
    answers = play(client)
    document = client.call("GET", "/_test/export")[1]
    other = Client(tmp_path / "other")
    assert other.call("POST", "/_test/import", document) == (204, None)
    assert other.call("GET", "/_test/export")[1] == document
    assert other.post("/releases", RELEASE, FEED, key="a") == answers[0]
    assert other.restart().call("GET", "/_test/export")[1] == document


def test_an_import_of_a_foreign_document_changes_nothing(client):
    play(client)
    document = client.call("GET", "/_test/export")[1]
    tampered = {**document, "tokens": {"holders": {}, "taken": []}}
    for bad in (tampered, {}, {"format": "exposure-state"}, [], {**document, "version": 2}):
        assert code(client.call("POST", "/_test/import", bad)) == (422, "validation_failed")
    assert code(client.call("POST", "/_test/import", raw=b"not json")) == \
        (422, "validation_failed")
    assert client.call("GET", "/_test/export")[1] == document
