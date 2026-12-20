"""The HTTP server: keep-alive, bodies, empty 204s and many clients at once."""
import http.client
import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from conftest import FEED, OPS, RESET

from exposure.service.app import Service
from exposure.service.server import Handler, Server


@pytest.fixture
def port(tmp_path):
    handler = type("TestHandler", (Handler,), {"service": Service(str(tmp_path / "data"))})
    server = Server(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def send(connection, method, path, body=None, headers=None):
    data = None if body is None else (body if isinstance(body, bytes) else
                                      json.dumps(body).encode())
    connection.request(method, path, body=data, headers=headers or {})
    response = connection.getresponse()
    raw = response.read()
    return response.status, (json.loads(raw) if raw else None), response


def test_keep_alive_and_empty_204(port):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    status, body, response = send(connection, "POST", "/_test/reset", RESET)
    assert (status, body, response.getheader("Content-Length")) == (204, None, "0")
    status, body, _ = send(connection, "GET", "/summary",
                           headers={"Authorization": f"Bearer {OPS}"})
    assert status == 200 and body["day"] == 0
    status, body, _ = send(connection, "GET", "/nothing")
    assert status == 404 and body["error"]["code"] == "not_found"


def test_a_chunked_body(port):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    send(connection, "POST", "/_test/reset", RESET)
    data = json.dumps({"package": "libz", "version": "1.0.0", "day": 0}).encode()
    connection.putrequest("POST", "/releases")
    for name, value in (("Authorization", f"Bearer {FEED}"), ("Idempotency-Key", "c1"),
                        ("Transfer-Encoding", "chunked")):
        connection.putheader(name, value)
    connection.endheaders()
    connection.send(b"%x\r\n%s\r\n0\r\n\r\n" % (len(data), data))
    response = connection.getresponse()
    assert response.status == 201 and json.loads(response.read())["release"]["day"] == 0


def test_fifty_clients_at_once(port):
    send(http.client.HTTPConnection("127.0.0.1", port, timeout=5), "POST", "/_test/reset",
         RESET)

    def release(index):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        return send(connection, "POST", "/releases",
                    {"package": "libz", "version": f"1.0.{index}", "day": 0},
                    {"Authorization": f"Bearer {FEED}", "Idempotency-Key": f"k{index}"})[0]

    with ThreadPoolExecutor(50) as pool:
        assert set(pool.map(release, range(50))) == {201}
