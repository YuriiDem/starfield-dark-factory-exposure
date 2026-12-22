"""The HTTP/1.1 server: one thread per connection, keep-alive, JSON in and out."""
from __future__ import annotations

import json
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from .app import Request, Response, Service

MOST_BODY = 256 * 1024 * 1024     # an import of the largest fleet stays far below this


class Handler(BaseHTTPRequestHandler):
    """Reads a request, hands it to the service, writes the response."""
    protocol_version = "HTTP/1.1"
    server_version = "exposure"
    sys_version = ""
    service: Service      # set by `serve`

    def setup(self) -> None:
        super().setup()
        # Without this, Nagle's algorithm and the client's delayed ACK hold small answers
        # back by about 40 ms.
        self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def _body(self) -> bytes | None:
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            return self._chunks()
        length = self.headers.get("Content-Length")
        if length is None:
            return b""
        if not length.isdigit() or int(length) > MOST_BODY:
            return None
        return self.rfile.read(int(length))

    def _chunks(self) -> bytes | None:
        parts, total = [], 0
        while True:
            size_line = self.rfile.readline(1024).split(b";")[0].strip()
            try:
                size = int(size_line, 16)
            except ValueError:
                return None
            if size == 0:
                while self.rfile.readline(1024).strip():
                    pass
                return b"".join(parts)
            total += size
            if total > MOST_BODY:
                return None
            parts.append(self.rfile.read(size))
            self.rfile.readline(1024)

    def _serve(self) -> None:
        raw = self._body()
        if raw is None:
            self._send(Response(422, {"error": {"code": "validation_failed",
                                                "message": "unreadable body"}}))
            self.close_connection = True
            return
        target = urlsplit(self.path)
        request = Request(method=self.command, path=target.path,
                          query=parse_qs(target.query, keep_blank_values=True),
                          headers={name.lower(): value for name, value in self.headers.items()},
                          body=raw)
        self._send(self.service.handle(request))

    def _send(self, response: Response) -> None:
        if response.raw is not None:
            data = response.raw
        elif response.body is not None:
            data = json.dumps(response.body, separators=(",", ":"),
                              ensure_ascii=False).encode("utf-8")
        else:
            data = b""
        self.send_response(response.status)
        if data:
            self.send_header("Content-Type", response.content_type)
        for name, value in response.headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self._headers_buffer.append(b"\r\n" + data)    # headers and body in one write
        self.flush_headers()

    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

    def log_message(self, format, *args):  # pylint: disable=redefined-builtin
        """No access log: it would cost time on every request."""


class Server(ThreadingHTTPServer):
    """A threading server that lets many clients connect at once."""
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 128


def serve(service: Service, port: int) -> None:
    """Answer requests on `port` until the process ends."""
    handler = type("BoundHandler", (Handler,), {"service": service})
    with Server(("0.0.0.0", port), handler) as server:
        server.serve_forever()
