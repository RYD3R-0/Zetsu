"""Controlled loopback CL.TE parser-pair lab fixture.

Two real TCP servers use the production parser models independently:
a front-end that honours Content-Length when both framing headers are present,
and a back-end that honours chunked Transfer-Encoding. The front-end forwards
the bytes it parsed as one request; the back-end parses the forwarded bytes and
answers each request it sees. A smuggled request path is answered with a marker
body only when the back-end actually processed it. Strict mode rejects ambiguous
framing with 400.
"""
from __future__ import annotations

import socket
import socketserver

from research_core.parser_pair import (
    RequestParseError,
    parse_request_sequence,
)


class _BackendHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:  # noqa: D401
        server = self.server
        chunks: list[bytes] = []
        total = 0
        while total < 524_288:
            block = self.request.recv(8192)
            if not block:
                break
            chunks.append(block)
            total += len(block)
        raw = b"".join(chunks)
        server.backend_requests += 1  # type: ignore[attr-defined]
        responses: list[bytes] = []
        if server.strict:  # type: ignore[attr-defined]
            head = raw.split(b"\r\n\r\n", 1)[0].lower()
            if b"transfer-encoding:" in head and b"content-length:" in head:
                body = b"ambiguous framing rejected"
                responses.append(
                    b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\n"
                    + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                    + body
                )
                self.request.sendall(b"".join(responses))
                return
        try:
            parsed = parse_request_sequence(
                raw, prefer_transfer_encoding=True, max_requests=8
            )
        except RequestParseError:
            body = b"malformed request"
            self.request.sendall(
                b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            return
        for item in parsed:
            if item.target.startswith("/smuggled/"):
                marker = item.target.split("/smuggled/", 1)[1]
                body = f"ZETSU-SMUGGLED:{marker}".encode("ascii", errors="replace")
                status = b"200 OK"
            elif item.target.startswith("/parse"):
                body = b"ZETSU-NORMAL"
                status = b"200 OK"
            else:
                body = b"not found"
                status = b"404 Not Found"
            responses.append(
                b"HTTP/1.1 " + status + b"\r\nContent-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\n".encode()
                + b"Connection: close\r\n\r\n"
                + body
            )
        self.request.sendall(b"".join(responses))


class _FrontendHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:  # noqa: D401
        server = self.server
        chunks: list[bytes] = []
        total = 0
        while total < 524_288:
            block = self.request.recv(8192)
            if not block:
                break
            chunks.append(block)
            total += len(block)
        raw = b"".join(chunks)
        server.frontend_requests += 1  # type: ignore[attr-defined]
        if server.strict:  # type: ignore[attr-defined]
            body = b"ambiguous framing rejected"
            self.request.sendall(
                b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            return
        try:
            parsed = parse_request_sequence(
                raw, prefer_transfer_encoding=False, max_requests=8
            )
            forward = raw[: parsed[0].request_end]
        except RequestParseError:
            body = b"malformed request"
            self.request.sendall(
                b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\n"
                + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            return
        try:
            with socket.create_connection(
                ("127.0.0.1", server.backend_port), timeout=5.0  # type: ignore[attr-defined]
            ) as connection:
                connection.settimeout(5.0)
                connection.sendall(forward)
                try:
                    connection.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                response_chunks: list[bytes] = []
                while True:
                    block = connection.recv(8192)
                    if not block:
                        break
                    response_chunks.append(block)
            self.request.sendall(b"".join(response_chunks))
        except OSError:
            body = b"upstream unavailable"
            self.request.sendall(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: "
                + str(len(body)).encode()
                + b"\r\nConnection: close\r\n\r\n"
                + body
            )


class _BackendServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, *, strict: bool):
        super().__init__(address, _BackendHandler)
        self.strict = strict
        self.backend_requests = 0


class _FrontendServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, *, backend_port: int, strict: bool):
        super().__init__(address, _FrontendHandler)
        self.backend_port = backend_port
        self.strict = strict
        self.frontend_requests = 0


class SmugglingLabPair:
    """Two loopback servers forming a real CL.TE parser pair."""

    def __init__(self, *, strict: bool = False):
        self.backend = _BackendServer(("127.0.0.1", 0), strict=strict)
        self.frontend = _FrontendServer(
            ("127.0.0.1", 0),
            backend_port=int(self.backend.server_address[1]),
            strict=strict,
        )
        self._threads = []
        self._started = False

    @property
    def port(self) -> int:
        return int(self.frontend.server_address[1])

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> "SmugglingLabPair":
        import threading

        for server in (self.backend, self.frontend):
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self._threads.append(thread)
        self._started = True
        return self

    def stop(self) -> None:
        for server in (self.frontend, self.backend):
            try:
                server.shutdown()
            finally:
                server.server_close()

    def __enter__(self) -> "SmugglingLabPair":
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()


__all__ = ["SmugglingLabPair"]
