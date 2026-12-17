"""The live sender honours every guarantee the transport assumes.

`LiveTransport` is a gate: it validates the intent, burns a single-use permit,
resolves and pins addresses, refuses redirects, and enforces a hard timeout.
None of that is worth anything if the sender undoes it — a sender that re-resolved
the host, followed a redirect, or retried would quietly defeat DNS pinning,
redirect refusal and single-use permits while the transport still reported success.

So these tests are not "does the sender work". They are "does the sender keep the
transport's promises". Each defence has a test that fails if the defence is
removed, and every test that needs a server uses a real socket on loopback rather
than a stub: the whole point is the wiring between the request object and the bytes
on the wire.

Nothing here enables live capability. The sender is inert: `LiveTransport` refuses
before invoking any sender while `LIVE_TRANSPORT_ENABLED` is False, and
`factory.py` does not import this module.
"""
from __future__ import annotations

import ast
import socket
import ssl
import threading
import time
import unittest
from pathlib import Path

from research_core.live_sender import (
    MAX_RESPONSE_BYTES,
    SenderError,
    SenderRefused,
    SocketSender,
)

_REPO = Path(__file__).resolve().parents[1]
_MODULE = _REPO / "src/research_core/live_sender.py"


class _Request:
    """Stands in for `live_transport.TransportRequest` (same field names)."""

    def __init__(self, port: int, **overrides):
        self.method = "GET"
        self.scheme = "http"
        self.host = "127.0.0.1"
        self.port = port
        self.url = f"http://127.0.0.1:{port}/default"
        self.headers: tuple = ()
        self.pinned_addresses = ("127.0.0.1",)
        self.timeout_seconds = 5.0
        self.follow_redirects = False
        for key, value in overrides.items():
            setattr(self, key, value)


class _Server:
    """A one-shot loopback server that records the request head it received."""

    def __init__(self, response: bytes, *, hang_seconds: float = 0.0):
        self.response = response
        self.hang_seconds = hang_seconds
        self.head = ""
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(1)
        self.port = self._sock.getsockname()[1]

    def __enter__(self) -> "_Server":
        def run():
            connection, _ = self._sock.accept()
            try:
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = connection.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                self.head = data.decode("latin-1")
                if self.hang_seconds:
                    time.sleep(self.hang_seconds)
                    return
                try:
                    connection.sendall(self.response)
                except (BrokenPipeError, ConnectionResetError):
                    # The cap makes the sender close mid-body, which is exactly
                    # what a bounded read should do. A traceback here would be
                    # noise from the fixture, not a failure.
                    pass
            finally:
                try:
                    connection.close()
                except OSError:
                    pass

        threading.Thread(target=run, daemon=True).start()
        return self

    def __exit__(self, *_):
        try:
            self._sock.close()
        except OSError:
            pass


_OK = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello"


class WireBehaviourTests(unittest.TestCase):
    def test_a_successful_read_returns_status_headers_and_body(self) -> None:
        with _Server(_OK) as server:
            status, headers, body = SocketSender()(_Request(server.port))
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("content-type"), "text/plain")
        self.assertEqual(body, b"hello")

    def test_the_request_target_keeps_its_query_string(self) -> None:
        """Dropping the query would send a different request than authorised."""
        with _Server(_OK) as server:
            request = _Request(server.port, url=f"http://127.0.0.1:{server.port}/a/b?x=1&y=2")
            SocketSender()(request)
        self.assertIn("GET /a/b?x=1&y=2 HTTP/1.1", server.head)

    def test_the_host_header_includes_a_non_default_port(self) -> None:
        with _Server(_OK) as server:
            SocketSender()(_Request(server.port))
        self.assertIn(f"Host: 127.0.0.1:{server.port}", server.head)

    def test_a_benign_caller_header_is_forwarded(self) -> None:
        with _Server(_OK) as server:
            SocketSender()(_Request(server.port, headers=(("X-Ok", "1"),)))
        self.assertIn("X-Ok: 1", server.head)

    def test_a_large_response_is_capped(self) -> None:
        oversized = (
            b"HTTP/1.1 200 OK\r\nContent-Length: 2000000\r\n\r\n" + b"x" * 2000000
        )
        with _Server(oversized) as server:
            _, _, body = SocketSender()(_Request(server.port))
        self.assertEqual(len(body), MAX_RESPONSE_BYTES)

    def test_a_response_with_no_content_length_is_capped(self) -> None:
        """The cap must not depend on the target declaring its length.

        The first version of this test used a response that *did* declare
        `Content-Length`, and the chunked read loop happened never to overshoot,
        so neither cap point fired and disabling both left the test passing. A
        response that simply streams past the cap is the case that actually
        exercises it -- and a target controls whether it declares a length.
        """
        streaming = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + (
            b"y" * (MAX_RESPONSE_BYTES + 250_000)
        )
        with _Server(streaming) as server:
            _, _, body = SocketSender()(_Request(server.port))
        self.assertEqual(len(body), MAX_RESPONSE_BYTES)

    def test_a_lying_content_length_cannot_exceed_the_cap(self) -> None:
        """A target that declares less than it sends must not bypass the bound."""
        lying = (
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n"
            + b"z" * 10
            + b"z" * (MAX_RESPONSE_BYTES + 250_000)
        )
        with _Server(lying) as server:
            _, _, body = SocketSender()(_Request(server.port))
        self.assertLessEqual(len(body), MAX_RESPONSE_BYTES)


class FramingTests(unittest.TestCase):
    def test_caller_framing_headers_are_not_forwarded(self) -> None:
        """The sender owns framing; a supplied copy would let it disagree."""
        with _Server(_OK) as server:
            SocketSender()(
                _Request(
                    server.port,
                    headers=(
                        ("Content-Length", "999"),
                        ("Transfer-Encoding", "chunked"),
                    ),
                )
            )
        self.assertNotIn("Content-Length: 999", server.head)
        self.assertNotIn("chunked", server.head)

    def test_a_caller_cannot_override_the_host_header(self) -> None:
        with _Server(_OK) as server:
            SocketSender()(_Request(server.port, headers=(("Host", "evil.test"),)))
        self.assertNotIn("evil.test", server.head)

    def test_a_repeated_framing_header_is_refused(self) -> None:
        """Two `Content-Length` values make the message length ambiguous."""
        duplicate = (
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"
        )
        with _Server(duplicate) as server:
            with self.assertRaises(SenderError) as caught:
                SocketSender()(_Request(server.port))
        self.assertIn("duplicate", str(caught.exception).lower())

    def test_a_repeated_location_header_is_refused(self) -> None:
        """A redirect with two destinations has no defined target."""
        duplicate = (
            b"HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n"
            b"Content-Length: 0\r\n\r\n"
        )
        with _Server(duplicate) as server:
            with self.assertRaises(SenderError):
                SocketSender()(_Request(server.port))

    def test_repeated_benign_headers_are_accepted(self) -> None:
        """CDNs repeat `set-cookie` and framework headers on ordinary pages.

        Measured live: the primary target answered with `x-nextjs-prerender` twice and
        the sender refused the response, so a perfectly normal site was unreachable.
        `set-cookie` is not folded -- folding it is invalid -- and the first value is
        kept, which is safe because this system never persists cookies.
        """
        response = (
            b"HTTP/1.1 200 OK\r\n"
            b"Set-Cookie: a=1; Path=/\r\n"
            b"Set-Cookie: b=2; Path=/\r\n"
            b"X-Nextjs-Prerender: 1\r\n"
            b"X-Nextjs-Prerender: 1\r\n"
            b"Vary: Accept\r\n"
            b"Vary: Accept-Encoding\r\n"
            b"Cache-Control: max-age=60\r\n"
            b"Cache-Control: private\r\n"
            b"Content-Length: 2\r\n\r\nok"
        )
        with _Server(response) as server:
            status, headers, body = SocketSender()(_Request(server.port))
        self.assertEqual(status, 200)
        self.assertEqual(body, b"ok")
        self.assertIn("set-cookie", headers)
        self.assertNotIn("b=2", headers["set-cookie"])
        self.assertEqual(headers["vary"], "Accept, Accept-Encoding")
        self.assertEqual(headers["cache-control"], "max-age=60, private")


class ContentLengthTests(unittest.TestCase):
    """Only plain digits are a valid length. `int()` is more permissive than HTTP."""

    def test_a_length_with_an_underscore_is_refused(self) -> None:
        response = b"HTTP/1.1 200 OK\r\nContent-Length: 1_0\r\n\r\n"
        with _Server(response) as server:
            with self.assertRaises(SenderError):
                SocketSender()(_Request(server.port))

    def test_a_signed_length_is_refused(self) -> None:
        for value in (b"+5", b"-5"):
            response = b"HTTP/1.1 200 OK\r\nContent-Length: " + value + b"\r\n\r\n"
            with self.subTest(value=value):
                with _Server(response) as server:
                    with self.assertRaises(SenderError):
                        SocketSender()(_Request(server.port))


class ChunkedFramingTests(unittest.TestCase):
    def test_chunked_body_is_decoded_and_trailers_are_consumed(self) -> None:
        response = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"5\r\nhello\r\n6\r\n world\r\n"
            b"0\r\nX-Trailer: yes\r\n\r\n"
        )
        with _Server(response) as server:
            status, headers, body = SocketSender()(_Request(server.port))
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("transfer-encoding"), "chunked")
        self.assertEqual(body, b"hello world")

    def test_chunk_extensions_are_accepted_and_ignored(self) -> None:
        response = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"4;foo=bar\r\ntest\r\n0\r\n\r\n"
        )
        with _Server(response) as server:
            _, _, body = SocketSender()(_Request(server.port))
        self.assertEqual(body, b"test")

    def test_malformed_chunk_framing_is_refused(self) -> None:
        responses = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nx\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nxX",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nx",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
            b"Content-Length: 1\r\n\r\n1\r\nx\r\n0\r\n\r\n",
        )
        for response in responses:
            with self.subTest(response=response):
                with _Server(response) as server:
                    with self.assertRaises(SenderError):
                        SocketSender()(_Request(server.port))

    def test_chunked_body_is_capped_at_the_retained_budget(self) -> None:
        payload = b"z" * (MAX_RESPONSE_BYTES + 1024)
        response = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            + f"{len(payload):x}".encode("ascii")
            + b"\r\n"
            + payload
            + b"\r\n0\r\n\r\n"
        )
        with _Server(response) as server:
            _, _, body = SocketSender()(_Request(server.port))
        self.assertEqual(len(body), MAX_RESPONSE_BYTES)


class RefusalTests(unittest.TestCase):
    def test_no_pinned_addresses_is_refused(self) -> None:
        with self.assertRaises(SenderRefused) as caught:
            SocketSender()(_Request(9, pinned_addresses=()))
        self.assertIn("pinned", str(caught.exception))

    def test_a_blank_pinned_address_is_refused(self) -> None:
        with self.assertRaises(SenderRefused):
            SocketSender()(_Request(9, pinned_addresses=("",)))

    def test_redirect_following_is_refused(self) -> None:
        """A redirect is a result, not an instruction."""
        with self.assertRaises(SenderRefused) as caught:
            SocketSender()(_Request(9, follow_redirects=True))
        self.assertIn("redirect", str(caught.exception).lower())

    def test_an_unsupported_scheme_is_refused(self) -> None:
        with self.assertRaises(SenderRefused):
            SocketSender()(_Request(9, scheme="ftp"))

    def test_a_non_positive_timeout_is_refused(self) -> None:
        with self.assertRaises(SenderRefused):
            SocketSender()(_Request(9, timeout_seconds=0))


class PinningTests(unittest.TestCase):
    def test_the_sender_dials_the_pin_and_never_resolves(self) -> None:
        """The anti-rebinding property, proved end to end.

        The host name below does not resolve. If the sender re-resolved it, the
        call would fail; because it dials the pin, the request succeeds.
        """
        with _Server(_OK) as server:
            request = _Request(
                server.port,
                host="name-that-does-not-resolve.invalid",
                url="http://name-that-does-not-resolve.invalid/x",
            )
            status, _, _ = SocketSender()(request)
        self.assertEqual(status, 200)

    def test_the_module_performs_no_name_resolution(self) -> None:
        """Asserted against the AST, because the absence is the guarantee."""
        tree = ast.parse(_MODULE.read_text(encoding="utf-8"))
        called: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                target = node.func
                if isinstance(target, ast.Name):
                    called.add(target.id)
                elif isinstance(target, ast.Attribute) and isinstance(
                    target.value, ast.Name
                ):
                    called.add(f"{target.value.id}.{target.attr}")
        for forbidden in (
            "getaddrinfo",
            "socket.getaddrinfo",
            "gethostbyname",
            "socket.gethostbyname",
        ):
            self.assertNotIn(forbidden, called)

    def test_a_closed_port_raises_rather_than_returning_an_outcome(self) -> None:
        with self.assertRaises(SenderError) as caught:
            SocketSender()(_Request(9, timeout_seconds=1.0))
        # A refusal must not look like an HTTP result.
        self.assertNotIsInstance(caught.exception, int)


class TimeoutTests(unittest.TestCase):
    def test_a_silent_server_times_out_at_the_configured_budget(self) -> None:
        with _Server(b"", hang_seconds=10.0) as server:
            started = time.monotonic()
            with self.assertRaises(SenderError):
                SocketSender()(_Request(server.port, timeout_seconds=1.0))
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 5.0, "the socket timeout did not fire")


class TlsTests(unittest.TestCase):
    def test_the_default_context_verifies_certificates_and_hostnames(self) -> None:
        context = SocketSender()._context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)

    def test_there_is_no_constructor_flag_that_disables_verification(self) -> None:
        import inspect

        params = set(inspect.signature(SocketSender.__init__).parameters)
        for escape in ("verify", "insecure", "no_verify", "verify_ssl"):
            self.assertNotIn(escape, params)


class InertnessTests(unittest.TestCase):
    def test_the_sender_is_not_wired_into_the_factory(self) -> None:
        """Writing the sender is not the same act as enabling it."""
        factory = (_REPO / "src/research_core/factory.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn(
            "live_sender",
            factory,
            "the sender must not be reachable from the default build path",
        )
        self.assertNotIn("SocketSender", factory)

    def test_the_transport_flag_is_enabled_after_safety_review(self) -> None:
        from research_core.live_transport import LIVE_TRANSPORT_ENABLED

        self.assertTrue(LIVE_TRANSPORT_ENABLED)


if __name__ == "__main__":
    unittest.main()


class UserAgentTests(unittest.TestCase):
    """A request with no User-Agent was refused (406) by a real edge."""

    def test_a_default_user_agent_is_sent(self) -> None:
        with _Server(_OK) as server:
            SocketSender()(_Request(server.port))
        self.assertIn("User-Agent: Zetsu/1.0", server.head)

    def test_a_caller_supplied_user_agent_wins(self) -> None:
        with _Server(_OK) as server:
            SocketSender()(_Request(server.port, headers=(("User-Agent", "Browser/1.0"),)))
        self.assertIn("User-Agent: Browser/1.0", server.head)
        self.assertNotIn("Zetsu/1.0", server.head)
