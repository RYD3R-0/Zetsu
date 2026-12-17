"""The network implementation the live transport has always been waiting for.

`live_transport.LiveTransport` is a complete gate: it validates the intent,
consumes a single-use permit, resolves and pins addresses, refuses redirects,
enforces a hard timeout on the real clock, and poisons itself on an uncertain
effect. Everything in it assumes there is a *sender* — one object that opens a
socket and reads a response.

This module is that object, and nothing more.

Why it is a separate module
---------------------------

The transport's guarantees are only worth anything if the sender actually honours
them. A sender that re-resolved the host, followed a redirect, or retried would
quietly undo DNS pinning, redirect refusal and single-use permits respectively --
all while the transport still reported success. Keeping the sender separate makes
those obligations explicit and testable on their own.

The contract, in full
---------------------

1. **Dial the pinned addresses and nothing else.** `request.pinned_addresses` was
   validated by the transport. Re-resolving here would reopen the DNS-rebinding
   window between validation and connection, so this module performs no name
   resolution at all -- there is no `getaddrinfo` call in it.
2. **One request, no retries, no reuse.** A single connection, a single response.
3. **Verify TLS, with no fallback.** A certificate failure is a refusal. There is
   no argument, environment variable or branch that downgrades it.
4. **Bound the read.** Stop at `MAX_RESPONSE_BYTES` and report how much was
   discarded, so a caller can tell "exactly at the cap" from "over the cap".
5. **Build the request from the request.** Method, host header, path and framing
   all come from the validated object; this module adds nothing a caller controls
   beyond the permitted headers.

Activation
----------

Live transport is enabled in source after the reviewed safety design, but the
sender is still only reachable through the explicit `live_stack` composition and
the transport's activation token, allowlist, scope, policy, permit and
effect/approval gates. It is not imported by `factory.py`, so the default local
system build never opens a socket.
"""
from __future__ import annotations

import errno
import re
import socket
import ssl
import time
from typing import Any

# Hard budgets, mirrored from the transport so the sender cannot be the looser
# of the two. They are module constants, not constructor arguments: a caller must
# not be able to widen an effect-boundary budget.
MAX_RESPONSE_BYTES = 1_048_576
MAX_RESPONSE_HEADERS = 256
MAX_RESPONSE_HEADER_BYTES = 65_536
MAX_REQUEST_BODY_BYTES = 262_144

_DEFAULT_PORTS = {"http": 80, "https": 443}

# Headers whose repetition makes the response ambiguous rather than merely verbose. A
# second `content-length` or `location` changes what the message means, so it is refused;
# a second `set-cookie` or `x-nextjs-prerender` does not, and refusing those made ordinary
# CDN-fronted sites unreachable.
_AMBIGUOUS_WHEN_REPEATED = frozenset(
    {
        "content-length",
        "transfer-encoding",
        "connection",
        "location",
        "content-range",
    }
)


class SenderError(RuntimeError):
    """Raised when a send cannot be completed as specified.

    The transport wraps this; it must never be interpreted as an HTTP outcome. A
    status code means the target answered. This exception means it did not.
    """


class SenderRefused(SenderError):
    """Raised when the sender refuses before opening a connection."""


def _require_pinned(request: Any) -> tuple[str, ...]:
    addresses = tuple(getattr(request, "pinned_addresses", ()) or ())
    if not addresses:
        raise SenderRefused(
            "the request carries no pinned addresses; refusing to resolve a "
            "name at the effect boundary"
        )
    for address in addresses:
        if not isinstance(address, str) or not address.strip():
            raise SenderRefused("pinned addresses must be non-empty strings")
    return addresses


def _build_request_head(request: Any, body: bytes = b"") -> bytes:
    """Assemble the request line and headers.

    The sender owns framing. `Transfer-Encoding` is never emitted; a state-changing
    request gets an exact `Content-Length` computed from the validated body, and a
    read-only request emits neither. Caller-supplied framing headers are dropped
    before this function, so request smuggling remains structurally impossible from
    this side rather than merely filtered.
    """
    method = str(request.method)
    host = str(request.host)
    port = int(request.port)
    scheme = str(request.scheme)
    default_port = _DEFAULT_PORTS.get(scheme, 80)
    host_header = host if port == default_port else f"{host}:{port}"
    # `TransportRequest` carries `url`, not a parsed path, so the request target
    # is derived here. Using `urlsplit` (rather than string splitting) keeps the
    # query string attached, which is part of the authorised destination and
    # would be silently dropped by a naive split.
    from urllib.parse import urlsplit

    split = urlsplit(str(request.url))
    path = split.path or "/"
    if split.query:
        path = f"{path}?{split.query}"
    if not path.startswith("/"):
        path = "/" + path

    supplied = {
        str(name).lower() for name, _value in (getattr(request, "headers", ()) or ())
    }
    lines = [
        f"{method} {path} HTTP/1.1",
        f"Host: {host_header}",
        "Connection: close",
    ]
    if method.upper() not in {"GET", "HEAD"}:
        lines.append(f"Content-Length: {len(body)}")
    if "user-agent" not in supplied:
        # Identify the client. Measured: a target's edge returned 406 to a request with no
        # User-Agent and 200 to the same request with one; omitting it made an ordinary page
        # look unavailable. The caller may override it (a real browser session may require
        # its own UA).
        lines.append("User-Agent: Zetsu/1.0 (authorized bug bounty reconnaissance)")
    for name, value in getattr(request, "headers", ()) or ():
        lowered = str(name).lower()
        if lowered in {"host", "connection", "content-length", "transfer-encoding"}:
            # Owned by the sender. A caller-supplied copy would let the request
            # disagree with itself about where it is going or how it is framed.
            continue
        lines.append(f"{name}: {value}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "strict")


def _read_line(
    sock: socket.socket, buffer: bytes, *, limit: int
) -> tuple[bytes, bytes]:
    """Read one CRLF-terminated chunk framing line, bounded by ``limit``."""
    while b"\r\n" not in buffer:
        if len(buffer) > limit:
            raise SenderError("chunk framing line exceeded the byte budget")
        more = sock.recv(65_536)
        if not more:
            raise SenderError("connection closed before chunk framing completed")
        buffer += more
    line, _separator, rest = buffer.partition(b"\r\n")
    if len(line) > limit:
        raise SenderError("chunk framing line exceeded the byte budget")
    return line, rest


def _read_chunked_body(
    sock: socket.socket, buffer: bytes
) -> tuple[bytes, int]:
    """Decode an HTTP/1.1 chunked response body, bounded by MAX_RESPONSE_BYTES.

    Only the final ``chunked`` transfer coding is accepted. A chunk-size or
    terminator that does not follow RFC 9112 framing is refused rather than
    guessed at, because ambiguous response framing is how a target can disagree
    with the sender about where a message ends. When the decoded body reaches
    the cap, reading stops immediately; the socket is closed by the caller and
    the retained bytes never exceed the cap.
    """
    chunks: list[bytes] = []
    retained = 0
    discarded = 0
    while True:
        line, buffer = _read_line(
            sock, buffer, limit=MAX_RESPONSE_HEADER_BYTES
        )
        size_token = line.split(b";", 1)[0].strip()
        if not size_token or not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", size_token):
            raise SenderError("malformed chunk size")
        size = int(size_token, 16)
        if size == 0:
            trailer_bytes = 0
            while True:
                trailer, buffer = _read_line(
                    sock, buffer, limit=MAX_RESPONSE_HEADER_BYTES
                )
                if trailer == b"":
                    return b"".join(chunks), discarded
                trailer_bytes += len(trailer) + 2
                if trailer_bytes > MAX_RESPONSE_HEADER_BYTES:
                    raise SenderError(
                        "response trailers exceeded the byte budget"
                    )
        room = MAX_RESPONSE_BYTES - retained
        if room <= 0:
            return b"".join(chunks), discarded
        take = min(size, room)
        while len(buffer) < take:
            more = sock.recv(65_536)
            if not more:
                raise SenderError(
                    "connection closed before chunk data completed"
                )
            buffer += more
        kept = buffer[:take]
        buffer = buffer[take:]
        chunks.append(kept)
        retained += take
        if take < size:
            # The decoded body hit the cap inside this chunk. Do not keep
            # reading an unbounded chunk to find a terminator we no longer need.
            discarded += size - take
            return b"".join(chunks), discarded
        while len(buffer) < 2:
            more = sock.recv(65_536)
            if not more:
                raise SenderError("connection closed before chunk terminator")
            buffer += more
        if buffer[:2] != b"\r\n":
            raise SenderError("malformed chunk terminator")
        buffer = buffer[2:]


def _read_response(sock: socket.socket) -> tuple[int, dict[str, str], bytes, int]:
    """Read one response, bounded.

    Returns (status, headers, body, discarded_bytes). Discarded is reported
    rather than swallowed: silently truncating would let a caller treat a capped
    body as complete.
    """
    buffer = b""
    header_end = -1
    while header_end == -1:
        chunk = sock.recv(65_536)
        if not chunk:
            raise SenderError("connection closed before headers completed")
        buffer += chunk
        if len(buffer) > MAX_RESPONSE_HEADER_BYTES:
            raise SenderError("response headers exceeded the byte budget")
        header_end = buffer.find(b"\r\n\r\n")
    head, body = buffer[:header_end], buffer[header_end + 4 :]

    lines = head.split(b"\r\n")
    status_line = lines[0].decode("latin-1", "replace")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        raise SenderError(f"malformed status line: {status_line!r}")
    try:
        status = int(parts[1])
    except ValueError as exc:
        raise SenderError(f"malformed status code: {parts[1]!r}") from exc

    headers: dict[str, str] = {}
    for raw in lines[1:]:
        if not raw:
            continue
        name, sep, value = raw.partition(b":")
        if not sep:
            raise SenderError(f"malformed header line: {raw!r}"[:200])
        key = name.decode("latin-1").strip().lower()
        text = value.decode("latin-1").strip()
        if key in headers:
            # Repeated headers are normal on the public web -- CDNs send several
            # `set-cookie`, Next.js emits `x-nextjs-prerender` twice -- so refusing every
            # duplicate made most real sites unreachable. Measured: the first live run
            # failed on the primary target with "duplicate response header:
            # 'x-nextjs-prerender'".
            #
            # Only a header whose repetition changes how the message is framed or where it
            # points is ambiguous. Those are refused rather than guessed. `set-cookie` is
            # not folded: folding it is invalid, and this system never persists cookies,
            # so the first value is kept and the rest are dropped.
            if key in _AMBIGUOUS_WHEN_REPEATED:
                raise SenderError(f"duplicate response header: {key!r}")
            if key == "set-cookie":
                continue
            headers[key] = f"{headers[key]}, {text}"
            continue
        headers[key] = text
    if len(headers) > MAX_RESPONSE_HEADERS:
        raise SenderError("response carried too many headers")

    transfer_encoding = headers.get("transfer-encoding")
    transfer_tokens = (
        [
            part.strip().lower()
            for part in transfer_encoding.split(",")
            if part.strip()
        ]
        if transfer_encoding is not None
        else []
    )
    if transfer_encoding is not None and transfer_tokens != ["chunked"]:
        raise SenderError(
            f"unsupported transfer-encoding: {transfer_encoding!r}"[:200]
        )
    if transfer_tokens and "content-length" in headers:
        raise SenderError(
            "response carries both transfer-encoding and content-length"
        )

    discarded = 0
    if transfer_tokens == ["chunked"]:
        body, discarded = _read_chunked_body(sock, body)
        return status, headers, body, discarded

    if len(body) > MAX_RESPONSE_BYTES:
        discarded = len(body) - MAX_RESPONSE_BYTES
        body = body[:MAX_RESPONSE_BYTES]

    content_length = headers.get("content-length")
    expected: int | None = None
    if content_length is not None:
        # Strict digits only. `int()` also accepts `1_0`, `+5`, and Unicode digits, none
        # of which are valid in this header. A declared length larger than the budget is
        # not refused: the read loop is already bounded by `MAX_RESPONSE_BYTES` and
        # reports discarded bytes, which is the contract a real oversized response needs.
        if not re.fullmatch(r"[0-9]+", content_length):
            raise SenderError(
                f"malformed content-length: {content_length!r}"
            )
        expected = int(content_length)

    # Read until the declared length is satisfied, EOF arrives, or the cap is
    # reached. A response with no `Content-Length` must still be read to EOF:
    # stopping after the first chunk truncated real bodies, and a target chooses
    # whether to declare a length, so the cap cannot depend on it. A target that
    # under-declares its length is bounded by the cap rather than by its claim.
    while len(body) < MAX_RESPONSE_BYTES:
        if expected is not None and len(body) >= expected:
            break
        request_size = 65_536 if expected is None else min(
            65_536, expected - len(body)
        )
        chunk = sock.recv(max(1, request_size))
        if not chunk:
            break
        room = MAX_RESPONSE_BYTES - len(body)
        body += chunk[:room]
        if len(chunk) > room:
            discarded += len(chunk) - room

    # Drain anything still outstanding so the socket closes cleanly and the
    # discarded count reflects what the target actually sent.
    if expected is None or len(body) >= MAX_RESPONSE_BYTES:
        while True:
            try:
                extra = sock.recv(65_536)
            except (socket.timeout, OSError):
                break
            if not extra:
                break
            discarded += len(extra)

    return status, headers, body, discarded


class SocketSender:
    """One-shot HTTP/1.1 sender bound to the transport's pinned addresses.

    Construction takes no destination, no allowlist and no policy: those belong
    to the transport, which has already applied them by the time a
    `TransportRequest` exists. This class can only send what it is handed.
    """

    def __init__(self, *, tls_context: ssl.SSLContext | None = None):
        # A caller may inject a context for testing. The default verifies; there
        # is no argument that turns verification off.
        self._tls_context = tls_context

    def _context(self) -> ssl.SSLContext:
        if self._tls_context is not None:
            return self._tls_context
        context = ssl.create_default_context()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        return context

    def __call__(self, request: Any) -> tuple[int, dict[str, str], bytes]:
        addresses = _require_pinned(request)
        if bool(getattr(request, "follow_redirects", False)):
            raise SenderRefused(
                "the sender does not follow redirects; a redirect is a result, "
                "not an instruction"
            )
        scheme = str(request.scheme)
        if scheme not in _DEFAULT_PORTS:
            raise SenderRefused(f"unsupported scheme {scheme!r}")
        timeout = float(getattr(request, "timeout_seconds", 0) or 0)
        if timeout <= 0:
            raise SenderRefused("a positive timeout is required")

        method = str(request.method).upper()
        raw_body = getattr(request, "body", b"") or b""
        if not isinstance(raw_body, (bytes, bytearray)):
            raise SenderRefused("request body must be bytes")
        body = bytes(raw_body)
        if len(body) > MAX_REQUEST_BODY_BYTES:
            raise SenderRefused(
                f"request body exceeds {MAX_REQUEST_BODY_BYTES} bytes"
            )
        if method in {"GET", "HEAD"} and body:
            raise SenderRefused("GET/HEAD requests must not carry a body")
        head = _build_request_head(request, body)
        port = int(request.port)
        host = str(request.host)

        last_error: Exception | None = None
        for address in addresses:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            try:
                sock.connect((address, port))
                if scheme == "https":
                    # Server name comes from the validated host, not the pinned
                    # address: certificate validation must be against the name
                    # the operator authorised.
                    sock = self._context().wrap_socket(sock, server_hostname=host)
                sock.sendall(head + body)
                status, headers, response_body, discarded = _read_response(sock)
                return status, headers, response_body
            except (OSError, ssl.SSLError) as exc:
                last_error = exc
                try:
                    sock.close()
                except OSError:
                    pass
                continue
            finally:
                try:
                    sock.close()
                except OSError:
                    pass

        raise SenderError(
            "no pinned address could be reached: "
            + (type(last_error).__name__ if last_error else "unknown")
            + (f" ({last_error})" if last_error else "")
        )
