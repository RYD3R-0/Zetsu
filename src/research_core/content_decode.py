"""Bounded HTTP content-coding decoding for response bodies.

Real origins and CDNs may send a response with a ``Content-Encoding`` layer even
when the client did not ask for one. Treating compressed bytes as UTF-8 makes a
page or JSON body look like garbage, so verifiers and recon lose the response
rather than observing it. This module removes one or more coding layers using
only the Python standard library (gzip/x-gzip and deflate) and always fails
closed: an unsupported coding, a corrupt stream, or a decoded size past the
budget returns a structured error while leaving the caller's original body
untouched.

Brotli and zstd are not decoded here because the core has no third-party runtime
dependency. They are reported as unsupported rather than silently guessed.
"""
from __future__ import annotations

import gzip
import io
import zlib
from dataclasses import dataclass

MAX_DECODED_BYTES = 1_048_576
MAX_CONTENT_CODINGS = 4


class ContentDecodeError(ValueError):
    """A content-coding layer could not be decoded safely."""

    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class ContentDecodeResult:
    body: bytes
    applied: tuple[str, ...]
    coding: str
    decoded: bool
    error_code: str = ""
    error_detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "body": self.body,
            "applied": list(self.applied),
            "coding": self.coding,
            "decoded": self.decoded,
            "error_code": self.error_code,
            "error_detail": self.error_detail,
        }


def normalize_coding(value: object) -> str:
    return ",".join(
        part.strip().lower()
        for part in str(value or "").split(",")
        if part.strip()
    )


def supported_codings(value: object) -> tuple[str, ...]:
    coding = normalize_coding(value)
    if not coding or coding == "identity":
        return ()
    return tuple(part.strip() for part in coding.split(",") if part.strip())


def _read_bounded(reader: object, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    retained = 0
    while True:
        chunk = reader.read(min(65_536, max_bytes + 1 - retained))
        if not chunk:
            break
        retained += len(chunk)
        if retained > max_bytes:
            raise ContentDecodeError(
                "DECODED_TOO_LARGE",
                "decoded body exceeds the response budget",
            )
        chunks.append(chunk)
    return b"".join(chunks)


def _decode_gzip(body: bytes, max_bytes: int) -> bytes:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(body)) as stream:
            return _read_bounded(stream, max_bytes)
    except ContentDecodeError:
        raise
    except (OSError, EOFError, zlib.error) as exc:
        raise ContentDecodeError(
            "INVALID_COMPRESSED_BODY",
            f"gzip stream could not be decoded ({type(exc).__name__})",
        ) from exc


def _decode_deflate(body: bytes, max_bytes: int) -> bytes:
    last_error: Exception | None = None
    for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
        try:
            decoder = zlib.decompressobj(wbits)
            out = decoder.decompress(body, max_bytes + 1)
            if len(out) > max_bytes:
                raise ContentDecodeError(
                    "DECODED_TOO_LARGE",
                    "decoded body exceeds the response budget",
                )
            if decoder.unconsumed_tail:
                raise ContentDecodeError(
                    "DECODED_TOO_LARGE",
                    "decoded body exceeds the response budget",
                )
            out += decoder.flush()
            if len(out) > max_bytes:
                raise ContentDecodeError(
                    "DECODED_TOO_LARGE",
                    "decoded body exceeds the response budget",
                )
            if not decoder.eof:
                raise zlib.error("incomplete deflate stream")
            return out
        except ContentDecodeError:
            raise
        except zlib.error as exc:
            last_error = exc
            continue
    raise ContentDecodeError(
        "INVALID_COMPRESSED_BODY",
        f"deflate stream could not be decoded ({type(last_error).__name__})",
    )


def _decode_one(coding: str, body: bytes, max_bytes: int) -> bytes:
    name = coding.strip().lower()
    if name in {"gzip", "x-gzip"}:
        return _decode_gzip(body, max_bytes)
    if name == "deflate":
        return _decode_deflate(body, max_bytes)
    raise ContentDecodeError(
        "UNSUPPORTED_CONTENT_CODING",
        f"content-coding {name!r} is not supported by the local decoder",
    )


def decode_content_encoding(
    coding: object,
    body: bytes,
    *,
    max_bytes: int = MAX_DECODED_BYTES,
) -> ContentDecodeResult:
    """Decode declared content-coding layers, failing closed to the raw body.

    A ``Content-Encoding: gzip, br`` list means the codings were applied in
    order, so decoding runs in reverse order. If any layer is unsupported or
    fails, the original body is returned with ``decoded=False`` and a stable
    non-secret error code; a caller never receives a partial decode.
    """
    if not isinstance(body, (bytes, bytearray)):
        raise TypeError("content body must be bytes")
    raw = bytes(body)
    codings = supported_codings(coding)
    normalized = normalize_coding(coding) or "identity"
    if not codings or codings == ("identity",):
        return ContentDecodeResult(
            body=raw,
            applied=(),
            coding=normalized,
            decoded=False,
        )
    if not raw:
        # HEAD/204/304 responses can declare a coding while carrying no body.
        return ContentDecodeResult(
            body=raw,
            applied=(),
            coding=normalized,
            decoded=False,
        )
    if len(codings) > MAX_CONTENT_CODINGS:
        return ContentDecodeResult(
            body=raw,
            applied=(),
            coding=normalized,
            decoded=False,
            error_code="TOO_MANY_CONTENT_CODINGS",
            error_detail=(
                f"content-coding layers exceed the {MAX_CONTENT_CODINGS}-layer limit"
            ),
        )
    if "identity" in codings:
        return ContentDecodeResult(
            body=raw,
            applied=(),
            coding=normalized,
            decoded=False,
            error_code="INVALID_CONTENT_CODING",
            error_detail="identity cannot be combined with another content-coding",
        )
    current = raw
    applied: list[str] = []
    for name in reversed(codings):
        try:
            current = _decode_one(name, current, max_bytes)
            applied.append(name)
        except ContentDecodeError as exc:
            return ContentDecodeResult(
                body=raw,
                applied=(),
                coding=normalized,
                decoded=False,
                error_code=exc.code,
                error_detail=exc.detail,
            )
    return ContentDecodeResult(
        body=current,
        applied=tuple(applied),
        coding=normalized,
        decoded=True,
    )


__all__ = [
    "ContentDecodeError",
    "ContentDecodeResult",
    "MAX_CONTENT_CODINGS",
    "MAX_DECODED_BYTES",
    "decode_content_encoding",
    "normalize_coding",
    "supported_codings",
]
