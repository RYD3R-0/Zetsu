"""Bounded HTTP content-coding decoding for response bodies."""
from __future__ import annotations

import gzip
import unittest
import zlib

from research_core.content_decode import (
    MAX_CONTENT_CODINGS,
    MAX_DECODED_BYTES,
    decode_content_encoding,
    normalize_coding,
    supported_codings,
)


class ContentDecodeTests(unittest.TestCase):
    def test_gzip_and_deflate_decode_to_the_original_body(self) -> None:
        original = b"<html><body>hello compressed world</body></html>"
        gzip_result = decode_content_encoding("gzip", gzip.compress(original))
        self.assertTrue(gzip_result.decoded)
        self.assertEqual(gzip_result.body, original)
        self.assertEqual(gzip_result.applied, ("gzip",))
        deflate_result = decode_content_encoding(
            "deflate", zlib.compress(original)
        )
        self.assertTrue(deflate_result.decoded)
        self.assertEqual(deflate_result.body, original)
        raw_deflate = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        raw_body = raw_deflate.compress(original) + raw_deflate.flush()
        raw_result = decode_content_encoding("deflate", raw_body)
        self.assertTrue(raw_result.decoded)
        self.assertEqual(raw_result.body, original)

    def test_multiple_codings_are_decoded_in_reverse_order(self) -> None:
        original = b'{"ok": true, "text": "multi layer"}'
        compressed = gzip.compress(zlib.compress(original))
        result = decode_content_encoding("deflate, gzip", compressed)
        self.assertTrue(result.decoded)
        self.assertEqual(result.body, original)
        self.assertEqual(result.applied, ("gzip", "deflate"))

    def test_identity_and_empty_header_leave_body_unchanged(self) -> None:
        for header in ("", "identity", "Identity"):
            with self.subTest(header=header):
                result = decode_content_encoding(header, b"plain")
                self.assertEqual(result.body, b"plain")
                self.assertFalse(result.decoded)
                self.assertEqual(result.error_code, "")

    def test_unsupported_or_corrupt_coding_fails_closed_to_raw_body(self) -> None:
        raw = b"not actually gzip"
        corrupt = decode_content_encoding("gzip", raw)
        self.assertFalse(corrupt.decoded)
        self.assertEqual(corrupt.body, raw)
        self.assertEqual(corrupt.error_code, "INVALID_COMPRESSED_BODY")
        unsupported = decode_content_encoding("br", raw)
        self.assertFalse(unsupported.decoded)
        self.assertEqual(unsupported.body, raw)
        self.assertEqual(unsupported.error_code, "UNSUPPORTED_CONTENT_CODING")
        mixed = decode_content_encoding("identity, gzip", gzip.compress(raw))
        self.assertFalse(mixed.decoded)
        self.assertEqual(mixed.body, gzip.compress(raw))
        self.assertEqual(mixed.error_code, "INVALID_CONTENT_CODING")

    def test_decoded_size_is_bounded(self) -> None:
        compressed = gzip.compress(b"a" * (MAX_DECODED_BYTES + 128))
        result = decode_content_encoding("gzip", compressed)
        self.assertFalse(result.decoded)
        self.assertEqual(result.body, compressed)
        self.assertEqual(result.error_code, "DECODED_TOO_LARGE")

    def test_too_many_coding_layers_and_empty_body_are_bounded_noops(self) -> None:
        body = b"payload"
        compressed = body
        for _ in range(MAX_CONTENT_CODINGS + 1):
            compressed = gzip.compress(compressed)
        too_many = decode_content_encoding(
            ",".join(["gzip"] * (MAX_CONTENT_CODINGS + 1)), compressed
        )
        self.assertFalse(too_many.decoded)
        self.assertEqual(too_many.body, compressed)
        self.assertEqual(too_many.error_code, "TOO_MANY_CONTENT_CODINGS")
        empty = decode_content_encoding("gzip", b"")
        self.assertFalse(empty.decoded)
        self.assertEqual(empty.body, b"")
        self.assertEqual(empty.error_code, "")

    def test_coding_normalization_helpers(self) -> None:
        self.assertEqual(normalize_coding(" GZip , deflate "), "gzip,deflate")
        self.assertEqual(supported_codings("gzip, deflate"), ("gzip", "deflate"))
        self.assertEqual(supported_codings("identity"), ())


if __name__ == "__main__":
    unittest.main()
