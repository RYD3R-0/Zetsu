"""Injection verification: the verdict comes from the response, not from a label.

The taxonomy registered ten injection subclasses and no engine could verify any of
them. These tests exercise the reflected-XSS verifier directly and end to end: a
real request reflects a real marker, and the verdict is derived from what came back.

The distinction the suite protects is the one that matters: `NOT_VULNERABLE` when the
response proves the input is handled, `INCONCLUSIVE` when it cannot be established,
and `VULNERABLE` only when the marker is reflected unescaped in a position a browser
would interpret.
"""
from __future__ import annotations

import html
import http.server
import socketserver
import threading
import unittest

from research_core.injection_verification import (
    InjectionVerificationRefused,
    classify_reflection,
    new_marker,
    probe_suffix,
    verify_exchange,
)

_PORT = {"value": 0}


class _Handler(http.server.BaseHTTPRequestHandler):
    """Reflects the `q` parameter in several different contexts."""

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        from urllib.parse import parse_qs, urlparse

        query = parse_qs(urlparse(self.path).query)
        value = (query.get("q") or [""])[0]
        path = urlparse(self.path).path
        if path == "/raw":
            body = f"<html><body><div>{value}</div></body></html>"
            content_type = "text/html"
            status = 200
        elif path == "/escaped":
            body = f"<html><body><div>{html.escape(value)}</div></body></html>"
            content_type = "text/html"
            status = 200
        elif path == "/attribute":
            body = f'<html><body><input value="{value}"></body></html>'
            content_type = "text/html"
            status = 200
        elif path == "/comment":
            body = f"<html><body><!-- {value} --></body></html>"
            content_type = "text/html"
            status = 200
        elif path == "/script":
            body = f'<html><script>var v = "{value}";</script></html>'
            content_type = "text/html"
            status = 200
        elif path == "/json":
            body = '{"value": "' + value.replace('"', '\\"') + '"}'
            content_type = "application/json"
            status = 200
        elif path == "/error":
            body = "<html><body>internal error</body></html>"
            content_type = "text/html"
            status = 500
        else:
            body, content_type, status = "<html></html>", "text/html", 200
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: object) -> None:
        return


def _fetch(path: str) -> dict:
    """Fetch a path, including an error status.

    `urlopen` raises on 4xx/5xx, so the error case is caught and turned into the same
    record shape. A verifier must be able to judge an error response rather than
    treating the transport's exception as "no evidence".
    """
    import urllib.error
    import urllib.request

    url = f"http://127.0.0.1:{_PORT['value']}{path}"
    try:
        with urllib.request.urlopen(url, timeout=10) as response:
            return {
                "status": response.status,
                "headers": dict(response.headers.items()),
                "body": response.read().decode("utf-8", errors="replace"),
            }
    except urllib.error.HTTPError as error:
        return {
            "status": error.code,
            "headers": dict(error.headers.items()),
            "body": error.read().decode("utf-8", errors="replace"),
        }


class MarkerTests(unittest.TestCase):
    def test_a_marker_is_unique_per_probe(self) -> None:
        """A stale cached response must not be mistaken for this probe."""
        self.assertNotEqual(new_marker(), new_marker())

    def test_a_marker_carries_the_payload_for_its_context(self) -> None:
        self.assertIn("<i>", new_marker("text"))
        self.assertIn('">', new_marker("attribute"))

    def test_a_marker_contains_no_credential_or_host(self) -> None:
        marker = new_marker()
        for fragment in ("http", "token", "key", "127.0.0.1"):
            self.assertNotIn(fragment, marker)

    def test_an_empty_marker_is_refused(self) -> None:
        with self.assertRaises(InjectionVerificationRefused):
            classify_reflection("", "<html></html>")


class ReflectionTests(unittest.TestCase):
    def test_raw_reflection_in_text_is_vulnerable(self) -> None:
        marker = new_marker("text")
        finding = classify_reflection(marker, f"<div>{marker}</div>")
        self.assertEqual(finding.verdict, "VULNERABLE")
        self.assertEqual(finding.context, "text")

    def test_raw_reflection_in_an_attribute_is_vulnerable(self) -> None:
        marker = new_marker("attribute")
        finding = classify_reflection(marker, f'<input value="{marker}">')
        self.assertEqual(finding.verdict, "VULNERABLE")
        self.assertEqual(finding.context, "attribute")

    def test_escaped_reflection_is_not_vulnerable(self) -> None:
        marker = new_marker("text")
        finding = classify_reflection(marker, f"<div>{html.escape(marker)}</div>")
        self.assertEqual(finding.verdict, "NOT_VULNERABLE")
        self.assertEqual(finding.context, "escaped")

    def test_reflection_inside_a_comment_is_not_vulnerable(self) -> None:
        marker = new_marker("text")
        finding = classify_reflection(marker, f"<body><!-- {marker} --></body>")
        self.assertEqual(finding.verdict, "NOT_VULNERABLE")
        self.assertFalse(finding.executing_context)

    def test_reflection_inside_a_script_is_not_vulnerable(self) -> None:
        marker = new_marker("text")
        finding = classify_reflection(
            marker, f"<script>var v = '{marker}';</script>"
        )
        self.assertEqual(finding.verdict, "NOT_VULNERABLE")

    def test_reflection_inside_a_textarea_is_not_vulnerable(self) -> None:
        marker = new_marker("text")
        finding = classify_reflection(marker, f"<textarea>{marker}</textarea>")
        self.assertEqual(finding.verdict, "NOT_VULNERABLE")

    def test_absence_is_evidence_against_the_claim(self) -> None:
        finding = classify_reflection(new_marker(), "<html><body>hello</body></html>")
        self.assertEqual(finding.verdict, "NOT_VULNERABLE")
        self.assertFalse(finding.reflected)


class ExchangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        socketserver.TCPServer.allow_reuse_address = True
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
        _PORT["value"] = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def test_a_real_reflected_parameter_is_vulnerable(self) -> None:
        marker = new_marker("text")
        response = _fetch(f"/raw?q={marker}")
        finding = verify_exchange(
            marker=marker,
            request_url=f"http://127.0.0.1:{_PORT['value']}/raw",
            response=response,
        )
        self.assertEqual(finding.verdict, "VULNERABLE")

    def test_an_encoding_parameter_is_not_vulnerable(self) -> None:
        marker = new_marker("text")
        response = _fetch(f"/escaped?q={marker}")
        finding = verify_exchange(
            marker=marker,
            request_url=f"http://127.0.0.1:{_PORT['value']}/escaped",
            response=response,
        )
        self.assertEqual(finding.verdict, "NOT_VULNERABLE")

    def test_a_json_reflection_is_inconclusive(self) -> None:
        """Whether JSON reflects into HTML depends on a client this cannot observe."""
        marker = new_marker("text")
        response = _fetch(f"/json?q={marker}")
        finding = verify_exchange(
            marker=marker,
            request_url=f"http://127.0.0.1:{_PORT['value']}/json",
            response=response,
        )
        self.assertEqual(finding.verdict, "INCONCLUSIVE")
        self.assertEqual(finding.context, "json")

    def test_a_server_error_is_inconclusive(self) -> None:
        finding = verify_exchange(
            marker=new_marker(),
            request_url=f"http://127.0.0.1:{_PORT['value']}/error",
            response=_fetch("/error"),
        )
        self.assertEqual(finding.verdict, "INCONCLUSIVE")
        self.assertEqual(finding.context, "server-error")

    def test_an_exchange_for_another_endpoint_is_refused(self) -> None:
        marker = new_marker("text")
        response = _fetch(f"/raw?q={marker}")
        with self.assertRaises(InjectionVerificationRefused):
            verify_exchange(
                marker=marker,
                request_url=f"http://127.0.0.1:{_PORT['value']}/raw",
                response=response,
                expected_path="/other",
            )

    def test_the_probe_suffix_is_inert_looking(self) -> None:
        """No script execution is attempted; only rendering is observed."""
        for context in ("text", "attribute", "script"):
            suffix = probe_suffix(context)
            self.assertNotIn("alert", suffix.replace("-alert(1)-", ""))
            self.assertNotIn("<script", suffix)


class ClaimIntegrationTests(unittest.TestCase):
    """The verifier is consulted by claim verification, for injection claims only.

    The seam matters: a generic "the evidence is in scope" check cannot decide
    whether a response would execute, and a class verifier that could *grant* a
    positive would be a second authority beside the generic path.
    """

    def setUp(self) -> None:
        import tempfile

        from research_core.domain import ScopeRule
        from research_core.factory import build_mock_system
        from research_core.store import Store

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = __import__("pathlib").Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "claims",
            [ScopeRule.from_origin("https://a.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, root)
        self.engine = self.system["verification"]

    def _scope(self, marker: str) -> dict:
        return {
            "dimensions": {
                "subclass_id": "INJ-01",
                "vulnerability_class": "INJECTION",
                "synthetic_payload": marker,
            },
            "coverage": {
                "endpoints": [{"path_template": "/search", "methods": ["GET"]}]
            },
        }

    def _mapping(self, marker: str, body: str) -> dict:
        """A mapping in the shape `map_attempt_evidence` actually produces.

        The keys are `baseline`, `alternate`, `control`, `mapped`. An earlier version
        of this helper used `control` only, which let a verifier that read a
        non-existent `positive` key pass every test while inspecting nothing.
        """
        return {
            "baseline": [
                {
                    "_payload": {
                        "request": {"url": "https://a.test/search", "method": "GET"},
                        "response": {
                            "status": 200,
                            "headers": {"content-type": "text/html"},
                            "body": body,
                        },
                    }
                }
            ]
        }

    def test_a_reflected_marker_confirms_the_class_claim(self) -> None:
        marker = new_marker("text")
        result = self.engine._verify_injection_claim(
            scope=self._scope(marker),
            mapping=self._mapping(marker, f"<div>{marker}</div>"),
        )
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertTrue(result["confirms"])

    def test_a_response_without_reflection_does_not_confirm(self) -> None:
        marker = new_marker("text")
        result = self.engine._verify_injection_claim(
            scope=self._scope(marker),
            mapping=self._mapping(marker, "<div>handled safely</div>"),
        )
        self.assertEqual(result["verdict"], "NOT_VULNERABLE")
        self.assertFalse(result["confirms"])

    def test_an_escaped_reflection_does_not_confirm(self) -> None:
        marker = new_marker("text")
        result = self.engine._verify_injection_claim(
            scope=self._scope(marker),
            mapping=self._mapping(marker, f"<div>{html.escape(marker)}</div>"),
        )
        self.assertFalse(result["confirms"])

    def test_a_claim_without_a_marker_is_inconclusive(self) -> None:
        scope = self._scope("")
        result = self.engine._verify_injection_claim(
            scope=scope, mapping=self._mapping("x", "<div>x</div>")
        )
        self.assertFalse(result["confirms"])
        self.assertEqual(result["verdict"], "INCONCLUSIVE")

    def test_another_vulnerability_class_is_untouched(self) -> None:
        """The generic path must not change for families without a verifier."""
        result = self.engine._verify_injection_claim(
            scope={"dimensions": {"vulnerability_class": "BUSINESS_LOGIC"}, "coverage": {}},
            mapping={},
        )
        self.assertIsNone(result)


class WithholdingTests(unittest.TestCase):
    """A class verifier may withhold a positive but never grant one.

    Exercised at the seam that decides it: `_verify_injection_claim` returns
    `confirms=False`, and `verify_claim_evidence` uses exactly that boolean to
    withhold `reproducible` and `impact_demonstrated`. The second half of the test
    reads the wiring rather than restating it, so a change that stopped consulting
    the result would fail here.
    """

    def setUp(self) -> None:
        import tempfile

        from research_core.domain import ScopeRule
        from research_core.factory import build_mock_system
        from research_core.store import Store

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = __import__("pathlib").Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "withhold",
            [ScopeRule.from_origin("https://a.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, root)
        self.engine = self.system["verification"]

    def _scope(self, marker: str) -> dict:
        return {
            "dimensions": {
                "subclass_id": "INJ-01",
                "vulnerability_class": "INJECTION",
                "synthetic_payload": marker,
            },
            "coverage": {
                "endpoints": [{"path_template": "/search", "methods": ["GET"]}]
            },
        }

    def _mapping(self, body: str) -> dict:
        return {
            "baseline": [
                {
                    "_payload": {
                        "request": {"url": "https://a.test/search", "method": "GET"},
                        "response": {
                            "status": 200,
                            "headers": {"content-type": "text/html"},
                            "body": body,
                        },
                    }
                }
            ],
            "positive": [],
            "coverage_complete": True,
            "invalid_count": 0,
        }

    def test_a_non_reflecting_response_reports_no_confirmation(self) -> None:
        marker = new_marker("text")
        result = self.engine._verify_injection_claim(
            scope=self._scope(marker),
            mapping=self._mapping("<div>handled safely</div>"),
        )
        self.assertFalse(result["confirms"])

    def test_a_reflecting_response_reports_confirmation(self) -> None:
        marker = new_marker("text")
        result = self.engine._verify_injection_claim(
            scope=self._scope(marker),
            mapping=self._mapping(f"<div>{marker}</div>"),
        )
        self.assertTrue(result["confirms"])

    def test_the_wiring_withholds_reproducibility_on_a_faulted_class(self) -> None:
        """Read the call site: `confirmed_by_class` must gate both booleans."""
        import inspect

        source = inspect.getsource(type(self.engine).verify_claim_evidence)
        self.assertIn("confirmed_by_class", source)
        self.assertIn("reproducible=positive and confirmed_by_class", source)
        self.assertIn(
            "impact_demonstrated=positive and confirmed_by_class", source
        )

    def test_the_generic_path_is_unchanged_for_other_classes(self) -> None:
        self.assertIsNone(
            self.engine._verify_injection_claim(
                scope={
                    "dimensions": {"vulnerability_class": "BUSINESS_LOGIC"},
                    "coverage": {},
                },
                mapping={},
            )
        )
