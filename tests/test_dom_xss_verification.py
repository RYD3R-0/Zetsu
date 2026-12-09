"""DOM XSS verification against a real browser.

`INJ-03` was declared unrepresentable because a server-side fixture cannot observe
client-side execution. This suite proves the capability exists: a page that assigns
the query string to `innerHTML` is reported VULNERABLE, and the same page using
`textContent` is reported NOT_VULNERABLE.

That contrast is the whole test. A verifier that only checks "did my marker appear"
would call both vulnerable, because the payload's source text appears in both
snapshots. The baseline run exists to catch the other false positive: a page that
executes its own script and would make any injected value look effective.
"""
from __future__ import annotations

import http.server
import socketserver
import threading
import unittest
from pathlib import Path
from urllib.parse import quote

from research_core.dom_xss_verification import (
    DomXssRefused,
    classify_rendered_page,
    interpret_evaluate_result,
    new_canary,
    payload_marker,
    read_canary_expression,
)
from tests.test_mcp_browser import _COMMAND

_PORT = {"value": 0}

_VULNERABLE_PAGE = b"""<html><head><title>Sink</title></head><body>
<div id="out"></div>
<script>
const p = new URLSearchParams(location.search);
document.getElementById("out").innerHTML = p.get("q") || "";
</script></body></html>"""

_SAFE_PAGE = b"""<html><head><title>Safe</title></head><body>
<div id="out"></div>
<script>
const p = new URLSearchParams(location.search);
document.getElementById("out").textContent = p.get("q") || "";
</script></body></html>"""


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        page = _VULNERABLE_PAGE if self.path.startswith("/vuln") else _SAFE_PAGE
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, *args: object) -> None:
        return


class ClassificationTests(unittest.TestCase):
    """The decision, without a browser."""

    def setUp(self) -> None:
        self.canary = new_canary()
        self.marker = payload_marker(self.canary)

    def test_a_canary_that_executed_is_vulnerable(self) -> None:
        finding = classify_rendered_page(
            canary=self.canary,
            snapshot="- img [ref=e2]",
            canary_value="1",
            baseline_value="",
            marker=self.marker,
        )
        self.assertEqual(finding.verdict, "VULNERABLE")
        self.assertTrue(finding.canary_executed)

    def test_a_canary_that_did_not_execute_is_not_vulnerable(self) -> None:
        finding = classify_rendered_page(
            canary=self.canary,
            snapshot=f"- generic [ref=e1]: {self.marker}",
            canary_value="",
            baseline_value="",
            marker=self.marker,
        )
        self.assertEqual(finding.verdict, "NOT_VULNERABLE")

    def test_payload_source_text_in_a_node_value_is_not_markup(self) -> None:
        """The classic false positive: the payload appears, but as text."""
        finding = classify_rendered_page(
            canary=self.canary,
            snapshot=f"- generic [ref=e1]: {self.marker}",
            canary_value="",
            baseline_value="",
            marker=self.marker,
        )
        self.assertFalse(finding.marker_rendered_as_markup)

    def test_an_injected_element_is_markup(self) -> None:
        finding = classify_rendered_page(
            canary=self.canary,
            snapshot="- generic [ref=e1]:\n  - img [ref=e2]",
            canary_value="",
            baseline_value="",
            marker=self.marker,
        )
        self.assertTrue(finding.marker_rendered_as_markup)

    def test_a_page_that_executes_without_the_payload_is_inconclusive(self) -> None:
        """If the baseline fires, the observation is not attributable to the probe."""
        finding = classify_rendered_page(
            canary=self.canary,
            snapshot="- img [ref=e2]",
            canary_value="1",
            baseline_value="1",
            marker=self.marker,
        )
        self.assertEqual(finding.verdict, "INCONCLUSIVE")
        self.assertTrue(finding.canary_executes_without_payload)

    def test_markup_without_execution_is_inconclusive_not_vulnerable(self) -> None:
        finding = classify_rendered_page(
            canary=self.canary,
            snapshot="- img [ref=e2]",
            canary_value="",
            baseline_value="",
            marker=self.marker,
        )
        self.assertEqual(finding.verdict, "INCONCLUSIVE")

    def test_an_empty_canary_name_is_refused(self) -> None:
        with self.assertRaises(DomXssRefused):
            classify_rendered_page(
                canary="", snapshot="x", canary_value="", baseline_value=""
            )

    def test_a_non_string_snapshot_is_refused(self) -> None:
        with self.assertRaises(DomXssRefused):
            classify_rendered_page(
                canary=self.canary,
                snapshot=None,  # type: ignore[arg-type]
                canary_value="",
                baseline_value="",
            )


class PayloadTests(unittest.TestCase):
    def test_a_canary_is_unique_per_probe(self) -> None:
        self.assertNotEqual(new_canary(), new_canary())

    def test_the_payload_sets_a_property_rather_than_showing_a_dialog(self) -> None:
        """A dialog blocks the page and may be auto-dismissed headlessly."""
        canary = new_canary()
        marker = payload_marker(canary)
        self.assertIn(canary, marker)
        self.assertNotIn("alert(", marker)

    def test_the_payload_is_context_appropriate(self) -> None:
        canary = new_canary()
        self.assertIn("<img", payload_marker(canary, context="html"))
        self.assertIn('">', payload_marker(canary, context="attribute"))
        self.assertIn("//", payload_marker(canary, context="script"))

    def test_an_invalid_canary_identifier_is_refused(self) -> None:
        with self.assertRaises(DomXssRefused):
            read_canary_expression("not a valid identifier; x")

    def test_the_expression_never_throws(self) -> None:
        expression = read_canary_expression("zetsu_canary_abc")
        self.assertIn("try", expression)
        self.assertIn("catch", expression)


class ResultParsingTests(unittest.TestCase):
    """The server wraps an evaluate result in prose; the value must be extracted."""

    def test_an_empty_string_means_not_observed(self) -> None:
        self.assertEqual(
            interpret_evaluate_result('### Result\n""\n### Ran Playwright code'), ""
        )

    def test_a_truthy_value_is_parsed(self) -> None:
        self.assertEqual(interpret_evaluate_result("### Result\n1\n### x"), 1)

    def test_a_quoted_value_is_parsed(self) -> None:
        self.assertEqual(
            interpret_evaluate_result('### Result\n"fired"\n### x'), "fired"
        )

    def test_no_result_block_is_none(self) -> None:
        self.assertIsNone(interpret_evaluate_result("just prose"))

    def test_a_non_string_is_none(self) -> None:
        self.assertIsNone(interpret_evaluate_result(None))


@unittest.skipIf(
    _COMMAND is None,
    "no MCP browser server is installed on this host (discovery found none)",
)
class RealBrowserTests(unittest.TestCase):
    """End to end: a genuine DOM XSS sink, and a safe sink beside it."""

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

    def _check(self, path: str):
        from research_core.mcp_client import McpStdioClient

        canary = new_canary()
        marker = payload_marker(canary)
        base = f"http://127.0.0.1:{_PORT['value']}{path}"
        with McpStdioClient(
            list(_COMMAND)
            + [
                "--browser",
                "chromium",
                "--headless",
                "--isolated",
                "--output-dir",
                "/tmp/opencode/pwdxtest",
            ],
            timeout=90,
        ) as client:
            client.call_tool("browser_navigate", {"url": f"{base}?q={quote(marker, safe='')}"})
            snapshot = client.call_tool("browser_snapshot", {}).text
            executed = interpret_evaluate_result(
                client.call_tool(
                    "browser_evaluate", {"function": read_canary_expression(canary)}
                ).text
            )
            client.call_tool("browser_navigate", {"url": f"{base}?q=benign"})
            baseline = interpret_evaluate_result(
                client.call_tool(
                    "browser_evaluate", {"function": read_canary_expression(canary)}
                ).text
            )
        return classify_rendered_page(
            canary=canary,
            snapshot=snapshot,
            canary_value=executed,
            baseline_value=baseline,
            marker=marker,
        )

    def test_an_innerhtml_sink_is_reported_vulnerable(self) -> None:
        self.assertEqual(self._check("/vuln").verdict, "VULNERABLE")

    def test_a_textcontent_sink_is_reported_safe(self) -> None:
        """The contrast that a marker-only check cannot make."""
        self.assertEqual(self._check("/safe").verdict, "NOT_VULNERABLE")
