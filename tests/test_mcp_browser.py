"""The MCP browser client and adapter, exercised against a real browser.

Zetsu needs a browser for anything client-side: DOM XSS, clickjacking, client-side
data flow. None of those can be established from a server response, which is why they
were declared unrepresentable. This suite proves the capability is real -- a page whose
title and DOM are set by JavaScript is captured *after* the script ran.

These tests are skipped when no MCP browser server is discoverable, because a
capability that depends on an installed browser must not fail a machine that has none.
The skip is explicit and reports why, rather than silently passing.
"""
from __future__ import annotations

import http.server
import json
import shutil
import socketserver
import threading
import unittest
from pathlib import Path

from research_core.adapters import (
    AdapterCallContext,
    AdapterDenied,
    AdapterUnavailable,
    McpBrowserAdapter,
    _first_json_value,
    _redact_header_text,
    _set_cookie_values,
)
from research_core.environment_discovery import discover_browser_server
from research_core.mcp_client import McpError, McpStdioClient

_PORT = {"value": 0}

# The server is discovered from the host, never hardcoded. `node` plus a resolvable
# Playwright MCP entry point is the only requirement.
_CANDIDATE_COMMANDS = (
    [
        "node",
        str(
            Path.home()
            / ".local/share/playwright-mcp/node_modules/@playwright/mcp/cli.js"
        ),
    ],
)


def _browser_command() -> list[str] | None:
    """A runnable MCP browser command, or None.

    Uses the same discovery the product uses: a server is identified by its declared
    tool surface. Here the declaration is supplied, because tests do not read the
    developer's OpenCode configuration.
    """
    if shutil.which("node") is None:
        return None
    for command in _CANDIDATE_COMMANDS:
        if not Path(command[1]).is_file():
            continue
        proposal = discover_browser_server(
            [
                {
                    "name": "playwright",
                    "tools": ["browser_navigate", "browser_snapshot", "browser_click"],
                    "command": command,
                }
            ]
        )
        if proposal is not None and proposal["command"]:
            return list(proposal["command"])
    return None


_COMMAND = _browser_command()


class _Handler(http.server.BaseHTTPRequestHandler):
    """A page that is meaningless without JavaScript."""

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        if self.path == "/crawl":
            body = b"""<html><head><title>Crawl One</title></head><body>
<a href="/crawl2">next</a><a href="/style.css">style</a>
<a href="/feed.xml">feed</a><a href="/data.json">data</a>
<a href="/logout">logout</a><a href="#section">fragment</a>
<a href="/logout.php">logoutphp</a><a href="/delete.php?id=1">delete</a>
<a href="/index.php?action=logout">action</a>
<a href="/index.php?action=delete-account">action2</a>
<script>document.body.dataset.ready = "yes";</script></body></html>"""
        elif self.path == "/crawl2":
            body = b"""<html><head><title>Crawl Two</title></head><body>second</body></html>"""
        elif self.path == "/style.css":
            body = b"body{color:blue}"
        elif self.path == "/session":
            body = b"""<html><head><title>Session</title></head><body>
<div id="out">empty</div>
<script>
document.getElementById("out").textContent =
  document.cookie.indexOf("approved=yes") >= 0 ? "AUTHENTICATED" : "ANONYMOUS";
</script></body></html>"""
        elif self.path == "/form":
            body = b"""<html><head><title>Form Page</title></head><body>
<a href="/next?action=delete">delete link</a>
<a href="/next?view=ok">safe link</a>
<form action="/api/profile" method="post">
<input name="email" type="email" required>
<input name="password" type="password" value="FORM_SECRET_VALUE">
<input name="csrf_token" type="hidden" value="CSRF_SECRET_VALUE">
<input name="avatar" type="file">
</form></body></html>"""
        else:
            body = b"""<html><head><title>Initial</title></head><body>
<div id="out">empty</div>
<script>
document.title = "Client Rendered";
document.getElementById("out").textContent = "js-was-here";
</script></body></html>"""
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        return


@unittest.skipIf(
    _COMMAND is None,
    "no MCP browser server is installed on this host (discovery found none)",
)
class BrowserTests(unittest.TestCase):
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

    def _client(self) -> McpStdioClient:
        # `--isolated` so one test's cookies cannot influence another's.
        return McpStdioClient(list(_COMMAND) + [
            "--browser", "chromium", "--headless", "--isolated",
            "--output-dir", "/tmp/opencode/pwtest",
        ], timeout=60)

    def _adapter(self) -> McpBrowserAdapter:
        return McpBrowserAdapter(
            adapter_id="real-browser",
            client_factory=self._client,
            server_name="playwright",
        )

    def _context(self) -> AdapterCallContext:
        return AdapterCallContext(
            engagement_id="e1", purpose="test", authorization_reference="cap"
        )

    # -- protocol ----------------------------------------------------------
    def test_the_server_identifies_itself_and_lists_tools(self) -> None:
        with self._client() as client:
            self.assertTrue(client.server_info.get("name"))
            tools = {item.name for item in client.list_tools()}
            self.assertIn("browser_navigate", tools)
            self.assertGreaterEqual(len(tools), 5)

    def test_a_bounded_browser_crawl_follows_rendered_links(self) -> None:
        """RE07: the crawl follows same-origin links as rendered, not as fetched HTML."""
        url = f"http://127.0.0.1:{_PORT['value']}/crawl"
        adapter = self._adapter()
        result = adapter.execute(
            self._context(),
            operation="session_page",
            payload={
                "url": url,
                "cookies": [
                    {"name": "approved", "value": "no", "domain": "127.0.0.1"}
                ],
                "crawl_pages": 3,
                "wait_ms": 200,
            },
        )
        self.assertEqual(result.status, "SESSION_PAGE")
        pages = result.data["pages"]
        self.assertEqual(len(pages), 2, pages)
        urls = [str(page.get("url")) for page in pages]
        self.assertTrue(any(item.endswith("/crawl2") for item in urls), urls)
        self.assertFalse(any("/style.css" in item for item in urls), urls)
        self.assertFalse(any("/feed.xml" in item for item in urls), urls)
        self.assertFalse(any("/data.json" in item for item in urls), urls)
        self.assertFalse(any("/logout" in item for item in urls), urls)
        self.assertFalse(any("/delete.php" in item for item in urls), urls)
        self.assertFalse(any("/index.php" in item for item in urls), urls)
        self.assertFalse(any("#" in item for item in urls), urls)

    def test_a_rendered_page_captures_form_and_input_metadata_without_values(self) -> None:
        url = f"http://127.0.0.1:{_PORT['value']}/form"
        adapter = self._adapter()
        result = adapter.execute(
            self._context(),
            operation="session_page",
            payload={
                "url": url,
                "cookies": [{"name": "approved", "value": "no", "domain": "127.0.0.1"}],
                "crawl_pages": 1,
                "wait_ms": 200,
            },
        )
        self.assertEqual(result.status, "SESSION_PAGE")
        pages = result.data["pages"]
        self.assertEqual(len(pages), 1, pages)
        page = pages[0]
        self.assertIn("/api/profile", [form["action"] for form in page["forms"]])
        form = page["forms"][0]
        self.assertEqual(form["method"], "POST")
        self.assertEqual(
            {item["name"] for item in form["inputs"]},
            {"email", "password", "csrf_token", "avatar"},
        )
        self.assertTrue(any(item["type"] == "password" for item in form["inputs"]))
        self.assertTrue(any(item["type"] == "file" for item in form["inputs"]))
        self.assertIn("/next", page["links"])
        serialized = json.dumps(result.data)
        self.assertNotIn("FORM_SECRET_VALUE", serialized)
        self.assertNotIn("CSRF_SECRET_VALUE", serialized)

    def test_a_quoted_then_framed_result_is_parsed(self) -> None:
        """The real tool frame is a quoted JSON string followed by the code it ran.

        The crawl test's fake client returns an unquoted object, so this covers the
        shape Playwright actually emits without pretending the fake client models it.
        """
        raw = (
            '"{\\"pages\\":[{\\"url\\":\\"/crawl2\\",\\"title\\":\\"Two\\"}]}"'
            "\n### Ran Playwright code\n```js\ncode\n```"
        )
        decoded = _first_json_value(raw)
        self.assertIsInstance(decoded, dict)
        self.assertEqual(
            decoded["pages"], [{"url": "/crawl2", "title": "Two"}]
        )

    def test_a_quoted_scalar_then_a_framed_object_is_parsed(self) -> None:
        """A quoted status line must not hide the structured result after it."""
        raw = '"navigation failed"\n```json\n{"pages":[{"url":"/a"}]}\n```'
        decoded = _first_json_value(raw)
        self.assertIsInstance(decoded, dict)
        self.assertEqual(decoded["pages"], [{"url": "/a"}])

    def test_quoted_prose_survives_an_unrelated_trailing_object(self) -> None:
        """A trailing object that is not a page envelope must not erase the prose."""
        raw = '"Page content unavailable" {"error":"timeout"}'
        self.assertEqual(
            _first_json_value(raw), "Page content unavailable"
        )

    def test_a_json_payload_with_a_raw_newline_in_text_is_parsed(self) -> None:
        """Rendered text can contain a raw control character; the object is still JSON."""
        raw = '{"pages":[{"text":"line1\nline2"}]}\n### Ran Playwright code\n```js\ncode\n```'
        decoded = _first_json_value(raw)
        self.assertIsInstance(decoded, dict)
        self.assertEqual(decoded["pages"][0]["text"], "line1\nline2")

    def test_session_cookies_authenticate_a_client_rendered_page(self) -> None:
        """The SPA evaluates the session in JavaScript; the cookie is installed first."""
        url = f"http://127.0.0.1:{_PORT['value']}/session"
        adapter = self._adapter()
        authenticated = adapter.execute(
            self._context(),
            operation="session_page",
            payload={
                "url": url,
                "cookies": [
                    {"name": "approved", "value": "yes", "domain": "127.0.0.1"}
                ],
                "wait_ms": 300,
                "traffic_limit": 3,
            },
        )
        self.assertEqual(authenticated.status, "SESSION_PAGE")
        self.assertIn("AUTHENTICATED", authenticated.data["text"])
        self.assertTrue(authenticated.data["network"])
        self.assertTrue(authenticated.data["traffic"])
        self.assertLessEqual(len(authenticated.data["traffic"]), 3)
        # Capture must actually happen: an absent header key would pass an
        # "assertNotIn" check while proving nothing.
        first = authenticated.data["traffic"][0]
        self.assertTrue(str(first.get("url", "")).endswith("/session"), first)
        self.assertIn("Session", str(first.get("response_body", "")))
        self.assertIn("request_headers", first)
        self.assertIn("response_headers", first)
        self.assertIn("response_body", first)
        # A credential-bearing header must not be stored; the page's own JavaScript may
        # legitimately contain the literal string, so only headers are asserted.
        self.assertNotIn("approved=yes", str(first.get("request_headers", "")))
        self.assertNotIn("approved=yes", str(first.get("response_headers", "")))
        self.assertNotIn("cookie: approved", str(first.get("request_headers", "")).lower())
        self.assertTrue(
            any(item.get("status") == 200 for item in authenticated.data["traffic"])
        )

        anonymous = adapter.execute(
            self._context(),
            operation="session_page",
            payload={
                "url": url,
                "cookies": [
                    {"name": "approved", "value": "no", "domain": "127.0.0.1"}
                ],
                "wait_ms": 300,
            },
        )
        self.assertIn("ANONYMOUS", anonymous.data["text"])

    def test_a_notification_does_not_desynchronise_the_client(self) -> None:
        """A reply must be matched by id, not taken as the next line.

        The server emits `notifications/tools/list_changed` when its tool set changes,
        and a browser server emits more while a call is in flight. This drives the
        client through calls that provoke notifications and asserts each reply is the
        one belonging to its request -- a desynchronised client returns a notification
        as a result and fails on the next call.
        """
        with self._client() as client:
            names = {tool.name for tool in client.list_tools()}
            self.assertIn("browser_navigate", names)
            # A navigation changes the server's state and provokes notifications
            # while subsequent requests are outstanding.
            first = client.call_tool("browser_navigate", {"url": "data:text/html,<title>a</title>"})
            self.assertTrue(first.ok)
            second = client.call_tool("browser_navigate", {"url": "data:text/html,<title>b</title>"})
            self.assertTrue(second.ok)
            third = client.list_tools()
            self.assertIn("browser_snapshot", {tool.name for tool in third})

    def test_an_unknown_tool_returns_an_error_result_not_a_crash(self) -> None:
        """A tool error is a result with `isError`, not a transport failure.

        The protocol distinguishes "the server could not do this" from "the server
        failed". Collapsing them would make a mistyped tool name look like a broken
        browser.
        """
        with self._client() as client:
            result = client.call_tool("definitely_not_a_tool", {})
            self.assertFalse(result.ok)
            self.assertTrue(result.is_error)
            self.assertIn("not found", result.text.lower())

    def test_a_closed_client_refuses_further_work(self) -> None:
        client = self._client()
        client.close()
        with self.assertRaises(McpError):
            client.list_tools()

    # -- the capability ----------------------------------------------------
    def test_javascript_is_executed_and_observed(self) -> None:
        """The property a server-side fetch cannot provide."""
        result = self._adapter().execute(
            self._context(),
            operation="navigate",
            payload={"url": f"http://127.0.0.1:{_PORT['value']}/"},
        )
        self.assertEqual(result.status, "BROWSER_CAPTURED")
        self.assertTrue(result.external_effect)
        self.assertIn("Client Rendered", result.data["navigation"])
        self.assertIn("js-was-here", result.data["snapshot"])

    def test_the_snapshot_is_evidence_a_verifier_can_read(self) -> None:
        result = self._adapter().execute(
            self._context(),
            operation="navigate",
            payload={"url": f"http://127.0.0.1:{_PORT['value']}/"},
        )
        self.assertTrue(result.data["snapshot"].strip())
        self.assertIn("Page URL", result.data["snapshot"])

    def test_a_destructive_tool_is_refused_by_the_adapter(self) -> None:
        """`browser_run_code_unsafe` must never be reachable from here."""
        with self.assertRaises(AdapterDenied):
            self._adapter().execute(
                self._context(),
                operation="navigate",
                payload={
                    "url": f"http://127.0.0.1:{_PORT['value']}/",
                    "tool": "browser_run_code_unsafe",
                },
            )

    def test_an_unsupported_operation_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self._adapter().execute(
                self._context(), operation="delete", payload={"url": "http://x/"}
            )

    def test_a_navigation_without_a_url_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self._adapter().execute(self._context(), operation="navigate", payload={})

    def test_a_missing_server_is_a_clear_failure(self) -> None:
        adapter = McpBrowserAdapter(
            adapter_id="absent",
            client_factory=lambda: McpStdioClient(
                ["node", "/nonexistent/mcp-cli.js"], timeout=10
            ),
        )
        with self.assertRaises((McpError, AdapterUnavailable)):
            adapter.execute(
                self._context(),
                operation="navigate",
                payload={"url": f"http://127.0.0.1:{_PORT['value']}/"},
            )


class DiscoveryTests(unittest.TestCase):
    def test_a_server_is_identified_by_its_tool_surface(self) -> None:
        proposal = discover_browser_server(
            [
                {
                    "name": "something-odd",
                    "tools": ["browser_navigate", "browser_snapshot"],
                }
            ]
        )
        self.assertIsNotNone(proposal)
        self.assertEqual(proposal["identified_by"], "tool_surface")
        self.assertEqual(proposal["effect"], "READ_ONLY")

    def test_a_name_alone_is_weaker_evidence(self) -> None:
        proposal = discover_browser_server([{"name": "browser", "tools": []}])
        self.assertIsNotNone(proposal)
        self.assertEqual(proposal["identified_by"], "server_name")
        self.assertEqual(proposal["effect"], "UNKNOWN")

    def test_no_browser_server_is_none_not_a_guess(self) -> None:
        self.assertIsNone(
            discover_browser_server([{"name": "burp", "tools": ["scan"]}])
        )

    def test_discovery_never_registers_or_authorises(self) -> None:
        proposal = discover_browser_server(
            [{"name": "playwright", "tools": ["browser_navigate"]}]
        )
        self.assertFalse(proposal["registered"])
        self.assertFalse(proposal["executable"])
        self.assertTrue(proposal["requires_researcher_approval"])

    def test_limitations_are_stated_not_implied(self) -> None:
        proposal = discover_browser_server(
            [{"name": "playwright", "tools": ["browser_navigate"]}]
        )
        joined = " ".join(proposal["limitations"]).lower()
        self.assertIn("javascript", joined)
        self.assertIn("network", joined)


class CommandLineTests(unittest.TestCase):
    """The browser is reachable from the CLI, not only from Python.

    A capability nothing invokes is the disconnection this project kept finding, so
    the entry point is asserted rather than assumed.
    """

    def _run(self, *arguments: str):
        import subprocess
        import sys

        return subprocess.run(
            [sys.executable, "-m", "research_core", *arguments],
            capture_output=True,
            text=True,
            timeout=180,
            env={
                "PYTHONPATH": "src",
                "PYTHONDONTWRITEBYTECODE": "1",
                "PATH": "/usr/local/bin:/usr/bin:/bin",
                "HOME": "/tmp/opencode",
            },
        )

    def test_status_reports_the_absence_of_a_named_server(self) -> None:
        import json

        result = self._run("live", "browser")
        self.assertEqual(result.returncode, 0)
        payload = json.loads(result.stdout)
        self.assertIsNone(payload["discovered"])
        self.assertIn("browsers_available", payload)

    def test_a_named_server_is_reported_as_a_proposal(self) -> None:
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            Path(directory).chmod(0o700)
            result = self._run(
                "live", "browser", "--server", "playwright",
                "--data-dir", directory,
            )
        self.assertEqual(result.returncode, 0)
        proposal = json.loads(result.stdout)["discovered"]
        self.assertEqual(proposal["server"], "playwright")
        self.assertFalse(proposal["registered"])
        self.assertFalse(proposal["executable"])

    def test_a_capture_without_a_host_command_fails_closed(self) -> None:
        """Discovery will not invent a path, so it cannot launch one either."""
        import tempfile

        with tempfile.TemporaryDirectory() as directory:
            Path(directory).chmod(0o700)
            result = self._run(
                "live", "browser", "--server", "playwright",
                "--url", "http://127.0.0.1:1/",
                "--data-dir", directory,
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("no command", result.stdout)


class RedactionTests(unittest.TestCase):
    """Credential removal must not depend on one server's header rendering."""

    def test_line_shaped_headers_keep_the_name_and_drop_the_value(self) -> None:
        text = (
            "Cookie: approved=yes\n"
            "AUTHORIZATION: Bearer abc123\n"
            "x-api-key: key456\n"
            "Accept: */*"
        )
        redacted = _redact_header_text(text)
        self.assertIn("Cookie: [redacted]", redacted)
        self.assertIn("AUTHORIZATION: [redacted]", redacted)
        self.assertIn("x-api-key: [redacted]", redacted)
        self.assertIn("Accept: */*", redacted)
        for secret in ("approved=yes", "Bearer abc123", "key456"):
            self.assertNotIn(secret, redacted)

    def test_json_headers_and_credential_keys(self) -> None:
        text = '{"cookie":"approved=yes","access_token":"tok789","ok":1}'
        redacted = _redact_header_text(text, ("approved=yes",))
        self.assertNotIn("approved=yes", redacted)
        self.assertNotIn("tok789", redacted)
        self.assertIn('"ok":1', redacted)

    def test_set_cookie_values_are_extracted_for_scrubbing(self) -> None:
        text = (
            "set-cookie: session=rotated-secret; Path=/; HttpOnly\n"
            "content-type: text/html"
        )
        self.assertEqual(_set_cookie_values(text), ["rotated-secret"])

    def test_a_folded_header_continuation_is_redacted(self) -> None:
        text = "Set-Cookie: session=abc123\n  Domain=example.test\n  HttpOnly"
        redacted = _redact_header_text(text)
        self.assertIn("Set-Cookie: [redacted]", redacted)
        self.assertNotIn("abc123", redacted)
        self.assertNotIn("Domain=example.test", redacted)

    def test_query_string_credentials_are_redacted(self) -> None:
        text = "GET https://example.test/cb?code=secret123&state=ok"
        redacted = _redact_header_text(text)
        self.assertNotIn("secret123", redacted)
        self.assertIn("state=ok", redacted)

    def test_a_known_cookie_value_is_removed_from_a_body(self) -> None:
        text = '{"html":"approved=yes"}'
        redacted = _redact_header_text(text, ("approved=yes",))
        self.assertNotIn("approved=yes", redacted)


class _FakeTool:
    def __init__(self, name: str) -> None:
        self.name = name


class _FakeBrowserClient:
    def __init__(self, result_text: str) -> None:
        self.result_text = result_text

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def initialize(self) -> None:
        return None

    def list_tools(self):
        return [
            _FakeTool(name)
            for name in (
                "browser_run_code_unsafe",
                "browser_network_requests",
                "browser_console_messages",
            )
        ]

    def call_tool(self, name, arguments):
        call = type("_Call", (), {})()
        call.ok = True
        call.text = self.result_text if name == "browser_run_code_unsafe" else ""
        return call


class ParseFailureSafetyTests(unittest.TestCase):
    """A failed parse must never persist the raw tool frame or its cookie code."""

    def test_a_failed_parse_stores_a_marker_not_the_raw_code(self) -> None:
        secret = "super-secret-value"
        raw = (
            "### Result\nnot-json\n### Ran Playwright code\n```js\n"
            'await page.context().addCookies([{"name":"session",'
            f'"value":"{secret}"}}]);\n'
            "```"
        )
        adapter = McpBrowserAdapter(
            adapter_id="fake-browser",
            client_factory=lambda: _FakeBrowserClient(raw),
        )
        result = adapter.execute(
            AdapterCallContext(
                engagement_id="parse-safety",
                purpose="verify a failed parse does not store raw output",
                authorization_reference="test",
            ),
            operation="session_page",
            payload={
                "url": "https://example.test/",
                "cookies": [
                    {"name": "session", "value": secret, "domain": "example.test"}
                ],
            },
        )
        self.assertEqual(result.status, "SESSION_PAGE")
        self.assertEqual(
            result.data["text"],
            "[browser result could not be parsed; raw output omitted]",
        )
        self.assertNotIn(secret, json.dumps(result.data))
        self.assertTrue(result.data["parse_error"])
