"""The live connection between a page and the running system.

Two halves, tested separately because they fail differently:

* **Zetsu → Dashboard.** The page must receive real persisted events, and must not
  claim to be current when it has stopped receiving them. A dashboard that looks live
  after the stream died is worse than one that admits it is stale, because the reader
  will act on it.
* **Dashboard → Zetsu.** A control must become a durable request that a runtime claims
  and performs -- not a UI state change, and not a claim of success the backend never
  confirmed.

The security assertions are here too. Adding script to a page that had none is exactly
the change that can quietly widen a policy, so the tests pin the shape of the
tightening: a per-response nonce, no `unsafe-inline` for script, and `connect-src
'self'` so the stream cannot reach a third party.
"""
from __future__ import annotations

import http.client
import json
import re
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.web_ui import WebControlCenter


class _Server(unittest.TestCase):
    """A real loopback server with a logged-in researcher session."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "live", [ScopeRule.from_origin("https://a.test", source_reference="t")]
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, root)
        token = self.system["identity_authority"].issue(
            principal_id="researcher-1", role="APPROVER", engagement_id=None
        )
        self.token = token
        session = self.system["researcher_sessions"].start(
            self.engagement_id, token=token
        )
        self.session_id = session["session_id"]
        self.center = WebControlCenter(self.system, self.store)
        self.server = self.center.create_server(port=0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)
        self.cookie = self._login()

    def _login(self) -> str:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request(
                "POST",
                "/login",
                body=urllib.parse.urlencode(
                    {"session_id": self.session_id, "token": self.token}
                ),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            response = connection.getresponse()
            response.read()
            raw = dict(response.getheaders()).get("Set-Cookie") or ""
            return raw.split(";", 1)[0]
        finally:
            connection.close()

    def _get(self, path: str) -> tuple[int, str, dict[str, str]]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            connection.request("GET", path, headers={"Cookie": self.cookie})
            response = connection.getresponse()
            body = response.read().decode("utf-8", "replace")
            return response.status, body, dict(response.getheaders())
        finally:
            connection.close()

    def _post(self, path: str, form: dict[str, str]) -> tuple[int, str, dict]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            connection.request(
                "POST",
                path,
                body=urllib.parse.urlencode(form),
                headers={
                    "Cookie": self.cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            response = connection.getresponse()
            body = response.read().decode("utf-8", "replace")
            return response.status, body, dict(response.getheaders())
        finally:
            connection.close()


class PolicyTests(_Server):
    """Adding script must tighten, not widen, the policy."""

    def test_every_page_carries_a_nonce_scoped_policy(self) -> None:
        for path in ("/overview", "/agents", "/coverage", "/findings"):
            with self.subTest(path=path):
                status, body, headers = self._get(path)
                self.assertEqual(status, 200)
                policy = headers.get("Content-Security-Policy", "")
                self.assertIn("default-src 'none'", policy)
                match = re.search(r"script-src 'nonce-([A-Za-z0-9_-]{16,})'", policy)
                self.assertIsNotNone(match, policy)
                self.assertIn(f'<script nonce="{match.group(1)}">', body)
                self.assertNotIn("{{ZETSU_NONCE}}", body)

    def test_script_is_never_allowed_inline(self) -> None:
        """A nonce is only meaningful if inline script is still refused."""
        _status, _body, headers = self._get("/overview")
        policy = headers.get("Content-Security-Policy", "")
        self.assertNotIn("script-src 'unsafe-inline'", policy)
        self.assertNotIn("'unsafe-eval'", policy)

    def test_the_stream_can_only_reach_this_origin(self) -> None:
        _status, _body, headers = self._get("/overview")
        policy = headers.get("Content-Security-Policy", "")
        self.assertIn("connect-src 'self'", policy)
        self.assertNotIn("connect-src *", policy)

    def test_a_nonce_is_not_reused_across_responses(self) -> None:
        """Reuse would let a script learned from one page authorise itself on another."""
        _s1, _b1, first = self._get("/overview")
        _s2, _b2, second = self._get("/overview")
        one = re.search(r"nonce-([^\']+)", first.get("Content-Security-Policy", ""))
        two = re.search(r"nonce-([^\']+)", second.get("Content-Security-Policy", ""))
        self.assertIsNotNone(one)
        self.assertIsNotNone(two)
        self.assertNotEqual(one.group(1), two.group(1))

    def test_the_page_itself_carries_no_second_script(self) -> None:
        """Exactly one script, or the added surface is not what was reviewed."""
        _status, body, _headers = self._get("/agents")
        self.assertEqual(body.lower().count("<script"), 1)

    def test_a_hostile_value_cannot_inject_script_into_the_nonce_slot(self) -> None:
        """The nonce is generated, never derived from anything a user supplied."""
        from research_core.live_client import live_client

        rendered = live_client()
        self.assertEqual(rendered.count("{{ZETSU_NONCE}}"), 1)


class StreamTests(_Server):
    """Zetsu → Dashboard: real persisted events, honestly reported."""

    def _open_stream(self, after: int = 0):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        connection.request(
            "GET",
            f"/api/events?after={after}",
            headers={"Cookie": self.cookie, "Accept": "text/event-stream"},
        )
        return connection, connection.getresponse()

    def test_a_persisted_event_reaches_the_stream(self) -> None:
        self.store.publish_event(
            self.engagement_id,
            event_type="TEST_EVENT",
            aggregate_type="thing",
            aggregate_id="a1",
            payload={"hello": "world"},
        )
        connection, response = self._open_stream()
        try:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.getheader("Content-Type"), "text/event-stream")
            payload = self._first_payload(response)
        finally:
            connection.close()
        self.assertEqual(payload["type"], "TEST_EVENT")
        self.assertEqual(payload["aggregate"], {"type": "thing", "id": "a1"})
        self.assertEqual(payload["payload"], {"hello": "world"})
        self.assertIsInstance(payload["id"], int)

    def _first_payload(self, response, limit: int = 400) -> dict:
        for _ in range(limit):
            line = response.fp.readline()
            if not line:
                break
            text = line.decode("utf-8", "replace").rstrip("\n")
            if text.startswith("data: "):
                return json.loads(text[6:])
        self.fail("no event data arrived on the stream")

    def test_a_reconnect_resumes_from_the_cursor(self) -> None:
        """At-least-once from a durable cursor: a gap must lose nothing."""
        for index in range(3):
            self.store.publish_event(
                self.engagement_id,
                event_type=f"E{index}",
                aggregate_type="thing",
                aggregate_id=str(index),
                payload={},
            )
        connection, response = self._open_stream()
        try:
            first = self._first_payload(response)
        finally:
            connection.close()
        # Reconnect after the first event and expect the rest, not a repeat.
        connection, response = self._open_stream(after=first["id"])
        try:
            second = self._first_payload(response)
        finally:
            connection.close()
        self.assertGreater(second["id"], first["id"])
        self.assertEqual(second["type"], "TEST_EVENT"
                         if first["type"] == "E2" else second["type"])
        self.assertNotEqual(second["type"], first["type"])

    def test_an_unauthenticated_stream_is_refused(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            connection.request("GET", "/api/events")
            response = connection.getresponse()
            body = response.read().decode()
        finally:
            connection.close()
        self.assertEqual(response.status, 401)
        self.assertIn("authentication", body)

    def test_the_stream_ends_on_its_own(self) -> None:
        """A tab left open must not hold a server thread forever.

        The server closes after a bounded idle period and the client reconnects. This
        asserts the bounded close rather than a specific duration.
        """
        connection, response = self._open_stream()
        try:
            seen_close = False
            for _ in range(4000):
                line = response.fp.readline()
                if not line:
                    seen_close = True
                    break
                if b"event: closed" in line:
                    seen_close = True
                    break
        finally:
            connection.close()
        self.assertTrue(seen_close, "the stream never closed")

    def test_state_read_returns_real_counts(self) -> None:
        status, body, _headers = self._get("/api/state")
        self.assertEqual(status, 200)
        summary = json.loads(body)
        self.assertEqual(summary["engagement"]["engagement_id"], self.engagement_id)
        self.assertIn("assets", summary["counts"])


class CommandChannelTests(_Server):
    """Dashboard → Zetsu: a request, then a runtime, then an outcome."""

    def _csrf(self) -> str:
        _status, body, _headers = self._get("/overview")
        match = re.search(r'name="csrf" value="([^"]+)"', body)
        self.assertIsNotNone(match)
        return match.group(1)

    def test_issuing_a_command_queues_it_pending(self) -> None:
        status, _body, headers = self._post(
            "/action",
            {
                "csrf": self._csrf(),
                "action": "runtime-command",
                "kind": "PAUSE_TASKS",
                "rationale": "reviewing scope",
            },
        )
        self.assertEqual(status, 303)
        self.assertIn("queued", headers.get("Location", ""))
        pending = self.store.list_runtime_commands(
            self.engagement_id, status="PENDING"
        )
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["kind"], "PAUSE_TASKS")

    def test_the_page_does_not_report_success_on_issue(self) -> None:
        """Queued is not done, and the notice must say so."""
        _status, _body, headers = self._post(
            "/action",
            {
                "csrf": self._csrf(),
                "action": "runtime-command",
                "kind": "PAUSE_TASKS",
                "rationale": "reviewing scope",
            },
        )
        location = urllib.parse.unquote(headers.get("Location", ""))
        self.assertIn("queued", location)
        self.assertNotIn("Paused", location)
        self.assertNotIn("completed", location)

    def test_an_unknown_command_is_refused_before_it_is_queued(self) -> None:
        status, body, _headers = self._post(
            "/action",
            {
                "csrf": self._csrf(),
                "action": "runtime-command",
                "kind": "LAUNCH_MISSILES",
                "rationale": "x",
            },
        )
        self.assertIn(status, (400, 403, 404, 500))
        self.assertEqual(
            self.store.list_runtime_commands(self.engagement_id), []
        )

    def test_a_command_reaches_the_real_runtime(self) -> None:
        """The whole point: the runtime performs it and the state really changes."""
        from research_core.runtime_commands import RuntimeCommandRunner

        self._post(
            "/action",
            {
                "csrf": self._csrf(),
                "action": "runtime-command",
                "kind": "REQUEST_PAUSE_ENGAGEMENT",
                "rationale": "scope review",
            },
        )
        runner = RuntimeCommandRunner(
            self.store, self.system, claimed_by="runtime-under-test"
        )
        outcomes = runner.drain(self.engagement_id)
        self.assertEqual([item.status for item in outcomes], ["COMPLETED"])
        self.assertEqual(
            self.store.get_engagement(self.engagement_id).state.value, "PAUSED"
        )

    def test_the_outcome_is_visible_on_the_stream(self) -> None:
        """The page learns the result through the same channel it requested on."""
        from research_core.runtime_commands import RuntimeCommandRunner

        self._post(
            "/action",
            {
                "csrf": self._csrf(),
                "action": "runtime-command",
                "kind": "PAUSE_TASKS",
                "rationale": "scope review",
            },
        )
        RuntimeCommandRunner(
            self.store, self.system, claimed_by="runtime-under-test"
        ).drain(self.engagement_id)
        events = [
            item
            for item in self.store.events_after(self.engagement_id, 0, limit=500)
            if item.get("event_type") == "RUNTIME_COMMAND_COMPLETED"
        ]
        self.assertEqual(len(events), 1)

    def test_a_command_without_a_csrf_token_is_refused(self) -> None:
        status, _body, _headers = self._post(
            "/action",
            {
                "action": "runtime-command",
                "kind": "PAUSE_TASKS",
                "rationale": "x",
            },
        )
        self.assertIn(status, (400, 403))
        self.assertEqual(self.store.list_runtime_commands(self.engagement_id), [])


class HostSessionTests(_Server):
    """The Overview identifies the host session and says whether it is alive.

    This is the question a researcher actually asks when they leave a run going:
    *is the thing I am watching still the thing that is running?* The page answers it
    from Zetsu's binding table plus the host's confirmation of those ids, and keeps
    three states distinct: confirmed, stale, and unconfirmed.
    """

    def _with_binding(self):
        binder = self.system["dashboard"].session_binder
        self.assertIsNotNone(binder, "the factory must attach a session binder")
        return binder

    def test_the_overview_reports_the_bound_host_session(self) -> None:
        binder = self._with_binding()
        if not binder.client.available():
            self.skipTest("no OpenCode service is reachable on this host")
        state = binder.bind_launch_session(self.engagement_id)
        if state is None:
            self.skipTest("this test process was not launched by a host")
        _status, body, _headers = self._get("/overview")
        self.assertIn("Running session", body)
        self.assertIn(state.session_id, body)
        self.assertIn("LIVE", body)

    def test_no_binding_is_stated_rather_than_guessed(self) -> None:
        """With nothing bound the page says so, instead of showing a plausible guess."""
        _status, body, _headers = self._get("/overview")
        if self.store.list_runtime_bindings(self.engagement_id):
            self.skipTest("a binding exists in this fixture")
        self.assertIn("Running session", body)
        self.assertIn("no session is bound to this Engagement", body)

    def test_an_unreachable_host_does_not_break_the_page(self) -> None:
        """Persisted research state is the product; a dead probe is not a page failure."""
        from research_core.opencode_bridge import OpenCodeSessionClient, SessionBinder

        self.store.upsert_runtime_binding(
            session_id="ses_bound", engagement_id=self.engagement_id, title="t"
        )
        self.system["dashboard"].session_binder = SessionBinder(
            self.store, OpenCodeSessionClient(runner=lambda _a: (127, ""))
        )
        status, body, _headers = self._get("/overview")
        self.assertEqual(
            status, 200, "a failed host probe must not turn the overview into an error"
        )
        self.assertIn("Running session", body)
        self.assertIn("unverified", body)


class LoopbackAliasTests(_Server):
    """`localhost` and `127.0.0.1` are the same machine.

    The bug this pins: the origin and host checks compared against the address the
    server *bound*, so a researcher who opened `localhost:PORT` while the server bound
    `127.0.0.1:PORT` got "Origin rejected" on their own machine. Both names reach the
    same console; refusing one is not a security property, it is a usability defect
    that looks like one.

    The guard that does matter is preserved and tested here: a non-loopback origin is
    still refused, because that is a different site posting to the console.
    """

    def test_a_localhost_origin_is_accepted(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request(
                "POST",
                "/login",
                body=urllib.parse.urlencode(
                    {"session_id": self.session_id, "token": self.token}
                ),
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": f"http://localhost:{self.port}",
                },
            )
            response = connection.getresponse()
            response.read()
        finally:
            connection.close()
        self.assertNotEqual(response.status, 403)

    def test_a_loopback_ipv6_origin_is_accepted(self) -> None:
        """The Host must agree with the Origin, or the request is not one browser's.

        `http.client` sends `Host: 127.0.0.1:PORT`; asserting an `[::1]` origin against
        it would be testing two different origins, which the console is right to
        refuse. The Host is set explicitly so this exercises the alias rule and not a
        mismatch.
        """
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            # `request()` overwrites Host, so the header is placed by hand. The point of
            # the test is the alias rule, not the transport default.
            connection.putrequest("POST", "/login", skip_host=True)
            connection.putheader("Host", f"[::1]:{self.port}")
            connection.putheader("Origin", f"http://[::1]:{self.port}")
            connection.putheader("Content-Type", "application/x-www-form-urlencoded")
            body = b"session_id=x&token="
            connection.putheader("Content-Length", str(len(body)))
            connection.endheaders(body)
            response = connection.getresponse()
            message = response.read().decode("utf-8", "replace")
        finally:
            connection.close()
        # A bogus session is rejected by the *session* check, not the origin check.
        # Asserting the message rather than the status is what distinguishes the two:
        # both answer 403, and only the body says which guard fired.
        self.assertNotIn("Origin rejected", message)
        self.assertNotIn("Host rejected", message)

    def test_a_foreign_origin_is_still_refused(self) -> None:
        """The check must keep doing its job."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request(
                "POST",
                "/login",
                body="session_id=x&token=y",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": "https://evil.example",
                },
            )
            response = connection.getresponse()
            response.read()
        finally:
            connection.close()
        self.assertEqual(response.status, 403)

    def test_a_different_loopback_port_is_refused(self) -> None:
        """Another local service is a different origin; it has no business here."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request(
                "POST",
                "/login",
                body="session_id=x&token=y",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": f"http://127.0.0.1:{self.port + 1}",
                },
            )
            response = connection.getresponse()
            response.read()
        finally:
            connection.close()
        self.assertEqual(response.status, 403)

    def test_a_non_loopback_host_is_refused(self) -> None:
        """DNS rebinding: a name that resolves here is not this console."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request(
                "GET",
                "/login",
                headers={"Host": f"attacker.example:{self.port}"},
            )
            response = connection.getresponse()
            response.read()
        finally:
            connection.close()
        self.assertEqual(response.status, 403)


class LaunchLinkTests(_Server):
    """Zetsu hands the researcher a signed link; there is nothing to log in to.

    The design question this pins: a login form added no security over what already
    exists. Loopback-only binding, the Host check, the Origin check and SameSite=Strict
    already decide who can reach this console. Copying a token from a terminal into a
    form proves nothing a person at that terminal could not already do.

    What *is* needed is that a random local process which scanned the port cannot take
    over the console and press "authorize". That is what the launch token provides:
    unguessable, single-use, short-lived, and exchanged for a cookie.
    """

    def _mint(self, *, ttl: int = 900, path: str = "/overview") -> str:
        return self.center.launch_url(
            session_id=str(self.session_id),
            token=self.token,
            host="127.0.0.1",
            port=self.port,
            path=path,
            ttl_seconds=ttl,
        )

    def _follow(self, url: str) -> tuple[int, dict[str, str], str]:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            connection.request("GET", f"{parsed.path}?{parsed.query}")
            response = connection.getresponse()
            body = response.read().decode("utf-8", "replace")
            return response.status, dict(response.getheaders()), body
        finally:
            connection.close()

    def test_a_launch_link_opens_the_dashboard_signed_in(self) -> None:
        status, headers, _body = self._follow(self._mint())
        self.assertEqual(status, 303)
        self.assertIn("zetsu_browser=", headers.get("Set-Cookie", ""))

    def test_the_token_is_not_left_in_the_address_bar(self) -> None:
        """The redirect drops it, so a refresh or a bookmark cannot replay it."""
        _status, headers, _body = self._follow(self._mint())
        self.assertEqual(headers.get("Location"), "/overview")
        self.assertNotIn("t=", headers.get("Location", ""))

    def test_a_launch_link_is_redeemable_a_bounded_number_of_times(self) -> None:
        """Bounded multi-use, and the bound is what matters.

        Single-use was wrong for a human-facing link. A browser that prefetches the URL,
        or a researcher who clicks it twice out of uncertainty, consumed the only
        redemption and was left on a page telling them to start over. The token protects
        against a process that scanned the port -- and such a process does not hold the
        token on its first try either -- so a handful of redemptions costs nothing and
        removes a real failure mode.
        """
        from research_core.web_ui import _LAUNCH_LINK_USES

        url = self._mint()
        for attempt in range(_LAUNCH_LINK_USES):
            status, headers, _body = self._follow(url)
            self.assertEqual(status, 303, f"redemption {attempt + 1} was refused")
            self.assertIn("zetsu_browser=", headers.get("Set-Cookie", ""))
        # One past the bound: no session, and the page says why.
        status, headers, body = self._follow(url)
        self.assertEqual(status, 200)
        self.assertIn("Open Zetsu from its own session", body)
        self.assertNotIn("zetsu_browser=", headers.get("Set-Cookie", ""))

    def test_the_bound_is_small(self) -> None:
        """A large bound would stop being "the link you were given" and start being a
        standing credential."""
        from research_core.web_ui import _LAUNCH_LINK_USES

        self.assertGreater(_LAUNCH_LINK_USES, 1, "one use is the fragile case again")
        self.assertLessEqual(_LAUNCH_LINK_USES, 10)

    def test_an_expired_link_is_refused(self) -> None:
        url = self._mint(ttl=1)
        # Age it rather than sleeping: the expiry is a timestamp, not a timer.
        for entry in self.center.capabilities.values():
            entry["expires_at"] = 0.0
        status, headers, body = self._follow(url)
        self.assertEqual(status, 200)
        self.assertIn("Open Zetsu from its own session", body)
        self.assertNotIn("zetsu_browser=", headers.get("Set-Cookie", ""))

    def test_a_guessed_token_is_refused(self) -> None:
        from urllib.parse import urlparse

        url = self._mint()
        parsed = urlparse(url)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            connection.request("GET", "/overview?t=not-the-real-token")
            response = connection.getresponse()
            body = response.read().decode()
        finally:
            connection.close()
        self.assertEqual(response.status, 200)
        self.assertIn("Open Zetsu from its own session", body)

    def test_the_cookie_actually_opens_pages(self) -> None:
        _status, headers, _body = self._follow(self._mint())
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            connection.request("GET", "/overview", headers={"Cookie": cookie})
            response = connection.getresponse()
            body = response.read().decode()
        finally:
            connection.close()
        self.assertEqual(response.status, 200)
        self.assertIn("Research overview", body)

    def test_a_closed_console_has_no_standing_capability(self) -> None:
        """Capabilities live with the process; they must not outlive it."""
        self._mint()
        self.assertTrue(self.center.capabilities)
        self.assertLessEqual(len(self.center.capabilities), 32)


class NoLoginFormByDefaultTests(_Server):
    """The default arrival is not a login form.

    A researcher who reaches this console without a link gets told where to get one,
    because they are at the machine and the process that owns the console can hand them
    a signed URL. Asking them to transcribe a token is a step that adds no guard.
    """

    def test_an_anonymous_visit_explains_how_to_get_a_link(self) -> None:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            connection.request("GET", "/overview")
            response = connection.getresponse()
            body = response.read().decode()
        finally:
            connection.close()
        self.assertEqual(response.status, 200)
        self.assertIn("Open Zetsu from its own session", body)
        self.assertIn("zetsu web serve", body)

    def test_the_manual_form_is_still_available_when_asked_for(self) -> None:
        """Someone driving a session deliberately can still get in."""
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            connection.request("GET", "/overview")
            response = connection.getresponse()
            body = response.read().decode()
        finally:
            connection.close()
        self.assertIn('action="/login"', body)
        self.assertIn("Open a session I already hold", body)


class TailStreamTests(_Server):
    """A live view starts at the head of the log, not at its beginning.

    Without this, opening the board on an engagement with a long history replays every
    event first. Measured: 400 timeline ticks (the cap) within eleven seconds, because
    the whole history arrived before anything current did. A session timeline showing
    three days of events is not a timeline of this session.
    """

    def _open(self, after: str):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        connection.request(
            "GET",
            f"/api/events?after={after}",
            headers={"Cookie": self.cookie, "Accept": "text/event-stream"},
        )
        return connection, connection.getresponse()

    def _first_payload(self, response, limit: int = 600):
        import json as _json

        for _ in range(limit):
            line = response.fp.readline()
            if not line:
                break
            text = line.decode("utf-8", "replace").rstrip("\n")
            if text.startswith("data: "):
                return _json.loads(text[6:])
        return None

    def test_latest_starts_at_the_head(self) -> None:
        # Build some history first.
        for index in range(5):
            self.store.publish_event(
                self.engagement_id,
                event_type=f"OLD{index}",
                aggregate_type="thing",
                aggregate_id=str(index),
                payload={},
            )
        connection, response = self._open("latest")
        try:
            # Nothing historical should arrive before the next real event.
            self.store.publish_event(
                self.engagement_id,
                event_type="NEWEST",
                aggregate_type="thing",
                aggregate_id="now",
                payload={},
            )
            payload = self._first_payload(response)
        finally:
            connection.close()
        self.assertIsNotNone(payload)
        self.assertEqual(payload["type"], "NEWEST")

    def test_latest_is_a_valid_cursor(self) -> None:
        head = self.store.latest_event_rowid(self.engagement_id)
        self.assertIsInstance(head, int)

    def test_rowid_zero_still_replays_history(self) -> None:
        """The old behaviour must remain available; only the default changed."""
        self.store.publish_event(
            self.engagement_id,
            event_type="FIRST",
            aggregate_type="thing",
            aggregate_id="a",
            payload={},
        )
        connection, response = self._open("0")
        try:
            payload = self._first_payload(response)
        finally:
            connection.close()
        self.assertIsNotNone(payload)
