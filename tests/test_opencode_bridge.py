"""Binding the Dashboard to the OpenCode session that is running Zetsu.

The tests fall into three groups, and the second group matters most.

1. **Parsing.** OpenCode's session records are read into exactly the fields needed to
   identify a session, and nothing else. A record missing a title is still a session.

2. **What it refuses.** This is the part that keeps the integration safe. It must not
   adopt a session because it looks like Zetsu's, must not read conversation content,
   must not infer a target from a prompt, and must not present a dead session as live.

3. **Degradation.** With no OpenCode service the Dashboard still works and the CLI is
   unaffected. A host integration that can take the whole system down when the host is
   absent is worse than no integration.

The live-service tests are skipped with a stated reason when no service is reachable,
so the suite is honest about what it actually exercised.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from research_core.domain import ScopeRule
from research_core.opencode_bridge import (
    OpenCodeSessionClient,
    OpenCodeUnavailable,
    SessionBinder,
    SessionIdentity,
    zetsu_agent_hint,
)
from research_core.store import Store

try:  # the live tests need a reachable service; absence is not a failure
    from research_core.opencode_bridge import OpenCodeSessionClient as _Client

    _LIVE = _Client(timeout=6.0).available()
    _LIVE_REASON = "" if _LIVE else "no OpenCode service is reachable on this host"
except Exception as exc:  # noqa: BLE001 - any failure means "not reachable"
    _LIVE = False
    _LIVE_REASON = f"OpenCode probe failed: {type(exc).__name__}"


def _fake_client(sessions: list[dict], *, fail: bool = False) -> OpenCodeSessionClient:
    def runner(arguments: list[str]) -> tuple[int, str]:
        if fail:
            return 1, ""
        if arguments == ["get", "/api/info"]:
            return 0, json.dumps({"version": "2.4.4"})
        if arguments == ["get", "/api/session"]:
            return 0, json.dumps({"data": sessions})
        return 1, ""

    return OpenCodeSessionClient(runner=runner)


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / "state.sqlite3")
        engagement = self.store.create_engagement(
            "opencode", [ScopeRule.from_origin("https://a.test", source_reference="t")]
        )
        self.engagement_id = engagement.engagement_id

    def _binder(self, sessions: list[dict], *, fail: bool = False) -> SessionBinder:
        return SessionBinder(self.store, _fake_client(sessions, fail=fail))


class ParsingTests(unittest.TestCase):
    def test_a_record_is_parsed_into_identity_fields_only(self) -> None:
        client = _fake_client([])
        payload = {
            "id": "ses_abc",
            "title": "Bug bounty architecture plan",
            "agent": "shepherd",
            "parentID": "ses_parent",
            "cost": 25.6,
            "tokens": {"input": 32076151},
            "model": {"id": "x", "providerID": "y"},
            "location": {"directory": "/home/ryder/Desktop/Zetsu/Zetsu"},
            "time": {"created": 1, "updated": 1796837966283},
        }
        identity = client._to_identity(payload) if hasattr(client, "_to_identity") else None
        if identity is None:
            from research_core.opencode_bridge import _to_identity

            identity = _to_identity(payload)
        assert identity is not None
        data = identity.to_dict()
        self.assertEqual(data["session_id"], "ses_abc")
        self.assertEqual(data["title"], "Bug bounty architecture plan")
        self.assertEqual(data["directory"], "/home/ryder/Desktop/Zetsu/Zetsu")
        self.assertEqual(data["updated_at"], 1796837966283)
        # Nothing about cost, tokens or the model may be carried: that is conversation
        # metadata the Dashboard has no need for.
        self.assertNotIn("tokens", data)
        self.assertNotIn("cost", data)
        self.assertNotIn("model", data)

    def test_a_session_without_a_title_is_still_a_session(self) -> None:
        from research_core.opencode_bridge import _to_identity

        identity = _to_identity({"id": "ses_only_id"})
        self.assertIsNotNone(identity)
        self.assertEqual(identity.session_id, "ses_only_id")
        self.assertEqual(identity.title, "")

    def test_a_record_without_an_id_is_not_a_session(self) -> None:
        from research_core.opencode_bridge import _to_identity

        self.assertIsNone(_to_identity({"title": "no id"}))
        self.assertIsNone(_to_identity("not a record"))
        self.assertIsNone(_to_identity({}))


class RefusalTests(_Base):
    """The safety properties, which are the reason this module is careful."""

    def test_no_session_is_bound_without_a_declared_id(self) -> None:
        """A plausible-looking session must not be adopted automatically.

        The environment is cleared explicitly rather than relying on this test
        process not being launched by a host: a run that happened to have
        `OPENCODE_SESSION_ID` set would otherwise skip past the very condition under
        test and report success for the wrong reason.
        """
        binder = self._binder(
            [
                {
                    "id": "ses_looks_like_zetsu",
                    "title": "Zetsu bug bounty",
                    "agent": "shepherd",
                    "location": {"directory": "/home/ryder/Desktop/Zetsu/Zetsu"},
                }
            ]
        )
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(binder.bind_launch_session(self.engagement_id))
        self.assertEqual(self.store.list_runtime_bindings(self.engagement_id), [])

    def test_a_declared_id_the_host_does_not_know_is_not_bound(self) -> None:
        """The environment is a claim; the host is the confirmation."""
        binder = self._binder([{"id": "ses_someone_else", "title": "other work"}])
        with mock.patch.dict("os.environ", {"OPENCODE_SESSION_ID": "ses_not_real"}):
            self.assertIsNone(binder.bind_launch_session(self.engagement_id))
        self.assertEqual(self.store.list_runtime_bindings(self.engagement_id), [])

    def test_an_explicit_binding_requires_a_session_the_host_confirms(self) -> None:
        binder = self._binder([{"id": "ses_real", "title": "t"}])
        with self.assertRaises(ValueError) as caught:
            binder.bind_explicit("ses_typo", self.engagement_id)
        self.assertIn("no such session", str(caught.exception))
        self.assertEqual(self.store.list_runtime_bindings(self.engagement_id), [])

    def test_an_explicit_binding_is_refused_when_the_host_is_unreachable(self) -> None:
        """An unverifiable binding is not recorded as if it were verified."""
        binder = self._binder([], fail=True)
        with self.assertRaises(ValueError) as caught:
            binder.bind_explicit("ses_abc", self.engagement_id)
        self.assertIn("could not be confirmed", str(caught.exception))
        self.assertEqual(self.store.list_runtime_bindings(self.engagement_id), [])

    def test_a_dead_session_is_reported_stale_not_live(self) -> None:
        """A binding is history; whether the session runs is present tense."""
        binder = self._binder([{"id": "ses_alive", "title": "t"}])
        self.store.upsert_runtime_binding(
            session_id="ses_gone", engagement_id=self.engagement_id, title="ended"
        )
        self.store.upsert_runtime_binding(
            session_id="ses_alive", engagement_id=self.engagement_id, title="running"
        )
        states = {item.session_id: item for item in binder.states(self.engagement_id)}
        self.assertEqual(states["ses_gone"].state, "STALE")
        self.assertEqual(states["ses_alive"].state, "CONFIRMED")
        self.assertIn("ended", states["ses_gone"].note)

    def test_an_unreachable_host_makes_every_binding_unconfirmed(self) -> None:
        """Not stale: we do not know, and saying 'ended' would be a guess."""
        self.store.upsert_runtime_binding(
            session_id="ses_x", engagement_id=self.engagement_id, title="t"
        )
        binder = self._binder([], fail=True)
        states = binder.states(self.engagement_id)
        self.assertEqual([item.state for item in states], ["UNCONFIRMED"])

    def test_no_conversation_content_is_fetched(self) -> None:
        """The client must only call the two documented metadata routes."""
        calls: list[list[str]] = []

        def runner(arguments: list[str]) -> tuple[int, str]:
            calls.append(arguments)
            if arguments == ["get", "/api/info"]:
                return 0, json.dumps({"version": "2.4.4"})
            if arguments == ["get", "/api/session"]:
                return 0, json.dumps({"data": []})
            return 1, ""

        client = OpenCodeSessionClient(runner=runner)
        client.list_sessions()
        client.child_sessions("ses_x")
        for call in calls:
            self.assertEqual(call[0], "get")
            self.assertIn(call[1], {"/api/info", "/api/session"})

    def test_an_agent_name_alone_never_binds_a_session(self) -> None:
        """The hint labels a session in the UI; it is not evidence of ownership."""
        self.assertTrue(zetsu_agent_hint("shepherd"))
        self.assertTrue(zetsu_agent_hint("Zetsu"))
        self.assertFalse(zetsu_agent_hint("build"))
        binder = self._binder(
            [{"id": "ses_other_project", "agent": "shepherd", "title": "another repo"}]
        )
        with mock.patch.dict("os.environ", {}, clear=True):
            self.assertIsNone(binder.bind_launch_session(self.engagement_id))

    def test_a_binding_to_a_missing_engagement_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.store.upsert_runtime_binding(
                session_id="ses_x", engagement_id="eng_missing"
            )


class BindingTests(_Base):
    def test_the_declared_session_binds_when_the_host_confirms_it(self) -> None:
        binder = self._binder(
            [
                {
                    "id": "ses_launch",
                    "title": "Zetsu work",
                    "agent": "shepherd",
                    "location": {"directory": "/work/zetsu"},
                    "time": {"updated": 5},
                }
            ]
        )
        with mock.patch.dict("os.environ", {"OPENCODE_SESSION_ID": "ses_launch"}):
            state = binder.bind_launch_session(self.engagement_id)
        assert state is not None
        self.assertEqual(state.state, "CONFIRMED")
        self.assertEqual(state.directory, "/work/zetsu")
        stored = self.store.get_runtime_binding("ses_launch")
        self.assertEqual(stored["engagement_id"], self.engagement_id)

    def test_rebinding_preserves_the_original_attachment_time(self) -> None:
        """A restart is not a new engagement; the history should not be rewritten."""
        first = self.store.upsert_runtime_binding(
            session_id="ses_x", engagement_id=self.engagement_id, title="one"
        )
        second = self.store.upsert_runtime_binding(
            session_id="ses_x", engagement_id=self.engagement_id, title="two"
        )
        self.assertEqual(first["bound_at"], second["bound_at"])
        self.assertEqual(second["title"], "two")

    def test_child_sessions_are_attributed_to_the_parent(self) -> None:
        """Subagent work belongs to the engagement its parent is bound to."""
        sessions = [
            {"id": "ses_parent", "title": "main", "time": {"updated": 2}},
            {
                "id": "ses_child",
                "parentID": "ses_parent",
                "title": "sheep-search",
                "agent": "sheep-search",
                "time": {"updated": 3},
            },
            {"id": "ses_unrelated", "title": "other", "time": {"updated": 1}},
        ]
        client = _fake_client(sessions)
        children = client.child_sessions("ses_parent")
        self.assertEqual([item.session_id for item in children], ["ses_child"])

    def test_activity_reports_work_without_content(self) -> None:
        sessions = [
            {"id": "ses_parent", "title": "main", "time": {"updated": 2}},
            {
                "id": "ses_child",
                "parentID": "ses_parent",
                "title": "finding triage",
                "agent": "sheep-review",
                "time": {"updated": 3},
            },
        ]
        self.store.upsert_runtime_binding(
            session_id="ses_parent", engagement_id=self.engagement_id, title="main"
        )
        activity = SessionBinder(self.store, _fake_client(sessions)).activity(
            self.engagement_id
        )
        self.assertEqual(activity["confirmed"], 1)
        self.assertEqual(activity["stale"], 0)
        self.assertEqual(len(activity["active_work"]), 1)
        self.assertEqual(activity["active_work"][0]["agent"], "sheep-review")
        # Only identifying metadata, never a prompt or a message.
        self.assertNotIn("prompt", json.dumps(activity))
        self.assertNotIn("messages", json.dumps(activity))


class DegradationTests(_Base):
    def test_an_absent_service_is_not_an_error(self) -> None:
        client = OpenCodeSessionClient(runner=lambda _arguments: (127, ""))
        self.assertFalse(client.available())

    def test_a_malformed_body_is_reported_as_unavailable(self) -> None:
        client = OpenCodeSessionClient(
            runner=lambda _arguments: (0, "not json at all")
        )
        with self.assertRaises(OpenCodeUnavailable):
            client.list_sessions()

    def test_a_session_list_that_is_not_a_list_is_refused(self) -> None:
        client = OpenCodeSessionClient(
            runner=lambda _arguments: (0, json.dumps({"data": {"oops": True}}))
        )
        with self.assertRaises(OpenCodeUnavailable):
            client.list_sessions()

    def test_the_dashboard_renders_with_no_bindings_at_all(self) -> None:
        """No host integration must not mean no Dashboard."""
        binder = SessionBinder(self.store, _fake_client([], fail=True))
        self.assertEqual(binder.states(self.engagement_id), [])
        activity = binder.activity(self.engagement_id)
        self.assertEqual(activity["confirmed"], 0)


@unittest.skipUnless(_LIVE, _LIVE_REASON)
class LiveServiceTests(unittest.TestCase):
    """Against the running OpenCode service, when there is one.

    Kept narrow on purpose: the point is that the documented API is actually shaped
    the way this module assumes, not to assert anything about the researcher's
    conversations.
    """

    def setUp(self) -> None:
        self.client = OpenCodeSessionClient(timeout=10.0)

    def test_the_service_reports_a_version(self) -> None:
        self.assertTrue(self.client.available())

    def test_sessions_parse_into_identities(self) -> None:
        sessions = self.client.list_sessions(limit=5)
        if not sessions:
            self.skipTest("the service reports no sessions")
        for identity in sessions:
            self.assertIsInstance(identity, SessionIdentity)
            self.assertTrue(identity.session_id.startswith("ses_"))

    def test_the_launching_session_is_among_them(self) -> None:
        """The session this process runs in must be identifiable by the host."""
        import os

        declared = str(os.environ.get("OPENCODE_SESSION_ID") or "").strip()
        if not declared:
            self.skipTest("this process was not launched by OpenCode")
        identity = self.client.find(declared)
        if identity is None:
            self.skipTest("the host does not list the declared session")
        self.assertEqual(identity.session_id, declared)


class SessionCacheTests(unittest.TestCase):
    """A page read per event must not spawn a subprocess per event.

    Measured live: `/api/state` took 6.5 seconds because the host session list was fetched
    by shelling out to the CLI twice, and the Dashboard calls that endpoint on *every*
    recorded event. The live client then reported "the state read failed" while an earlier
    probe was still running -- a stale-looking page with no stale data, which is the most
    confusing possible failure.
    """

    def _client(self, calls: list[list[str]], delay: float = 0.0) -> OpenCodeSessionClient:
        import time as _time

        def runner(arguments: list[str]) -> tuple[int, str]:
            calls.append(arguments)
            if delay:
                _time.sleep(delay)
            if arguments == ["get", "/api/session"]:
                return 0, json.dumps(
                    {"data": [{"id": "ses_a", "title": "t", "time": {"updated": 1}}]}
                )
            return 1, ""

        return OpenCodeSessionClient(runner=runner, cache_ttl=5.0)

    def test_repeated_reads_do_not_shell_out_each_time(self) -> None:
        calls: list[list[str]] = []
        client = self._client(calls)
        for _ in range(20):
            client.list_sessions()
        self.assertEqual(
            len(calls), 1, f"the host was asked {len(calls)} times for one cached window"
        )

    def test_the_cache_expires(self) -> None:
        import time as _time

        calls: list[list[str]] = []
        client = OpenCodeSessionClient(
            runner=lambda arguments: (
                calls.append(arguments)
                or (0, json.dumps({"data": [{"id": "ses_a", "time": {"updated": 1}}]}))
            ),
            cache_ttl=0.05,
        )
        client.list_sessions()
        _time.sleep(0.08)
        client.list_sessions()
        self.assertEqual(len(calls), 2, "a stale session list was served past its TTL")

    def test_invalidate_forces_a_fresh_read(self) -> None:
        calls: list[list[str]] = []
        client = self._client(calls)
        client.list_sessions()
        client.invalidate()
        client.list_sessions()
        self.assertEqual(len(calls), 2)

    def test_a_cached_read_is_fast(self) -> None:
        """The property the live indicator depends on."""
        import time as _time

        calls: list[list[str]] = []
        client = self._client(calls, delay=0.05)
        client.list_sessions()
        started = _time.monotonic()
        for _ in range(50):
            client.list_sessions()
        elapsed = _time.monotonic() - started
        self.assertLess(elapsed, 0.2, f"50 cached reads took {elapsed:.2f}s")

    def test_zero_ttl_disables_the_cache(self) -> None:
        calls: list[list[str]] = []
        client = OpenCodeSessionClient(
            runner=lambda arguments: (
                calls.append(arguments)
                or (0, json.dumps({"data": [{"id": "ses_a", "time": {"updated": 1}}]}))
            ),
            cache_ttl=0.0,
        )
        client.list_sessions()
        client.list_sessions()
        self.assertEqual(len(calls), 2)
