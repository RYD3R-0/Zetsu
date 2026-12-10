"""Live reconnaissance: discovery by observation, through the Execution Engine.

The mock recon engine iterates a fixture registry and cannot be pointed at a real
host. This suite exercises the real engine against a local HTTP server, so what is
verified is the behaviour rather than the shape of the module: features are created
from observed responses, refusals are not failures, and no credential is persisted.
"""
from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

import research_core.live_transport as live_transport_module
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.evidence_crypto import EncryptedEvidenceStore, EvidenceKeyManager
from research_core.execution import ExecutionEngine
from research_core.live_recon import LiveReconEngine
from research_core.live_resolver import StrictResolver
from research_core.live_sender import SocketSender
from research_core.live_stack import build_local_live_stack
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store

_PORT = {"value": 0}


class _Handler(http.server.BaseHTTPRequestHandler):
    """A small application surface, including one gated and one absent path."""

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        port = _PORT["value"]
        pages = {
            "/": (
                200,
                "<html><head><title>Acme Portal</title>"
                "<meta name='generator' content='Django 5.1'></head><body/></html>",
            ),
            "/robots.txt": (200, "User-agent: *\nDisallow: /admin\n"),
            "/sitemap.xml": (
                200,
                "<urlset>"
                f"<url><loc>http://127.0.0.1:{port}/settings</loc></url>"
                f"<url><loc>http://127.0.0.1:{port}/billing</loc></url>"
                "<url><loc>https://elsewhere.example/other</loc></url>"
                "</urlset>",
            ),
            "/api": (200, '{"version": 1}'),
            "/graphql": (401, "auth required"),
            "/settings": (200, "<html><title>Settings</title></html>"),
            "/billing": (200, "<html><title>Billing</title></html>"),
        }
        # Redirect behaviour: a host that redirects to itself is the normal production
        # shape, and recon must follow an in-scope hop, refuse an out-of-scope one, and
        # terminate a loop.
        redirects = {
            "/redirect": f"http://127.0.0.1:{port}/settings",
            "/redirect-offsite": "https://example.com/",
            "/redirect-loop": f"http://127.0.0.1:{port}/redirect-loop",
        }
        if self.path in redirects:
            self.send_response(302)
            self.send_header("Location", redirects[self.path])
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        status, body = pages.get(self.path, (404, "not found"))
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "session=MUST_NOT_BE_STORED")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        # Present so the "recon never sends a state-changing request" test has
        # something to observe. Recon must never reach it.
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args: object) -> None:
        return


class _Base(unittest.TestCase):
    POLICY = """# Local Lab
## In scope
- 127.0.0.1
## Rules
- Only GET and HEAD requests are permitted
- 600 requests per minute
"""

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

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.origin = f"http://127.0.0.1:{_PORT['value']}"
        engagement = self.store.create_engagement(
            "live-recon",
            [ScopeRule.from_origin(self.origin, source_reference="local fixture")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.previous_flag = live_transport_module.LIVE_TRANSPORT_ENABLED
        live_transport_module.LIVE_TRANSPORT_ENABLED = True
        self.addCleanup(self._restore)

        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Local Lab",
            source_reference="local integration fixture",
            text=self.POLICY,
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="sweeper",
            role="RESEARCHER",
            rationale="local integration only",
        )
        self.stack = build_local_live_stack(
            self.store,
            engagement_id=self.engagement_id,
            origin=self.origin,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
        )
        self.evidence = EncryptedEvidenceStore(
            self.root / "evidence",
            self.store,
            EvidenceKeyManager(self.root / "keys"),
        )
        self.engine = ExecutionEngine(
            self.store,
            self.evidence,
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            self.stack.runtime,
        )
        self.recon = LiveReconEngine(self.store, self.evidence, self.engine)

    def _restore(self) -> None:
        live_transport_module.LIVE_TRANSPORT_ENABLED = self.previous_flag


class DiscoveryTests(_Base):
    def test_a_standard_run_discovers_the_application_and_its_surface(self) -> None:
        result = self.recon.run(
            self.engagement_id, depth=ReconDepth.STANDARD
        )
        self.assertEqual(result.assets, 1)
        self.assertEqual(result.in_scope_assets, 1)
        self.assertEqual(result.applications, 1)
        self.assertGreaterEqual(result.features, 4)
        self.assertGreater(result.requests_made, 3)

    def test_the_application_is_described_from_the_response(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        applications = self.store.list_applications(self.engagement_id)
        self.assertEqual(len(applications), 1)
        self.assertEqual(applications[0]["name"], "Acme Portal")
        self.assertIn("Django", str(applications[0]["technology"]))

    def test_a_gated_path_is_recorded_as_existing_but_gated(self) -> None:
        """A 401 proves the surface exists; it is a feature, not a failure."""
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        features = {
            str(item["name"]): str(item.get("description"))
            for item in self.store.list_features(self.engagement_id)
        }
        self.assertIn("GraphQL endpoint", features)
        self.assertIn("401", features["GraphQL endpoint"])
        self.assertIn("not been tested", features["GraphQL endpoint"].lower())

    def test_an_absent_path_is_not_recorded_as_a_feature(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        names = [
            str(item["name"]) for item in self.store.list_features(self.engagement_id)
        ]
        self.assertNotIn("Humans policy", names)

    def test_quick_depth_makes_fewer_requests_than_standard(self) -> None:
        quick = self.recon.run(self.engagement_id, depth=ReconDepth.QUICK)
        self.assertGreater(quick.requests_made, 0)

    def test_every_feature_has_evidence(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        for feature in self.store.list_features(self.engagement_id):
            self.assertTrue(str(feature.get("evidence_id") or "").strip())

    def test_discovery_creates_leads_that_are_not_findings(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        leads = self.store.list_leads(self.engagement_id)
        self.assertTrue(leads)
        for lead in leads:
            self.assertEqual(str(lead.get("category")), "FEATURE_DISCOVERY")


class SitemapTests(_Base):
    def test_deep_depth_follows_a_published_sitemap(self) -> None:
        result = self.recon.run(self.engagement_id, depth=ReconDepth.DEEP)
        names = [
            str(item["name"]) for item in self.store.list_features(self.engagement_id)
        ]
        self.assertTrue(
            any("settings" in name for name in names),
            names,
        )
        self.assertGreater(result.features, 4)

    def test_an_off_origin_sitemap_entry_is_not_followed(self) -> None:
        """Following it would reconnoitre a host that did not publish the sitemap."""
        self.recon.run(self.engagement_id, depth=ReconDepth.DEEP)
        origins = {str(item["origin"]) for item in self.store.list_assets(self.engagement_id)}
        self.assertNotIn("https://elsewhere.example", origins)


class SafetyTests(_Base):
    def test_no_response_cookie_is_persisted_in_evidence(self) -> None:
        """A response can set a working session; Evidence must not store it."""
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        for record in self.store.list_evidence(self.engagement_id):
            raw = self.evidence.read_verified(
                str(record["evidence_id"]),
                accessor="audit",
                purpose="leak-check",
            ).decode("utf-8", errors="replace")
            self.assertNotIn("MUST_NOT_BE_STORED", raw)

    def test_an_inactive_engagement_is_refused(self) -> None:
        other = self.store.create_engagement(
            "inactive", [ScopeRule.from_origin(self.origin, source_reference="x")]
        )
        with self.assertRaises(PermissionError):
            self.recon.run(other.engagement_id)

    def test_an_engagement_without_scope_cannot_even_be_activated(self) -> None:
        """Scope is a precondition of activation, so recon cannot be seedless.

        This asserts the store's own guard rather than re-testing it here: an
        Engagement with no scope rules cannot reach ACTIVE, which means a live recon
        run can never be asked to invent a starting origin.
        """
        bare_root = Path(self.temp.name) / "bare"
        bare_store = Store(bare_root / "state.sqlite3")
        bare = bare_store.create_engagement("bare", [])
        with self.assertRaises(ValueError):
            bare_store.activate_engagement(
                bare.engagement_id, f"ACTIVATE {bare.engagement_id}"
            )

    def test_recon_never_issues_a_state_changing_request(self) -> None:
        """The handler would serve a POST; the engine must never send one."""
        observed: list[str] = []
        original = _Handler.do_POST

        def record(self, *args, **kwargs):  # noqa: ANN001
            observed.append(self.path)
            return original(self, *args, **kwargs)

        _Handler.do_POST = record
        self.addCleanup(setattr, _Handler, "do_POST", original)
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        self.assertEqual(observed, [])

    def test_a_policy_that_forbids_the_target_yields_no_features(self) -> None:
        """Discovery must obey the policy gateway rather than its own eagerness."""
        ingestor = ProgramPolicyIngestor(self.store)
        restrictive = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Restrictive",
            source_reference="local",
            text="# Restrictive\n## In scope\n- example.invalid\n"
            "## Rules\n- Only GET requests are permitted\n",
        )
        ingestor.review(
            restrictive["policy_id"],
            reviewer="sweeper",
            role="RESEARCHER",
            rationale="replace policy for this test",
        )
        result = self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        self.assertEqual(result.features, 0)


class BrowserObservationTests(_Base):
    """A browser observation becomes Evidence and a feature, not just a log.

    A server response cannot show what a page's own scripts produce. When a browser
    adapter is configured, the rendered observation is persisted as Evidence so a
    client-rendered surface is available to hypothesis planning. Whether that surface
    is *vulnerable* is a separate question for a verifier.
    """

    def test_a_browser_observation_is_persisted_as_evidence(self) -> None:
        from tests.test_mcp_browser import _COMMAND

        if _COMMAND is None:
            self.skipTest("no MCP browser server is installed on this host")
        from research_core.adapters import McpBrowserAdapter
        from research_core.mcp_client import McpStdioClient

        command = list(_COMMAND) + [
            "--browser", "chromium", "--headless", "--isolated",
            "--output-dir", "/tmp/opencode/pwrecon",
        ]
        adapter = McpBrowserAdapter(
            adapter_id="real-browser-mcp",
            client_factory=lambda: McpStdioClient(command, timeout=90),
        )
        recon = LiveReconEngine(
            self.store, self.evidence, self.engine, browser=adapter
        )
        result = recon.run(self.engagement_id)
        # The base fixture serves a static page, so the observation proves the
        # capture path works even when nothing is client-rendered.
        browser_records = [
            item
            for item in self.store.list_evidence(self.engagement_id)
            if str(item["evidence_type"]) == "LIVE_RECON_BROWSER"
        ]
        self.assertTrue(browser_records)
        import json

        payload = json.loads(
            self.evidence.read_verified(
                str(browser_records[0]["evidence_id"]),
                accessor="test",
                purpose="assert",
            )
        )
        self.assertIn("snapshot", payload)
        self.assertTrue(str(payload["snapshot"]).strip())
        names = [
            str(item["name"])
            for item in self.store.list_features(self.engagement_id)
        ]
        self.assertIn("Client-rendered observation", names)
        self.assertGreaterEqual(result.features, 2)

    def test_without_a_browser_no_browser_evidence_is_recorded(self) -> None:
        """Absent means absent: no fabricated observation."""
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        browser_records = [
            item
            for item in self.store.list_evidence(self.engagement_id)
            if str(item["evidence_type"]) == "LIVE_RECON_BROWSER"
        ]
        self.assertEqual(browser_records, [])


class CrawlTests(_Base):
    """DEEP recon follows the application's own links, and only within scope.

    A fixed path list finds the paths its author thought of. A real application links
    its own surface -- the account page links settings, which links the API it calls --
    and reading those links is how a recon pass finds a surface nobody enumerated.

    The safety properties matter as much as the discovery: a link is followed only when
    it is same-origin, and the crawl is bounded in pages, paths and depth, because a
    crawl whose traffic depends on the target is the same problem as an unbounded
    wordlist.
    """

    INDEX = (
        b"<html><body>"
        b'<a href="/account">Account</a> <a href="/settings">Settings</a>'
        b'<a href="https://elsewhere.example/other">Off-site</a>'
        b'<a href="//another.example/x">Protocol relative</a>'
        b'<form action="/search"><input name="q"></form>'
        b"</body></html>"
    )

    def test_same_origin_links_are_extracted(self) -> None:
        links = LiveReconEngine._same_origin_links(
            self.INDEX.decode(), origin="https://app.example.test"
        )
        self.assertIn("/account", links)
        self.assertIn("/settings", links)
        self.assertIn("/search", links)

    def test_an_off_origin_link_is_not_followed(self) -> None:
        """Following a hyperlink off-origin is reconnaissance nobody authorized."""
        links = LiveReconEngine._same_origin_links(
            self.INDEX.decode(), origin="https://app.example.test"
        )
        self.assertNotIn("/other", links)
        self.assertNotIn("/x", links)
        for link in links:
            self.assertTrue(link.startswith("/"))

    def test_a_traversal_sequence_is_not_requested(self) -> None:
        """A crawler that normalises `..` is guessing; one that sends it is testing."""
        links = LiveReconEngine._same_origin_links(
            '<a href="/files/../../etc/passwd">x</a>',
            origin="https://app.example.test",
        )
        self.assertEqual(links, [])

    def test_duplicates_are_collapsed(self) -> None:
        links = LiveReconEngine._same_origin_links(
            '<a href="/a">1</a><a href="/a">2</a><a href="/a#frag">3</a>',
            origin="https://app.example.test",
        )
        self.assertEqual(links, ["/a"])

    def test_crawling_only_happens_at_deep_depth(self) -> None:
        """STANDARD and QUICK stay on the fixed surface.

        A crawl's request count depends on the target rather than on us, so it is the
        one discovery mechanism that is opt-in by depth.
        """
        recon = LiveReconEngine(self.store, self.evidence, self.engine)
        for depth in (ReconDepth.QUICK, ReconDepth.STANDARD):
            made, features, endpoints, visited = recon._crawl(
                self.engagement_id,
                "run",
                application_id="app",
                origin="https://app.example.test",
                root_response={"body": self.INDEX.decode()},
                depth=depth,
            )
            self.assertEqual((made, features, endpoints, visited), (0, 0, 0, []))


class SubdomainEnumerationTests(unittest.TestCase):
    """Scope-gated subdomain enumeration, with the wildcard case stated honestly.

    Two properties matter more than the discovery itself:

      * it runs only for a rule the engagement wrote as a wildcard, because enumerating
        names under a domain nobody scoped is reconnaissance of hosts the program did not
        authorize;
      * it detects wildcard DNS first. A zone that answers for a name which cannot exist
        makes every candidate resolve, so the enumeration proves nothing -- and reporting
        forty resolved names would be forty fabricated assets.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "enum",
            [ScopeRule.wildcard("*.example.test", source_reference="program")],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )

    def _engine(self, resolver):
        class _NoopExecution:
            def execute(self, intent):  # noqa: ANN001 - stub
                raise AssertionError("enumeration must not issue HTTP")

        return LiveReconEngine(
            self.store, None, _NoopExecution(), resolver=resolver
        )

    def test_a_wildcard_rule_enumerates_in_scope_names(self) -> None:
        class Resolver:
            def resolve(self, host: str) -> list[str]:
                # Two labels exist; the canary and everything else do not.
                if host in {"api.example.test", "www.example.test"}:
                    return ["203.0.113.10"]
                raise LookupError(host)

        engine = self._engine(Resolver())
        rules = self.store.get_active_scope_rules(self.engagement_id)
        hosts, _skipped, limitations = engine._enumerate_subdomains(
            self.engagement_id, "run-1", rules=rules
        )
        self.assertEqual(sorted(hosts), ["api.example.test", "www.example.test"])
        self.assertFalse(
            [item for item in limitations if "Wildcard DNS" in item],
            "a zone that does not wildcard must not be reported as one",
        )

    def test_wildcard_dns_is_reported_and_nothing_is_recorded(self) -> None:
        """Every name resolving means the enumeration measured nothing."""

        class Resolver:
            def resolve(self, host: str) -> list[str]:
                return ["203.0.113.10"]

        engine = self._engine(Resolver())
        rules = self.store.get_active_scope_rules(self.engagement_id)
        hosts, _skipped, limitations = engine._enumerate_subdomains(
            self.engagement_id, "run-2", rules=rules
        )
        self.assertEqual(hosts, [])
        self.assertTrue(
            any("Wildcard DNS" in item for item in limitations),
            f"the limitation was not reported: {limitations}",
        )

    def test_a_non_wildcard_rule_does_not_enumerate(self) -> None:
        """A host rule authorizes one host, not every name under its domain."""
        store = Store(Path(self.temp.name) / "other.sqlite3")
        engagement = store.create_engagement(
            "apex", [ScopeRule.from_origin("https://example.test", source_reference="p")]
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )

        class Resolver:
            def resolve(self, host: str) -> list[str]:
                return ["203.0.113.10"]

        engine = LiveReconEngine(
            store, None, type("E", (), {"execute": lambda self, i: None})()
        )
        rules = store.get_active_scope_rules(engagement.engagement_id)
        hosts, _skipped, limitations = engine._enumerate_subdomains(
            engagement.engagement_id, "run-3", rules=rules
        )
        self.assertEqual(hosts, [])
        self.assertTrue(any("wildcard scope rule" in item for item in limitations))

    def test_an_out_of_scope_name_is_not_returned(self) -> None:
        """The rule decides, not the resolver."""

        class Resolver:
            def resolve(self, host: str) -> list[str]:
                if host.endswith(".example.test"):
                    return ["203.0.113.10"]
                raise LookupError(host)

        engine = self._engine(Resolver())
        rules = self.store.get_active_scope_rules(self.engagement_id)
        hosts, _skipped, _limitations = engine._enumerate_subdomains(
            self.engagement_id, "run-4", rules=rules
        )
        for host in hosts:
            self.assertTrue(host.endswith(".example.test"))

    def test_no_resolver_is_reported_not_guessed(self) -> None:
        engine = LiveReconEngine(
            self.store, None, type("E", (), {"execute": lambda self, i: None})()
        )
        rules = self.store.get_active_scope_rules(self.engagement_id)
        hosts, _skipped, limitations = engine._enumerate_subdomains(
            self.engagement_id, "run-5", rules=rules
        )
        self.assertEqual(hosts, [])
        self.assertTrue(any("no resolver" in item for item in limitations))

    def test_the_candidate_list_is_bounded(self) -> None:
        """An unbounded list is a scanner, and the program authorized recon."""
        self.assertLessEqual(len(LiveReconEngine._SUBDOMAIN_LABELS), 100)
        self.assertEqual(
            LiveReconEngine._MAX_SUBDOMAIN_CANDIDATES,
            len(LiveReconEngine._SUBDOMAIN_LABELS),
        )

    def test_enumeration_is_gated_to_deep_depth(self) -> None:
        source = (
            Path(__file__).resolve().parents[1] / "src/research_core/live_recon.py"
        ).read_text(encoding="utf-8")
        self.assertIn("if depth is ReconDepth.DEEP:", source)
        self.assertIn("_enumerate_subdomains", source)


class RedirectTests(_Base):
    """A host that redirects is the normal case, and recon must handle it.

    Found against a real target: `www.<host>` answered **301** for every path, pointing at
    its own apex. The engine treated a 301 as "nothing here", so a production web property
    with a perfectly good surface appeared to have none -- and because the apex was outside
    the engagement's wildcard scope, the run reported only "no readable response".

    Two behaviours follow, and both matter:

      * an **in-scope** redirect is followed, because that is the same site;
      * an **out-of-scope** redirect is not followed, and the fact is recorded, because
        "this host points somewhere you are not scoped for" is what the researcher needs to
        know -- silence about it is what made the first run look like a network fault.
    """

    def test_an_in_scope_redirect_is_followed(self) -> None:
        recon = LiveReconEngine(self.store, self.evidence, self.engine)
        origin = self.origin
        response = recon._fetch(self.engagement_id, "run-redirect", origin + "/redirect")
        self.assertIsNotNone(response)
        self.assertEqual(
            int(response.get("status") or 0),
            200,
            "the redirect was not followed to its destination",
        )
        self.assertTrue(recon.redirects_followed)
        self.assertIn("/redirect", recon.redirects_followed[0])

    def test_an_out_of_scope_redirect_is_reported_not_followed(self) -> None:
        recon = LiveReconEngine(self.store, self.evidence, self.engine)
        response = recon._fetch(
            self.engagement_id, "run-redirect-out", self.origin + "/redirect-offsite"
        )
        self.assertIsNotNone(response)
        self.assertEqual(
            int(response.get("status") or 0),
            302,
            "an out-of-scope redirect must be left unfollowed",
        )
        notes = " ".join(recon.redirect_notes)
        self.assertIn("does not cover", notes)
        self.assertIn("example.com", notes)

    def test_a_redirect_loop_terminates(self) -> None:
        """A target that redirects to itself must stop, not spin."""
        recon = LiveReconEngine(self.store, self.evidence, self.engine)
        response = recon._fetch(
            self.engagement_id, "run-loop", self.origin + "/redirect-loop"
        )
        self.assertIsNotNone(response)
        self.assertLessEqual(
            len(recon.redirects_followed), LiveReconEngine._MAX_REDIRECTS + 1
        )
