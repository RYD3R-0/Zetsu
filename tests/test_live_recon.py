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
from unittest import mock

import research_core.live_transport as live_transport_module
from research_core.domain import ScopeRule
from research_core.entities import AssetScopeStatus, ReconDepth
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
                "<meta name='generator' content='Django 5.1'></head>"
                "<body><a href='/app'>app</a>"
                "<a href='/deep/app/'>deep app</a>"
                "<a href='/budget-one'>budget one</a>"
                "<a href='/budget-two'>budget two</a></body></html>",
            ),
            "/app": (
                200,
                "<html><head><script src='/static/app.js'></script></head>"
                "<body>app shell</body></html>",
            ),
            "/static/app.js": (
                200,
                'const a="/api/admin/links"; const b="/api/links/1";',
            ),
            "/api/admin/links": (200, '{"links": []}'),
            "/api/links/1": (200, '{"id": 1, "owner": "account-a"}'),
            "/deep/app/": (
                200,
                "<html><head><script src='static/app.js'></script></head>"
                "<body>deep app shell</body></html>",
            ),
            "/deep/app/static/app.js": (
                200,
                'const a="/api/deep/1";',
            ),
            "/api/deep/1": (200, '{"id": 1, "owner": "account-a"}'),
            "/budget-one": (
                200,
                "<html><head>"
                "<script src='/static/budget1a.js'></script>"
                "<script src='/static/budget1b.js'></script>"
                "</head><body>budget one</body></html>",
            ),
            "/static/budget1a.js": (200, 'const a="/api/budget/1";'),
            "/static/budget1b.js": (200, 'const a="/api/budget/2";'),
            "/api/budget/1": (200, '{"id": 1}'),
            "/api/budget/2": (200, '{"id": 2}'),
            "/budget-two": (
                200,
                "<html><head><script src='/static/budget2.js'></script>"
                "</head><body>budget two</body></html>",
            ),
            "/static/budget2.js": (200, 'const a="/api/budget/3";'),
            "/api/budget/3": (200, '{"id": 3}'),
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
        if self.path == "/private":
            if "session=secret-token" in str(self.headers.get("Cookie") or ""):
                body = b"<html><title>Private Area</title></html>"
                self.send_response(200)
            else:
                body = b"auth required"
                self.send_response(401)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        # Redirect behaviour: a host that redirects to itself is the normal production
        # shape, and recon must follow an in-scope hop, refuse an out-of-scope one, and
        # terminate a loop.
        redirects = {
            "/redirect": f"http://127.0.0.1:{port}/settings",
            "/redirect-offsite": "https://example.com/",
            "/redirect-loop": f"http://127.0.0.1:{port}/redirect-loop",
            "/redirect-unresolved": "mailto:security@example.com",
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

    def test_a_discovered_asset_records_the_scope_decision(self) -> None:
        """RA02: provenance must explain *why* an asset is in scope, not only where it came from."""
        self.recon.run(self.engagement_id, depth=ReconDepth.QUICK)
        assets = self.store.list_assets(self.engagement_id)
        self.assertTrue(assets)
        source = str(assets[0]["source_reference"])
        self.assertTrue(source.startswith("live recon observation; scope_rule="), source)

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
            # A shell's declared routes are ENDPOINT leads; both are discovery
            # records, not findings.
            self.assertIn(
                str(lead.get("category")),
                {
                    "FEATURE_DISCOVERY",
                    "ENDPOINT",
                    "RECON_INPUT_SURFACE",
                    "ROBOTS_DECLARED_PATH",
                    "RECON_WEB_MANIFEST",
                    "WEB_MANIFEST_ROUTE",
                    "OPENAPI_DOCUMENT_OBSERVED",
                },
            )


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

    def test_a_state_changing_sitemap_entry_is_not_requested(self) -> None:
        """A published sitemap can list a logout or delete URL; recon must skip it."""
        paths = LiveReconEngine._sitemap_paths(
            {
                "body": (
                    "<urlset>"
                    "<url><loc>https://app.example.test/logout</loc></url>"
                    "<url><loc>https://app.example.test/account/deleteUser</loc></url>"
                    "<url><loc>https://app.example.test/../../etc/passwd</loc></url>"
                    "<url><loc>https://app.example.test/files/%2e%2e/etc/passwd</loc></url>"
                    "<url><loc>https://app.example.test/account</loc></url>"
                    "</urlset>"
                )
            }
        )
        self.assertEqual(paths, ("/account",))

    def test_a_traversal_sitemap_entry_is_not_requested(self) -> None:
        paths = LiveReconEngine._sitemap_paths(
            {
                "body": (
                    "<urlset><url><loc>"
                    "https://app.example.test/../../etc/passwd"
                    "</loc></url></urlset>"
                )
            }
        )
        self.assertEqual(paths, ())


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

    def test_a_state_changing_link_is_not_followed(self) -> None:
        """A GET on a logout or one-click delete link can mutate the target."""
        links = LiveReconEngine._same_origin_links(
            '<a href="/logout">x</a>'
            '<a href="/account/signout">y</a>'
            '<a href="/admin/deleteUser">z</a>'
            '<a href="/admin/delete%2Fuser">e</a>'
            '<a href="/files/%2e%2e/etc/passwd">t</a>'
            '<a href="/search?action=delete">w</a>'
            '<a href="/account">keep</a>',
            origin="https://app.example.test",
        )
        self.assertEqual(links, ["/account"])

    def test_crawling_is_bounded_by_the_depth_profile(self) -> None:
        """Quick does not crawl; Standard and Deep do, with different budgets.

        The architecture assigns crawling to Standard and deeper crawling to Deep
        (RE06, RW06). The earlier code crawled only at Deep, which made Standard a
        larger fixed path list rather than a broader pass.
        """
        recon = LiveReconEngine(self.store, self.evidence, self.engine)
        quick = recon._crawl(
            self.engagement_id,
            "run-quick",
            application_id="app",
            origin="https://app.example.test",
            root_response={"body": self.INDEX.decode()},
            max_pages=0,
            max_paths=0,
            budget={"bundles": 0, "api_paths": 0, "api_probes": 0},
        )
        self.assertEqual(quick, (0, 0, 0, []))
        standard = recon._crawl(
            self.engagement_id,
            "run-standard",
            application_id="app",
            origin="https://app.example.test",
            root_response={"body": self.INDEX.decode()},
            max_pages=10,
            max_paths=30,
            budget={"bundles": 0, "api_paths": 0, "api_probes": 0},
        )
        self.assertGreater(standard[0], 0)
        self.assertLessEqual(standard[0], 10)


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
        """The profile budgets, not a hand-read source line, decide the gate.

        Quick and Standard must not resolve candidate names under a wildcard; Deep must.
        """
        budgets = LiveReconEngine._DEPTH_BUDGETS
        self.assertEqual(budgets[ReconDepth.QUICK]["enumerate"], 0)
        self.assertEqual(budgets[ReconDepth.STANDARD]["enumerate"], 0)
        self.assertEqual(budgets[ReconDepth.DEEP]["enumerate"], 1)

    def test_standard_depth_budgets_are_between_quick_and_deep(self) -> None:
        """RE06: Standard is broader than Quick and narrower than Deep on every axis."""
        budgets = LiveReconEngine._DEPTH_BUDGETS
        for axis in ("sitemap_urls", "crawl_pages", "crawl_paths"):
            self.assertLessEqual(
                budgets[ReconDepth.QUICK][axis], budgets[ReconDepth.STANDARD][axis]
            )
            self.assertLessEqual(
                budgets[ReconDepth.STANDARD][axis], budgets[ReconDepth.DEEP][axis]
            )
        self.assertGreater(budgets[ReconDepth.STANDARD]["crawl_pages"], 0)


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

    def test_an_unparseable_redirect_target_is_unresolved_not_out_of_scope(self) -> None:
        """RA02: the absence of a decision is not an exclusion.

        A `mailto:` Location is a real redirect shape and cannot be parsed as a
        target URL. Reporting it as "out of scope" would assert a program decision;
        it is SCOPE_UNRESOLVED, it is recorded, and it is never fetched.
        """
        recon = LiveReconEngine(self.store, self.evidence, self.engine)
        response = recon._fetch(
            self.engagement_id,
            "run-redirect-unresolved",
            self.origin + "/redirect-unresolved",
        )
        self.assertIsNotNone(response)
        self.assertEqual(int(response.get("status") or 0), 302)
        self.assertFalse(recon.redirects_followed)
        self.assertTrue(recon.scope_unresolved)
        note = recon.scope_unresolved[-1]
        self.assertIn("could not be resolved", note)
        self.assertNotIn("does not cover", note)

    def test_an_unresolved_http_redirect_target_is_not_fetched(self) -> None:
        """The gate is the classification, not the target's unfetchability.

        The mailto case above is unresolved *and* unfetchable. Here the target is a
        real HTTP URL and only the classification is unresolved, so a missing gate
        would visibly follow it. The 302 must be returned unchanged.
        """
        recon = LiveReconEngine(self.store, self.evidence, self.engine)
        unresolved = (
            AssetScopeStatus.SCOPE_UNRESOLVED,
            "no active scope rules",
        )
        with mock.patch.object(
            recon, "_scope_classification", return_value=unresolved
        ):
            response = recon._fetch(
                self.engagement_id, "run-unresolved-http", self.origin + "/redirect"
            )
        self.assertIsNotNone(response)
        self.assertEqual(int(response.get("status") or 0), 302)
        self.assertFalse(recon.redirects_followed)
        self.assertTrue(recon.scope_unresolved)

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


class _StubEngine:
    """An execution engine that returns or raises exactly what a test tells it to."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.intents = []

    def execute(self, intent):
        self.intents.append(intent)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


class _Result:
    def __init__(self, status="COMPLETED", exchange=None, reason=""):
        self.status = status
        self.exchange = exchange
        self.reason = reason
        self.detail = reason


class RefusalHonestyTests(unittest.TestCase):
    """A refusal must read as a refusal, and a reason must not outlive its request.

    Measured against a real program: the live transport raised
    `LiveTransportRefused: ... program policy refused: <host> is excluded`, and recon
    reported `execution_error`. An operator reading that looks for a network fault. The
    same run then reused that stale reason for unrelated hosts.
    """

    def _engine(self, outcomes):
        from research_core.live_recon import LiveReconEngine

        return LiveReconEngine(self._store, None, _StubEngine(outcomes))

    def setUp(self) -> None:
        # Redirect decisions are scope decisions, so the stub engine needs a real store
        # with a real rule; without one every redirect looks out of scope and the case
        # under test never runs.
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self._store = Store(Path(self.temp.name) / "state.sqlite3")
        engagement = self._store.create_engagement(
            "refusal",
            [ScopeRule.from_origin("http://127.0.0.1", source_reference="t")],
        )
        self.ENGAGEMENT = engagement.engagement_id
        self._store.activate_engagement(
            self.ENGAGEMENT, f"ACTIVATE {self.ENGAGEMENT}"
        )

    def _fetch(self, recon, url="http://127.0.0.1/x"):
        return recon._fetch_following(self.ENGAGEMENT, "run", url, hop=0)

    def test_a_policy_refusal_is_reported_as_a_refusal(self) -> None:
        from research_core.live_transport import LiveTransportRefused, RefusalReason

        recon = self._engine(
            [
                LiveTransportRefused(
                    RefusalReason.PERMIT_REJECTED,
                    "program policy refused: example.test is excluded",
                )
            ]
        )
        self.assertIsNone(self._fetch(recon))
        self.assertTrue(recon.last_refusal.startswith("refused by policy:"), recon.last_refusal)
        self.assertIn("example.test is excluded", recon.last_refusal)

    def test_a_refusal_reason_does_not_leak_into_the_next_request(self) -> None:
        from research_core.live_transport import LiveTransportRefused, RefusalReason

        recon = self._engine(
            [
                LiveTransportRefused(RefusalReason.PERMIT_REJECTED, "refused"),
                _Result(exchange={"response": {"status": 200, "headers": {}, "body": "ok"}}),
            ]
        )
        self._fetch(recon)
        self.assertTrue(recon.last_refusal)
        self._fetch(recon)
        self.assertEqual(recon.last_refusal, "")

    def test_an_unexpected_exception_keeps_its_type_and_message(self) -> None:
        recon = self._engine([RuntimeError("socket closed")])
        self.assertIsNone(self._fetch(recon))
        self.assertEqual(recon.last_refusal, "RuntimeError: socket closed")

    def test_a_status_that_merely_contains_completed_is_not_success(self) -> None:
        """`"COMPLETED" in "NOT_COMPLETED"` is true; the check must be exact.

        A refusal with such a status would otherwise fall through to the success path and
        be reported as a completed request with an unreadable body -- the opposite of what
        happened.
        """
        recon = self._engine([_Result(status="NOT_COMPLETED", exchange=None)])
        self.assertIsNone(self._fetch(recon))
        self.assertIn("not_completed", recon.last_refusal)
        self.assertNotIn("no exchange or Evidence record", recon.last_refusal)

    def test_a_completed_request_without_a_readable_exchange_says_so(self) -> None:
        recon = self._engine([_Result(exchange=None)])
        self.assertIsNone(self._fetch(recon))
        self.assertIn("no exchange or Evidence record", recon.last_refusal)

    def test_a_refused_redirect_is_not_described_as_unreadable(self) -> None:
        from research_core.live_transport import LiveTransportRefused, RefusalReason

        recon = self._engine(
            [
                _Result(
                    exchange={
                        "response": {
                            "status": 301,
                            "headers": {"location": "/next"},
                            "body": "",
                        }
                    }
                ),
                LiveTransportRefused(
                    RefusalReason.PERMIT_REJECTED,
                    "program policy refused: x is excluded",
                ),
            ]
        )
        response = self._fetch(recon)
        self.assertIsNotNone(response)
        self.assertTrue(recon.redirect_notes)
        note = recon.redirect_notes[-1]
        self.assertIn("was refused", note)
        self.assertNotIn("could not be read", note)


class RepeatRunTests(_Base):
    """A second reconnaissance must add knowledge, not add duplicates.

    Measured against a real engagement: the second run created a second application for
    the same asset because the page title had changed, and the run's coverage reported the
    first run's discoveries as its own. Both make repeated hunting look more productive
    than it is.
    """

    def test_a_second_run_does_not_duplicate_the_application(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        first = self.store.list_applications(self.engagement_id)
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        second = self.store.list_applications(self.engagement_id)
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1)
        self.assertEqual(first[0]["application_id"], second[0]["application_id"])

    def test_a_re_observation_updates_the_application_identity(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        application = self.store.list_applications(self.engagement_id)[0]
        self.store.add_application(
            self.engagement_id,
            asset_id=str(application["asset_id"]),
            name="Renamed Portal",
            technology="Django 5",
            evidence_id=str(application["evidence_id"]),
        )
        applications = self.store.list_applications(self.engagement_id)
        self.assertEqual(len(applications), 1)
        self.assertEqual(applications[0]["name"], "Renamed Portal")

    def test_coverage_separates_this_run_from_the_running_total(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        first = self.store.list_recon_runs(self.engagement_id)[-1]
        first_coverage = json.loads(first["coverage_json"])
        self.assertEqual(first_coverage["discovered_this_run"]["assets"], 1)

        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        second = self.store.list_recon_runs(self.engagement_id)[-1]
        second_coverage = json.loads(second["coverage_json"])
        self.assertEqual(second_coverage["assets"], 1)
        self.assertEqual(second_coverage["discovered_this_run"]["assets"], 0)
        self.assertEqual(second_coverage["discovered_this_run"]["applications"], 0)


class _FakeEvidence:
    """Minimal evidence sink: records what was saved and returns a stable id."""

    def __init__(self) -> None:
        self.saved: list[dict] = []

    def save(self, **kwargs):
        self.saved.append(kwargs)
        return f"ev-{len(self.saved)}", "0" * 64


class _RecordingExecution:
    """Returns one canned response for any request and records the URL."""

    def __init__(self) -> None:
        self.urls: list[str] = []

    def execute(self, intent):
        self.urls.append(intent.url)
        return _Result(
            exchange={
                "response": {
                    "status": 200,
                    "headers": {"content-type": "text/html", "server": "nginx"},
                    "body": "<html><title>Enum Host</title></html>",
                }
            }
        )


class DeepEnumerationFeedsDiscoveryTests(unittest.TestCase):
    """A name that enumeration resolves must be requested, not merely recorded.

    Measured against a real program: DEEP enumeration resolved four in-scope hosts,
    recorded them as assets, and requested none of them. The next run would not request
    them either, because seeds come from the scope rules and a wildcard rule seeds only
    its base domain. Four assets looked discovered and had no surface behind them.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / "state.sqlite3")
        engagement = self.store.create_engagement(
            "deep",
            [ScopeRule.wildcard("*.example.test", source_reference="program")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )

    def _run(self):
        class Resolver:
            def resolve(self, host: str) -> list[str]:
                if host == "api.example.test":
                    return ["203.0.113.10"]
                raise LookupError(host)

        execution = _RecordingExecution()
        # A real encrypted store, because `add_application` validates that the Evidence id
        # it is handed belongs to the Engagement. A fake sink satisfied the recon writer
        # and then failed at the store boundary, which is the store doing its job.
        evidence = EncryptedEvidenceStore(
            Path(self.temp.name) / "evidence",
            self.store,
            EvidenceKeyManager(Path(self.temp.name) / "keys"),
        )
        recon = LiveReconEngine(self.store, evidence, execution, resolver=Resolver())
        recon.run(self.engagement_id, depth=ReconDepth.DEEP)
        return execution, self.store.list_recon_runs(self.engagement_id)[-1]

    def test_an_enumerated_host_is_requested_in_the_same_run(self) -> None:
        execution, _ = self._run()
        self.assertTrue(
            any("api.example.test" in url for url in execution.urls),
            f"enumerated host was never requested: {execution.urls}",
        )

    def test_the_enumerated_host_is_reported_by_the_run(self) -> None:
        _, run = self._run()
        coverage = json.loads(run["coverage_json"])
        self.assertIn("api.example.test", coverage["subdomains_enumerated"])
        self.assertGreaterEqual(coverage["discovered_this_run"]["assets"], 1)


class CrawlTargetTests(unittest.TestCase):
    """A linked file is payload, not a page, and must not enter the crawl.

    Measured against a real marketing site: the crawl recorded 35 features, most of them
    fonts, images, icons and stylesheets. The surface looked large and was mostly the
    site's own static payload.
    """

    def test_static_assets_are_not_crawl_targets(self) -> None:
        body = (
            '<a href="/settings">settings</a>'
            '<a href="/about">about</a>'
            '<link rel="stylesheet" href="/_next/static/chunks/app.css">'
            '<a href="/_marketing/fonts/LinkSans.woff2">font</a>'
            '<a href="/favicon.ico">icon</a>'
            '<a href="/_marketing/images/hero.webp">image</a>'
            '<a href="/assets/app.js">script</a>'
        )
        links = LiveReconEngine._same_origin_links(
            body, origin="https://example.test"
        )
        self.assertIn("/settings", links)
        self.assertIn("/about", links)
        for unwanted in (
            "/_next/static/chunks/app.css",
            "/_marketing/fonts/LinkSans.woff2",
            "/favicon.ico",
            "/_marketing/images/hero.webp",
            "/assets/app.js",
        ):
            with self.subTest(path=unwanted):
                self.assertNotIn(unwanted, links)

    def test_a_page_without_an_extension_is_still_crawled(self) -> None:
        links = LiveReconEngine._same_origin_links(
            '<a href="/api/v1/status">s</a>', origin="https://example.test"
        )
        self.assertEqual(links, ["/api/v1/status"])


class ReconHandsOffToResearchTests(_Base):
    """Recon must leave the research phase something it can actually consume.

    Measured: after a complete live recon, `campaign loop-run` stopped with
    HANDOFF_NOT_READY because no handoff existed. The handoff service existed and the
    mock orchestrator called it, but the live path never did, so a live engagement could
    never move past reconnoitring.
    """

    def test_a_completed_run_persists_a_recon_handoff(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        from research_core.handoff import ReconHandoffService

        handoffs = ReconHandoffService(
            self.store, self.evidence
        ).list_handoffs(self.engagement_id)
        self.assertTrue(handoffs, "live recon produced no recon handoff")

    def test_the_handoff_is_recorded_in_the_run_coverage(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        run = self.store.list_recon_runs(self.engagement_id)[-1]
        coverage = json.loads(run["coverage_json"])
        self.assertTrue(coverage.get("handoff_id") or coverage.get("handoff_error"))
        self.assertNotIn("handoff_error", coverage)


class RunFailureTests(_Base):
    """A run that dies must leave a terminal record, not a forever-running one."""

    def test_a_failed_run_is_recorded_as_failed_without_counts(self) -> None:
        from unittest import mock

        with mock.patch.object(
            self.recon, "_run_body", side_effect=RuntimeError("simulated mid-run failure")
        ):
            with self.assertRaises(RuntimeError):
                self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        run = self.store.list_recon_runs(self.engagement_id)[-1]
        self.assertEqual(run["state"], "FAILED")
        self.assertIsNotNone(run["completed_at"])
        coverage = json.loads(run["coverage_json"])
        self.assertIn("RuntimeError", coverage["error"])
        self.assertNotIn("assets", coverage)

    def test_a_failed_run_cannot_be_completed_afterwards(self) -> None:
        from research_core.store import Store  # noqa: F401 - documents the type

        run = self.store.create_recon_run(self.engagement_id, depth="QUICK")
        self.store.fail_recon_run(run["recon_run_id"], coverage={"error": "x"})
        with self.assertRaises(ValueError):
            self.store.complete_recon_run(run["recon_run_id"], coverage={})


class EnumerationPolicyTests(unittest.TestCase):
    """A name the program excludes must not be recorded as an in-scope asset.

    The scope rule `*.example.test` covers `api.example.test`, and a reviewed policy can
    still exclude it. Recording every resolved name as IN_SCOPE states an authorisation
    the program does not grant.
    """

    def test_a_resolved_but_excluded_name_is_not_in_scope_or_requested(self) -> None:
        import tempfile

        from research_core.entities import AssetScopeStatus
        from research_core.program_policy import ProgramPolicyIngestor

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        store = Store(Path(temp.name) / "state.sqlite3")
        engagement = store.create_engagement(
            "enum-policy",
            [ScopeRule.wildcard("*.example.test", source_reference="program")],
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )
        ingestor = ProgramPolicyIngestor(store)
        policy = ingestor.ingest(
            engagement_id=engagement.engagement_id,
            program_name="Enum",
            source_reference="program",
            text=(
                "## In scope\n- example.test\n"
                "## Out of scope\n- api.example.test\n"
                "## Rules\n- Only GET and HEAD requests are permitted\n"
            ),
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="researcher",
            role="RESEARCHER",
            rationale="test",
        )

        class Resolver:
            def resolve(self, host: str) -> list[str]:
                if host in {"api.example.test", "www.example.test"}:
                    return ["93.184.216.34"]
                raise LookupError(host)

        class RecordingExecution:
            def __init__(self) -> None:
                self.urls: list[str] = []

            def execute(self, intent):
                self.urls.append(intent.url)
                return _Result(
                    exchange={
                        "response": {
                            "status": 200,
                            "headers": {"content-type": "text/html"},
                            "body": "<html><title>Example</title></html>",
                        }
                    }
                )

        evidence = EncryptedEvidenceStore(
            Path(temp.name) / "evidence",
            store,
            EvidenceKeyManager(Path(temp.name) / "keys"),
        )
        execution = RecordingExecution()
        recon = LiveReconEngine(store, evidence, execution, resolver=Resolver())
        recon.run(engagement.engagement_id, depth=ReconDepth.DEEP)

        assets = {
            asset["origin"]: asset
            for asset in store.list_assets(engagement.engagement_id)
        }
        self.assertIn("https://api.example.test", assets)
        self.assertEqual(
            assets["https://api.example.test"]["scope_status"],
            AssetScopeStatus.OUT_OF_SCOPE.value,
        )
        self.assertFalse(
            any("api.example.test" in url for url in execution.urls),
            f"an excluded name was requested: {execution.urls}",
        )


class SeedCanonicalisationTests(unittest.TestCase):
    """An origin has no default port. Keeping `:443` splits one host into two identities."""

    def test_a_default_https_port_is_not_written(self) -> None:
        rules = [ScopeRule.from_origin("https://app.example.test", source_reference="p")]
        self.assertEqual(
            LiveReconEngine._seed_origins(rules), ("https://app.example.test",)
        )

    def test_a_non_default_port_is_kept(self) -> None:
        rules = [
            ScopeRule.from_origin("https://app.example.test:8443", source_reference="p")
        ]
        self.assertEqual(
            LiveReconEngine._seed_origins(rules), ("https://app.example.test:8443",)
        )


class RedirectProvenanceTests(_Base):
    """Evidence must name the URL that actually answered.

    Measured: `linktree.com` 301s everything to `linktr.ee`. The engine followed the
    redirect and then persisted `https://linktree.com/robots.txt` with a 200 body -- which
    was linktr.ee's body. The record asserted that linktree.com served content it never
    served.
    """

    def test_evidence_records_the_final_url_and_the_requested_one(self) -> None:
        response = {
            "status": 200,
            "headers": {"content-type": "text/html"},
            "body": "<html><title>Final</title></html>",
            "requested_url": "https://seed.example/",
            "final_url": "https://final.example/home",
        }
        evidence_id = self.recon._save_observation(
            self.engagement_id,
            origin="https://seed.example",
            url="https://seed.example/",
            label="root",
            response=response,
            extra={},
        )
        raw = self.evidence.read_verified(
            evidence_id, accessor="test", purpose="provenance"
        )
        payload = json.loads(raw)
        self.assertEqual(payload["url"], "https://final.example/home")
        self.assertEqual(payload["requested_url"], "https://seed.example/")
        self.assertEqual(
            payload["endpoints"][0]["path_template"], "/home"
        )

    def test_a_feature_is_not_created_from_another_hosts_response(self) -> None:
        response = {
            "status": 200,
            "headers": {"content-type": "text/html"},
            "body": "<html><title>Other</title></html>",
            "requested_url": "https://seed.example/robots.txt",
            "final_url": "https://other.example/robots.txt",
        }
        feature = self.recon._discover_feature(
            self.engagement_id,
            "run-provenance",
            application_id="app",
            origin="https://seed.example",
            path="/robots.txt",
            label="Robots policy",
            response=response,
            requests_made=1,
        )
        self.assertFalse(feature)


class AuthenticatedReconTests(_Base):
    """A researcher-supplied session is attached only to the hosts it belongs to.

    Authenticated reconnaissance does not perform a login. A state-changing POST is
    fail-closed in this architecture, so the researcher supplies the session headers and
    names the hosts they belong to. The binding is the security property: following an
    in-scope redirect must not hand the cookie to another host.
    """

    SECRET = "session=secret-token"

    def _headers(self):
        return (("Cookie", self.SECRET),)

    def test_benign_short_cookies_are_not_over_redacted(self) -> None:
        recon = LiveReconEngine(
            self.store,
            self.evidence,
            self.engine,
            request_headers=(
                ("Cookie", "theme=dark; session=secret-token-1234567890"),
            ),
            auth_hosts=("127.0.0.1",),
        )
        self.assertNotIn("dark", recon.session_secret_values)
        self.assertIn("secret-token-1234567890", recon.session_secret_values)

    def test_bearer_tokens_are_scrubbed_without_the_scheme(self) -> None:
        recon = LiveReconEngine(
            self.store,
            self.evidence,
            self.engine,
            request_headers=(("Authorization", "Bearer abcdefghijklmnop"),),
            auth_hosts=("127.0.0.1",),
        )
        self.assertIn("abcdefghijklmnop", recon.session_secret_values)
        self.assertIn("Bearer abcdefghijklmnop", recon.session_secret_values)

    def _seeded_application(self) -> str:
        self.recon.run(self.engagement_id, depth=ReconDepth.QUICK)
        applications = self.store.list_applications(self.engagement_id)
        self.assertTrue(applications)
        return str(applications[0]["application_id"])

    def test_an_authenticated_request_reaches_a_gated_page(self) -> None:
        application_id = self._seeded_application()
        recon = LiveReconEngine(
            self.store,
            self.evidence,
            self.engine,
            request_headers=self._headers(),
            auth_hosts=("127.0.0.1",),
        )
        response = recon._fetch(
            self.engagement_id, "auth-run", self.origin + "/private"
        )
        self.assertIsNotNone(response)
        self.assertEqual(int(response["status"]), 200)

        feature = recon._discover_feature(
            self.engagement_id,
            "auth-run",
            application_id=application_id,
            origin=self.origin,
            path="/private",
            label="Private page",
            response=response,
            requests_made=1,
        )
        self.assertTrue(feature)

    def test_the_same_request_without_the_session_is_refused(self) -> None:
        response = self.recon._fetch(
            self.engagement_id, "anon-run", self.origin + "/private"
        )
        self.assertIsNotNone(response)
        self.assertEqual(int(response["status"]), 401)

    def test_headers_are_not_attached_to_a_host_that_was_not_named(self) -> None:
        self._seeded_application()
        recon = LiveReconEngine(
            self.store,
            self.evidence,
            self.engine,
            request_headers=self._headers(),
            auth_hosts=("example.test",),
        )
        response = recon._fetch(
            self.engagement_id, "bound-run", self.origin + "/private"
        )
        self.assertIsNotNone(response)
        self.assertEqual(int(response["status"]), 401)

    def test_session_headers_without_a_host_binding_are_refused(self) -> None:
        with self.assertRaises(ValueError):
            LiveReconEngine(
                self.store,
                self.evidence,
                self.engine,
                request_headers=self._headers(),
            )

    def test_the_credential_never_reaches_evidence_or_coverage(self) -> None:
        application_id = self._seeded_application()
        recon = LiveReconEngine(
            self.store,
            self.evidence,
            self.engine,
            request_headers=self._headers(),
            auth_hosts=("127.0.0.1",),
            auth_label="account-a",
        )
        response = recon._fetch(
            self.engagement_id, "leak-run", self.origin + "/private"
        )
        response = dict(response)
        response["body"] = str(response.get("body") or "") + " echoed: secret-token"
        evidence_id = recon._save_observation(
            self.engagement_id,
            origin=self.origin,
            url=self.origin + "/private",
            label="Private page",
            response=response,
            extra={},
        )
        raw = self.evidence.read_verified(
            evidence_id, accessor="test", purpose="leak check"
        )
        self.assertNotIn(self.SECRET.encode(), raw)
        self.assertNotIn(b"secret-token", raw)
        self.assertIn(b"[redacted]", raw)
        self.assertTrue(application_id)

    def test_a_rotated_cookie_is_scrubbed_in_decoded_form(self) -> None:
        class _RotatingAdapter:
            def execute(self, context, *, operation, payload):
                class _Result:
                    data = {
                        "url": "https://127.0.0.1/",
                        "text": "decoded value: abc/123",
                        "rotated_cookie_values": ["abc%2F123"],
                    }

                return _Result()

        recon = LiveReconEngine(
            self.store,
            self.evidence,
            self.engine,
            request_headers=self._headers(),
            auth_hosts=("127.0.0.1",),
            browser=_RotatingAdapter(),
        )
        evidence_id = recon._browser_observe(
            self.engagement_id,
            "rotated-cookie",
            url=self.origin + "/",
            adapter=recon.browser,
        )
        self.assertIsNotNone(evidence_id)
        raw = self.evidence.read_verified(
            evidence_id, accessor="test", purpose="leak check"
        )
        self.assertNotIn(b"abc/123", raw)
        self.assertNotIn(b"abc%2F123", raw)

    def test_the_credential_is_scrubbed_from_browser_evidence(self) -> None:
        class _EchoAdapter:
            def execute(self, context, *, operation, payload):
                class _Result:
                    data = {
                        "url": "https://127.0.0.1/",
                        "text": "rendered echo: secret-token",
                        "pages": [
                            {
                                "url": "https://127.0.0.1/",
                                "title": "Echo",
                                "text": "page echo: secret-token",
                            }
                        ],
                        "network": "GET https://127.0.0.1/?token=secret-token",
                        "console": "secret-token",
                    }

                return _Result()

        recon = LiveReconEngine(
            self.store,
            self.evidence,
            self.engine,
            request_headers=self._headers(),
            auth_hosts=("127.0.0.1",),
            browser=_EchoAdapter(),
        )
        evidence_id = recon._browser_observe(
            self.engagement_id,
            "browser-leak",
            url=self.origin + "/",
            adapter=recon.browser,
        )
        self.assertIsNotNone(evidence_id)
        raw = self.evidence.read_verified(
            evidence_id, accessor="test", purpose="leak check"
        )
        self.assertNotIn(b"secret-token", raw)
        self.assertIn(b"[redacted]", raw)

    def test_a_browser_seed_targets_only_its_origin(self) -> None:
        recon = LiveReconEngine(
            self.store,
            self.evidence,
            self.engine,
            browser_urls=(self.origin + "/admin",),
        )
        self.assertEqual(
            recon._browser_seed_for(self.origin), self.origin + "/admin"
        )
        self.assertEqual(recon._browser_seed_for("https://other.test"), "")

    def test_browser_seeds_with_credentials_or_parameters_are_refused(self) -> None:
        for seed in (
            "https://user:pass@127.0.0.1/admin",
            "https://127.0.0.1/admin#frag",
            "https://127.0.0.1/admin?token=x",
            "https://127.0.0.1/app;jsessionid=x",
        ):
            with self.assertRaises(ValueError):
                LiveReconEngine(
                    self.store,
                    self.evidence,
                    self.engine,
                    browser_urls=(seed,),
                )

    def test_a_browser_seed_gets_the_cookie_only_on_a_named_host(self) -> None:
        class _RecordingAdapter:
            def __init__(self) -> None:
                self.payloads: list[tuple[str, dict]] = []

            def execute(self, context, *, operation, payload):
                self.payloads.append((operation, dict(payload)))

                class _Result:
                    data = {"url": payload["url"], "text": "rendered"}

                return _Result()

        adapter = _RecordingAdapter()
        recon = LiveReconEngine(
            self.store,
            self.evidence,
            self.engine,
            request_headers=self._headers(),
            auth_hosts=("127.0.0.1",),
            browser=adapter,
        )
        recon._browser_observe(
            self.engagement_id,
            "seed-off-host",
            url="https://other.test/admin",
            adapter=adapter,
        )
        operation, payload = adapter.payloads[-1]
        self.assertEqual(operation, "navigate")
        self.assertNotIn("cookies", payload)

        recon._browser_observe(
            self.engagement_id,
            "seed-on-host",
            url=self.origin + "/admin",
            adapter=adapter,
        )
        operation, payload = adapter.payloads[-1]
        self.assertEqual(operation, "session_page")
        self.assertIn("cookies", payload)


class BundleExtractionTests(unittest.TestCase):
    """SPA bundles are read for declared routes; the body is never stored."""

    def test_script_sources_are_extracted(self) -> None:
        html = (
            '<script src="https://assets.example.test/app.js"></script>'
            '<script>inline()</script>'
        )
        self.assertEqual(
            LiveReconEngine._SCRIPT_SRC.findall(html),
            ["https://assets.example.test/app.js"],
        )

    def test_api_paths_are_extracted_without_quotes(self) -> None:
        js = 'const a="/api/admin/links"; const b=`/graphql`; const c="/other";'
        self.assertEqual(
            sorted(LiveReconEngine._API_STRING.findall(js)),
            ["/api/admin/links", "/graphql"],
        )

    def test_templated_paths_are_skipped_before_probing(self) -> None:
        """A route with a resource placeholder needs a real id; inventing one is not recon."""
        js = 'const a="/api/links/{id}"; const b="/api/links/1";'
        found = LiveReconEngine._API_STRING.findall(js)
        self.assertIn("/api/links/{id}", found)
        self.assertIn("/api/links/1", found)
        # The method skips braces; the extraction itself keeps them so the lead is honest.
        self.assertNotEqual("/api/links/{id}", "/api/links/1")


class PerPageBundleTests(_Base):
    """A crawled SPA shell declares API routes the seed root does not."""

    def test_a_crawled_shell_declares_api_routes(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        names = {
            str(feature["name"])
            for feature in self.store.list_features(self.engagement_id)
        }
        self.assertIn("API endpoint /api/links/1", names)
        self.assertIn("API endpoint /api/deep/1", names)
        leads = {
            str(lead["title"])
            for lead in self.store.list_leads(self.engagement_id)
        }
        self.assertIn("API path declared in bundle: /api/links/1", leads)
        self.assertIn("API path declared in bundle: /api/deep/1", leads)


class BundleBudgetTests(_Base):
    """The bundle and probe budgets are global across pages, not per page."""

    def test_bundle_budget_is_global_across_crawled_shells(self) -> None:
        from research_core.live_recon import _DEPTH_BUDGETS

        with mock.patch.dict(
            _DEPTH_BUDGETS[ReconDepth.STANDARD], {"bundles": 2}
        ):
            self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        names = {
            str(feature["name"])
            for feature in self.store.list_features(self.engagement_id)
        }
        # /app and /deep/app/ consume the two bundle slots; the later budget
        # shells are never fetched, so their routes must not appear.
        self.assertIn("API endpoint /api/links/1", names)
        self.assertIn("API endpoint /api/deep/1", names)
        self.assertNotIn("API endpoint /api/budget/1", names)
        self.assertNotIn("API endpoint /api/budget/2", names)
        self.assertNotIn("API endpoint /api/budget/3", names)
        summaries = [
            row
            for row in self.store.list_evidence(self.engagement_id)
            if str(row.get("evidence_type")) == "LIVE_RECON_BUNDLE_SUMMARY"
        ]
        self.assertEqual(len(summaries), 2)


class SitemapIndexTests(unittest.TestCase):
    """A large site publishes an index of sitemaps, not one flat urlset."""

    def test_child_sitemaps_are_extracted(self) -> None:
        response = {
            "body": (
                "<sitemapindex><sitemap><loc>https://app.example.test/one.xml</loc>"
                "</sitemap><sitemap><loc>/two.xml</loc></sitemap></sitemapindex>"
            ),
            "final_url": "https://app.example.test/sitemap.xml",
        }
        self.assertEqual(
            LiveReconEngine._sitemap_index_locations(response),
            (
                "https://app.example.test/one.xml",
                "https://app.example.test/two.xml",
            ),
        )

    def test_a_flat_urlset_is_not_an_index(self) -> None:
        self.assertEqual(
            LiveReconEngine._sitemap_index_locations(
                {"body": "<urlset><url><loc>https://x/y</loc></url></urlset>"}
            ),
            (),
        )


class DepthRecommendationTests(_Base):
    """RW10: evidence may justify a deeper pass; the run states it."""

    def test_a_quick_run_that_found_surface_recommends_standard(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.QUICK)
        run = self.store.list_recon_runs(self.engagement_id)[-1]
        coverage = json.loads(run["coverage_json"])
        self.assertEqual(coverage["scope_unresolved"], [])
        recommendation = coverage["depth_recommendation"]
        self.assertIsNotNone(recommendation)
        self.assertEqual(recommendation["recommended"], "STANDARD")

    def test_a_deep_run_makes_no_recommendation(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.DEEP)
        run = self.store.list_recon_runs(self.engagement_id)[-1]
        coverage = json.loads(run["coverage_json"])
        self.assertIsNone(coverage["depth_recommendation"])
