"""Scope candidate proposals: recognition without authorization.

The tests pin the boundary the module exists to enforce: provable canonical
equivalence is reported without human approval, every probable relationship is
reported *with* a human-approval requirement, and no output carries an
authorization verdict.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.reasoning_contract import FORBIDDEN_AUTHORITY_FIELDS
from research_core.scope_candidates import (
    CandidateKind,
    ScopeCandidateService,
)
from research_core.store import EvidenceStore, Store


MODULE_PATH = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "research_core"
    / "scope_candidates.py"
)


class ScopeCandidateTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "scope candidates",
            [
                ScopeRule.from_origin(
                    "https://example.com",
                    source_reference="scope-candidate-fixture",
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.engagement_id = self.engagement.engagement_id
        self.service = ScopeCandidateService(self.store)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _kinds(self, candidates) -> list[str]:
        return [candidate.kind.value for candidate in candidates]


class EquivalenceTests(ScopeCandidateTestCase):
    def test_case_and_default_port_are_provable_equivalence(self) -> None:
        candidates = self.service.propose(
            self.engagement_id,
            [
                "https://Example.COM",
                "https://example.com:443",
                "https://example.com.",
            ],
        )
        self.assertEqual(
            sorted(self._kinds(candidates)),
            sorted(
                [
                    CandidateKind.CASE_VARIANT.value,
                    CandidateKind.DEFAULT_PORT.value,
                    CandidateKind.TRAILING_DOT.value,
                ]
            ),
        )
        for candidate in candidates:
            self.assertFalse(candidate.requires_human_approval)
            self.assertEqual(candidate.confidence, "HIGH")
            self.assertEqual(candidate.scoped_rule, "https://example.com")
        by_kind = {candidate.kind: candidate for candidate in candidates}
        self.assertIn("Example.COM", by_kind[CandidateKind.CASE_VARIANT].reason)
        self.assertIn("canonicalises", by_kind[CandidateKind.CASE_VARIANT].reason)
        self.assertIn("default", by_kind[CandidateKind.DEFAULT_PORT].reason)
        self.assertIn("root dot", by_kind[CandidateKind.TRAILING_DOT].reason)

    def test_idn_and_punycode_are_equivalent(self) -> None:
        store = Store(self.root / "idn.sqlite3")
        engagement = store.create_engagement(
            "idn scope",
            [
                ScopeRule.from_origin(
                    "https://b\u00fccher.example",
                    source_reference="idn-fixture",
                )
            ],
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )
        service = ScopeCandidateService(store)
        candidates = service.propose(
            engagement.engagement_id,
            ["https://b\u00fccher.example", "https://xn--bcher-kva.example"],
        )
        kinds = set(self._kinds(candidates))
        self.assertIn(CandidateKind.IDN_EQUIVALENT.value, kinds)
        self.assertIn(CandidateKind.PUNYCODE_VARIANT.value, kinds)
        for candidate in candidates:
            self.assertFalse(candidate.requires_human_approval)
            self.assertEqual(candidate.confidence, "HIGH")
            self.assertEqual(candidate.scoped_rule, "https://xn--bcher-kva.example")

    def test_bare_host_case_variant_is_recognised_but_requires_approval(self) -> None:
        # The product example: `Example.com` versus `example.com`. The host
        # spelling is comparable, but scheme and port are absent, so this is not
        # provable origin equivalence and must not be reported as approval-free.
        candidates = self.service.propose(
            self.engagement_id, ["Example.com"]
        )
        self.assertEqual(len(candidates), 1)
        candidate = candidates[0]
        self.assertIs(candidate.kind, CandidateKind.CASE_VARIANT)
        self.assertEqual(candidate.confidence, "MEDIUM")
        self.assertTrue(candidate.requires_human_approval)
        self.assertIn("scheme and port remain unproven", candidate.reason)


class RelationshipTests(ScopeCandidateTestCase):
    def test_www_prefix_requires_approval(self) -> None:
        candidates = self.service.propose(
            self.engagement_id, ["https://www.example.com"]
        )
        www = [
            candidate
            for candidate in candidates
            if candidate.kind is CandidateKind.WWW_PREFIX
        ]
        self.assertEqual(len(www), 1)
        self.assertTrue(www[0].requires_human_approval)
        self.assertEqual(www[0].confidence, "MEDIUM")
        self.assertIn("different origin", www[0].reason)
        self.assertIn("www.example.com", www[0].reason)

    def test_subdomain_and_sibling_require_approval(self) -> None:
        candidates = self.service.propose(
            self.engagement_id,
            ["https://api.example.com", "https://app.example.com"],
        )
        subdomains = [
            candidate
            for candidate in candidates
            if candidate.kind is CandidateKind.SUBDOMAIN_OF_SCOPE
        ]
        self.assertEqual(len(subdomains), 2)
        for candidate in subdomains:
            self.assertTrue(candidate.requires_human_approval)
            self.assertIn("child of scoped apex", candidate.reason)
            self.assertEqual(candidate.scoped_rule, "https://example.com")

        # A sibling is only a sibling when the scoped host is itself a child,
        # not the apex. Use a second Engagement for that shape.
        sibling_store = Store(self.root / "sibling.sqlite3")
        sibling_engagement = sibling_store.create_engagement(
            "sibling scope",
            [
                ScopeRule.from_origin(
                    "https://app.example.com",
                    source_reference="sibling-fixture",
                )
            ],
        )
        sibling_store.activate_engagement(
            sibling_engagement.engagement_id,
            f"ACTIVATE {sibling_engagement.engagement_id}",
        )
        siblings = ScopeCandidateService(sibling_store).propose(
            sibling_engagement.engagement_id, ["https://api.example.com"]
        )
        self.assertEqual(
            [candidate.kind.value for candidate in siblings],
            [CandidateKind.SIBLING_SUBDOMAIN.value],
        )
        self.assertTrue(siblings[0].requires_human_approval)
        self.assertIn("shares parent `example.com`", siblings[0].reason)

    def test_unrelated_host_produces_no_candidate(self) -> None:
        self.assertEqual(
            self.service.propose(self.engagement_id, ["https://evil.test"]),
            [],
        )

    def test_ip_literal_from_discovery_records(self) -> None:
        self.store.add_discovery_record(
            self.engagement_id,
            host="app.example.com",
            base_domain="example.com",
            state="IN_SCOPE",
            resolution_ip="203.0.113.10",
            authorization_transfers=False,
            indicator=None,
        )
        candidates = self.service.propose(
            self.engagement_id, ["https://app.example.com"]
        )
        ips = [
            candidate
            for candidate in candidates
            if candidate.kind is CandidateKind.IP_LITERAL_OF_HOST
        ]
        self.assertEqual(len(ips), 1)
        self.assertEqual(ips[0].observed, "https://app.example.com")
        self.assertIn("203.0.113.10", ips[0].reason)
        self.assertTrue(ips[0].requires_human_approval)
        self.assertEqual(ips[0].confidence, "LOW")
        self.assertIn("resolution does not transfer authorization", ips[0].reason)

    def test_cname_alias_from_discovery_records(self) -> None:
        self.store.add_discovery_record(
            self.engagement_id,
            host="cdn.example.com",
            base_domain="example.com",
            state="OUT_OF_SCOPE",
            resolution_ip=None,
            authorization_transfers=False,
            indicator="CNAME_ALIAS:edge.example.net",
        )
        candidates = self.service.propose(
            self.engagement_id, ["https://cdn.example.com"]
        )
        aliases = [
            candidate
            for candidate in candidates
            if candidate.kind is CandidateKind.CNAME_ALIAS
        ]
        self.assertEqual(len(aliases), 1)
        self.assertTrue(aliases[0].requires_human_approval)
        self.assertEqual(aliases[0].observed, "https://cdn.example.com")
        self.assertIn("edge.example.net", aliases[0].reason)
        self.assertIn("CNAME alias", aliases[0].reason)
        self.assertIn("does not transfer authorization", aliases[0].reason)

    def test_redirect_target_from_evidence_metadata(self) -> None:
        evidence_store = EvidenceStore(self.root / "evidence", self.store)
        evidence_store.save(
            engagement_id=self.engagement_id,
            evidence_type="MOCK_EXECUTION",
            raw_bytes=json.dumps(
                {"fixture": "redirect-metadata-only"}
            ).encode("utf-8"),
            metadata={
                "request_url": "https://app.example.com/login",
                "redirect_location": "https://login.example.net/sso",
            },
        )
        candidates = self.service.propose(
            self.engagement_id, ["https://app.example.com"]
        )
        redirects = [
            candidate
            for candidate in candidates
            if candidate.kind is CandidateKind.REDIRECT_TARGET
        ]
        self.assertEqual(len(redirects), 1)
        self.assertEqual(redirects[0].observed, "https://app.example.com")
        self.assertIn("login.example.net", redirects[0].reason)
        self.assertTrue(redirects[0].requires_human_approval)
        self.assertIn("redirect", redirects[0].reason)


class ScopeShapeBoundaryTests(ScopeCandidateTestCase):
    def test_path_scoped_rule_never_claims_approval_free_equivalence(self) -> None:
        store = Store(self.root / "path.sqlite3")
        engagement = store.create_engagement(
            "path scope",
            [
                ScopeRule.from_origin(
                    "https://example.com",
                    source_reference="path-fixture",
                    path_prefix="/api",
                )
            ],
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )
        candidates = ScopeCandidateService(store).propose(
            engagement.engagement_id, ["https://Example.COM"]
        )
        self.assertEqual(len(candidates), 1)
        self.assertTrue(candidates[0].requires_human_approval)
        self.assertIn("limited to path prefix `/api`", candidates[0].reason)

    def test_pure_wildcard_rule_does_not_anchor_the_apex(self) -> None:
        store = Store(self.root / "wildcard.sqlite3")
        engagement = store.create_engagement(
            "wildcard scope",
            [
                ScopeRule.wildcard(
                    "*.example.com", source_reference="wildcard-fixture"
                )
            ],
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )
        service = ScopeCandidateService(store)
        self.assertEqual(
            service.propose(engagement.engagement_id, ["https://example.com"]),
            [],
        )
        # A wildcard already covers the child, so there is no expansion to
        # propose and this module does not restate the policy decision.
        self.assertEqual(
            service.propose(engagement.engagement_id, ["https://api.example.com"]),
            [],
        )

    def test_non_default_port_is_not_treated_as_equivalent(self) -> None:
        candidates = self.service.propose(
            self.engagement_id, ["https://example.com:8443"]
        )
        self.assertEqual(candidates, [])

    def test_different_scheme_is_not_treated_as_equivalent(self) -> None:
        candidates = self.service.propose(
            self.engagement_id, ["http://example.com"]
        )
        excluded = [
            candidate
            for candidate in candidates
            if candidate.kind
            in {
                CandidateKind.CASE_VARIANT,
                CandidateKind.TRAILING_DOT,
                CandidateKind.DEFAULT_PORT,
                CandidateKind.IDN_EQUIVALENT,
                CandidateKind.PUNYCODE_VARIANT,
            }
        ]
        self.assertEqual(excluded, [])

    def test_observations_by_another_scope_rule_are_not_reproposed(self) -> None:
        # An origin already matched by a deterministic rule is a policy result,
        # not a candidate. Proposing it would restate authorization.
        store = Store(self.root / "covered.sqlite3")
        engagement = store.create_engagement(
            "covered scope",
            [
                ScopeRule.from_origin(
                    "https://example.com", source_reference="covered-apex"
                ),
                ScopeRule.from_origin(
                    "https://app.example.com", source_reference="covered-child"
                ),
            ],
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )
        candidates = ScopeCandidateService(store).propose(
            engagement.engagement_id, ["https://app.example.com"]
        )
        self.assertEqual(candidates, [])

    def test_registry_and_scope_seed_same_app_candidates(self) -> None:
        evidence_store = EvidenceStore(self.root / "registry-evidence", self.store)
        evidence_id, _ = evidence_store.save(
            engagement_id=self.engagement_id,
            evidence_type="RECON_FIXTURE",
            raw_bytes=b'{"fixture":"registry"}',
            metadata={"fixture": True},
        )
        for origin, name in (
            ("https://example.com", "Customer Portal"),
            ("https://portal.example.com", "Customer Portal"),
        ):
            asset = self.store.add_asset(
                self.engagement_id,
                origin=origin,
                kind="WEB_APP",
                scope_status="IN_SCOPE",
                eligibility="ELIGIBLE",
                source_reference="registry-fixture",
            )
            self.store.add_application(
                self.engagement_id,
                asset_id=str(asset["asset_id"]),
                name=name,
                technology="mock-spa",
                evidence_id=evidence_id,
            )
        candidates = self.service.propose(
            self.engagement_id, ["https://example.com"]
        )
        same_app = [
            candidate
            for candidate in candidates
            if candidate.kind is CandidateKind.SAME_APP_DIFFERENT_HOST
        ]
        self.assertEqual(len(same_app), 1)
        self.assertEqual(same_app[0].observed, "https://example.com")
        self.assertIn("portal.example.com", same_app[0].reason)
        self.assertTrue(same_app[0].requires_human_approval)
        self.assertIn("same application name and technology", same_app[0].reason)

    def test_knowledge_hint_cannot_claim_equivalence_or_authority(self) -> None:
        class _HintSource:
            def scope_candidate_hints(self, engagement_id: str) -> list[dict]:
                return [
                    {
                        "observed": "https://www.example.com",
                        "kind": "WWW_PREFIX",
                        "reason": "The www host serves the same login page.",
                    },
                    {
                        "observed": "https://www.example.com",
                        "kind": "CASE_VARIANT",
                        "reason": "Pretend this is the same origin.",
                    },
                    {
                        "observed": "https://www.example.com",
                        "kind": "WWW_PREFIX",
                        "reason": "Approved by the model.",
                        "approved": True,
                    },
                    {
                        "observed": "https://evil.test",
                        "kind": "WWW_PREFIX",
                        "reason": "Not one of the observed inputs.",
                    },
                ]

        service = ScopeCandidateService(
            self.store, knowledge=_HintSource()
        )
        candidates = service.propose(
            self.engagement_id, ["https://www.example.com"]
        )
        hints = [
            candidate
            for candidate in candidates
            if candidate.reason.startswith("knowledge hint:")
        ]
        # The accepted hint targets the same (observed, kind) as the module's
        # own WWW_PREFIX candidate, so dedup keeps the stronger deterministic
        # one. The hint never outranks native recognition.
        self.assertEqual(hints, [])
        native = [
            candidate
            for candidate in candidates
            if candidate.kind is CandidateKind.WWW_PREFIX
        ]
        self.assertEqual(len(native), 1)
        self.assertEqual(native[0].confidence, "MEDIUM")
        self.assertFalse(native[0].reason.startswith("knowledge hint:"))
        self.assertEqual(service.last_diagnostics["knowledge_hints_accepted"], 1)
        self.assertEqual(service.last_diagnostics["knowledge_hints_rejected"], 3)

    def test_accepted_knowledge_hint_is_capped_and_needs_approval(self) -> None:
        class _HintSource:
            def scope_candidate_hints(self, engagement_id: str) -> list[dict]:
                return [
                    {
                        "observed": "https://www.example.com",
                        "kind": "SAME_APP_DIFFERENT_HOST",
                        "reason": "The www host shares the session cookie name.",
                    }
                ]

        service = ScopeCandidateService(self.store, knowledge=_HintSource())
        candidates = service.propose(
            self.engagement_id, ["https://www.example.com"]
        )
        hints = [
            candidate
            for candidate in candidates
            if candidate.reason.startswith("knowledge hint:")
        ]
        self.assertEqual(len(hints), 1)
        self.assertEqual(hints[0].confidence, "LOW")
        self.assertTrue(hints[0].requires_human_approval)
        self.assertIs(hints[0].kind, CandidateKind.SAME_APP_DIFFERENT_HOST)
        self.assertEqual(set(hints[0].as_dict()), {
            "observed",
            "scoped_rule",
            "kind",
            "confidence",
            "reason",
            "requires_human_approval",
        })


class ContractTests(ScopeCandidateTestCase):
    def test_output_carries_no_authorization_verdict(self) -> None:
        self.store.add_discovery_record(
            self.engagement_id,
            host="api.example.com",
            base_domain="example.com",
            state="IN_SCOPE",
            resolution_ip="203.0.113.11",
            authorization_transfers=False,
            indicator="CNAME_ALIAS:edge.example.net",
        )
        candidates = self.service.propose(
            self.engagement_id,
            [
                "https://Example.COM:443.",
                "https://www.example.com",
                "https://api.example.com",
                "https://evil.test",
            ],
        )
        self.assertTrue(candidates)
        for candidate in candidates:
            payload = candidate.as_dict()
            self.assertEqual(
                set(payload) & FORBIDDEN_AUTHORITY_FIELDS,
                set(),
                payload,
            )
            self.assertFalse(
                any(
                    isinstance(value, str)
                    and value.strip().lower() in {"allowed", "in_scope"}
                    for value in payload.values()
                ),
                payload,
            )
        serialized = json.dumps(
            [candidate.as_dict() for candidate in candidates],
            sort_keys=True,
        )
        for field in sorted(FORBIDDEN_AUTHORITY_FIELDS):
            self.assertNotIn(f'"{field}"', serialized)

    def test_deterministic_ordering_and_dedup(self) -> None:
        observed = [
            "https://Example.COM",
            "https://Example.COM",
            "https://www.example.com",
            "https://www.example.com",
            "https://example.com:443",
            "https://example.com.",
        ]
        first = self.service.propose(self.engagement_id, observed)
        second = self.service.propose(self.engagement_id, observed)
        self.assertEqual(
            json.dumps([item.as_dict() for item in first], sort_keys=True),
            json.dumps([item.as_dict() for item in second], sort_keys=True),
        )
        pairs = [(item.observed, item.kind) for item in first]
        self.assertEqual(len(pairs), len(set(pairs)))
        ranks = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        expected = sorted(
            first,
            key=lambda item: (
                item.kind.value,
                ranks[item.confidence],
                item.observed,
            ),
        )
        self.assertEqual(
            [item.as_dict() for item in first],
            [item.as_dict() for item in expected],
        )

    def test_malformed_input_does_not_raise(self) -> None:
        result = self.service.propose(
            self.engagement_id,
            [
                "not-a-url",
                "",
                None,
                "   ",
                "ftp://example.com",
                "https://example.com /",
                "https://[::1",
                "://",
            ],
        )
        self.assertEqual(result, [])
        self.assertEqual(self.service.propose(self.engagement_id, []), [])
        self.assertEqual(self.service.propose("", ["https://example.com"]), [])

    def test_mixed_malformed_and_valid_input_keeps_the_valid_candidate(self) -> None:
        candidates = self.service.propose(
            self.engagement_id,
            ["not-a-url", None, "https://www.example.com", ""],
        )
        self.assertEqual(
            [candidate.kind.value for candidate in candidates],
            [CandidateKind.WWW_PREFIX.value],
        )

    def test_no_network_calls(self) -> None:
        source = MODULE_PATH.read_text(encoding="utf-8")
        for token in ("socket", "getaddrinfo", "requests", "urllib.request"):
            self.assertNotIn(token, source)

    def test_proposal_is_read_only(self) -> None:
        before_events = json.dumps(
            self.store.list_events(self.engagement_id), sort_keys=True, default=str
        )
        before_assets = json.dumps(
            self.store.list_assets(self.engagement_id), sort_keys=True, default=str
        )
        self.service.propose(
            self.engagement_id,
            ["https://Example.COM", "https://www.example.com"],
        )
        after_events = json.dumps(
            self.store.list_events(self.engagement_id), sort_keys=True, default=str
        )
        after_assets = json.dumps(
            self.store.list_assets(self.engagement_id), sort_keys=True, default=str
        )
        self.assertEqual(before_events, after_events)
        self.assertEqual(before_assets, after_assets)


if __name__ == "__main__":
    unittest.main()
