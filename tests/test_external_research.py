"""Governed public-web research provider and OpenCode integration tests.

These tests inject a deterministic transport: the suite requires no Internet
access.  They verify the production security boundary (HTTPS/public-address
validation, DDR-03 sanitisation, deny terms, bounded sources, advisory-only
provenance) separately from the live-source qualification run.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from research_core.domain import ScopeRule
from research_core.external_research import (
    PublicResearchRefused,
    PublicWebResearchProvider,
    validate_public_https_url,
)
from research_core.research_governance import SanitisationRefused
from research_core.store import Store


def _fake_transport(url: str) -> tuple[str, bytes]:
    if url == "https://portswigger.net/research/rss":
        body = """<?xml version="1.0"?><rss version="2.0"><channel>
        <item><title>Practical request smuggling techniques</title>
        <link>https://portswigger.net/research/practical-request-smuggling</link>
        <description>Public methodology for request smuggling testing and desync attacks.</description></item>
        <item><title>Unrelated article</title>
        <link>https://portswigger.net/research/unrelated</link>
        <description>Something else entirely.</description></item>
        </channel></rss>"""
        return "application/rss+xml", body.encode()
    if "hn.algolia.com" in url:
        payload = {
            "hits": [
                {
                    "title": "Request smuggling writeup with practical labs",
                    "url": "https://example.org/writeups/request-smuggling",
                    "story_text": "Hands-on request smuggling testing methodology.",
                    "points": 42,
                }
            ]
        }
        return "application/json", json.dumps(payload).encode()
    if "api.github.com/search/repositories" in url:
        payload = {
            "items": [
                {
                    "full_name": "example/security-writeups",
                    "html_url": "https://github.com/example/security-writeups",
                    "description": "Request smuggling methodology and lab notes",
                    "default_branch": "main",
                    "stargazers_count": 99,
                }
            ]
        }
        return "application/json", json.dumps(payload).encode()
    if url.endswith("/example/security-writeups/main/README.md"):
        return "text/plain", b"# Request smuggling notes\nA practical testing methodology with labs."
    if url.startswith("https://portswigger.net/research/"):
        return "text/html", b"<html><body><h1>Practical request smuggling techniques</h1><p>Public methodology for request smuggling testing.</p></body></html>"
    if url.startswith("https://example.org/writeups/request-smuggling"):
        return "text/html", b"<html><body><h1>Request smuggling writeup</h1><p>Practical testing methodology.</p></body></html>"
    raise AssertionError(f"unexpected URL fetched: {url}")


class ExternalResearchBoundaryTests(unittest.TestCase):
    def test_non_public_and_non_https_urls_are_refused(self) -> None:
        for url in (
            "http://example.com/",
            "https://127.0.0.1/",
            "https://10.0.0.5/",
            "https://169.254.169.254/",
            "https://user:pass@example.com/",
        ):
            with self.subTest(url=url):
                with self.assertRaises(PublicResearchRefused):
                    validate_public_https_url(url)

    def test_provider_search_sanitises_and_returns_advisory_sources(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            provider = PublicWebResearchProvider(store, transport=_fake_transport)
            result = provider.search(
                "request smuggling testing contact analyst@example.test "
                "https://secret.example/path?tenant=acme",
                approved_by="researcher-test",
            )
            self.assertEqual(result["status"], "COMPLETED")
            self.assertTrue(result["external_access"])
            self.assertTrue(result["network_request_sent"])
            self.assertTrue(result["advisory_only"])
            self.assertFalse(result["usable_as_evidence"])
            self.assertFalse(result["execution_authority"])
            self.assertIn("EMAIL", " ".join(result["sanitisation"]["redactions"]))
            self.assertNotIn("analyst@example.test", result["sanitised_query"])
            self.assertNotIn("tenant=acme", result["sanitised_query"])
            self.assertTrue(result["sources"])
            self.assertTrue(
                all(source["usable_as_evidence"] is False for source in result["sources"])
            )
            self.assertTrue(
                any(source["url"].startswith("https://portswigger.net/") for source in result["sources"])
            )

    def test_deny_terms_refuse_engagement_specific_query(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            provider = PublicWebResearchProvider(store, transport=_fake_transport)
            with self.assertRaises(SanitisationRefused):
                provider.search(
                    "acme-internal request smuggling methodology",
                    approved_by="researcher-test",
                    deny_terms=("acme-internal",),
                )

    def test_methodology_provider_does_not_send_feature_or_engagement_identifiers(self) -> None:
        fetched: list[str] = []

        def recording_transport(url: str) -> tuple[str, bytes]:
            fetched.append(url)
            return _fake_transport(url)

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            engagement = store.create_engagement(
                "Acme Internal Secret Program",
                [ScopeRule.from_origin("https://secret-target.example", source_reference="test")],
            )
            store.activate_engagement(
                engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
            )
            provider = PublicWebResearchProvider(store, transport=recording_transport)
            findings = provider.research(
                {
                    "engagement_name": "Acme Internal Secret Program",
                    "feature_name": "Confidential Billing Feature",
                    "scope_hosts": ["secret-target.example"],
                    "vulnerability_class": "BROKEN_ACCESS_CONTROL",
                    "research_question": "Identify contextual methodology gaps for this investigation",
                }
            )
            self.assertTrue(findings)
            self.assertTrue(findings[0]["external_access"])
            self.assertEqual(findings[0]["source_quality"], "PUBLIC_WEB_UNVERIFIED")
            self.assertTrue(findings[0]["sources"])
            joined = " ".join(fetched)
            self.assertNotIn("secret-target.example", joined)
            self.assertNotIn("Confidential", joined)
            self.assertNotIn("Acme", joined)


class ExpandedProgramOnboardingTests(unittest.TestCase):
    def test_program_discover_creates_only_draft_engagement_and_policy(self) -> None:
        from research_core.opencode_expanded import program_discover

        page_text = (
            "Bug Bounty: Example Program - Bugcrowd\n"
            "In scope\napi.example.com\nexample.com/s/pricing\n"
            "Out of scope\nlegacy.example.com\n"
            "Rate limit: 100 requests per hour\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            with mock.patch(
                "research_core.opencode_expanded.program_page_text",
                return_value={
                    "text": page_text,
                    "fetched_with": "rendered-browser",
                    "browser_server": "playwright",
                    "browser_error": "",
                },
            ):
                result = program_discover(
                    store,
                    {"url": "https://bugcrowd.com/programs/example", "use_browser": True},
                )
            self.assertEqual(result["status"], "DRAFT_CREATED")
            self.assertTrue(result["created"])
            self.assertFalse(result["activated"])
            self.assertTrue(result["policy_review_required"])
            self.assertEqual(result["fetched_with"], "rendered-browser")
            engagement = store.get_engagement(result["engagement_id"])
            self.assertIsNotNone(engagement)
            self.assertEqual(engagement.state.value, "DRAFT")
            policy = __import__(
                "research_core.program_policy", fromlist=["ProgramPolicyIngestor"]
            ).ProgramPolicyIngestor(store).get(result["policy_id"])
            self.assertEqual(policy["state"], "DRAFT")
            self.assertIn("api.example.com", json.dumps(policy))

    def test_program_discover_refuses_no_scope_without_writes(self) -> None:
        from research_core.opencode_expanded import program_discover

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            with mock.patch(
                "research_core.opencode_expanded.program_page_text",
                return_value={
                    "text": "Bug Bounty: Shell Page - Bugcrowd\nRewards\n",
                    "fetched_with": "rendered-browser",
                    "browser_server": "playwright",
                    "browser_error": "",
                },
            ):
                result = program_discover(
                    store,
                    {"url": "https://bugcrowd.com/programs/empty", "use_browser": True},
                )
            self.assertEqual(result["status"], "NO_SCOPE_READ")
            self.assertFalse(result["created"])
            self.assertEqual(store.list_engagements(), [])


class ExpandedResearchWorkflowTests(unittest.TestCase):
    def test_record_knowledge_starts_untrusted_and_cannot_jump_to_approved(self) -> None:
        from research_core.opencode_expanded import (
            ExpandedWorkflowError,
            research_record_knowledge,
        )

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            engagement = store.create_engagement(
                "research workflow lab",
                [ScopeRule.from_origin("https://app.example.test", source_reference="test")],
            )
            result = research_record_knowledge(
                store,
                {
                    "engagement_id": engagement.engagement_id,
                    "title": "Boundary comparison technique",
                    "problem": "Objects may be accessed by a non-owner",
                    "root_cause": "Authorization checks identity not ownership",
                    "mechanism": "Compare two principals on the same resource id",
                    "preconditions": ["two principals", "object id"],
                    "evidence_expectations": ["differential response"],
                    "limitations": ["not applicable to public objects"],
                },
            )
            self.assertEqual(result["status"], "RECORDED")
            self.assertEqual(result["knowledge"]["stage"], "INSIGHT")
            self.assertEqual(result["knowledge"]["trust"], "UNTRUSTED_EXTERNAL")
            self.assertFalse(result["usable_as_evidence"])
            self.assertFalse(result["auto_promoted"])
            with self.assertRaises(ExpandedWorkflowError):
                research_record_knowledge(
                    store,
                    {
                        "engagement_id": engagement.engagement_id,
                        "title": "Jump attempt",
                        "problem": "p",
                        "root_cause": "r",
                        "mechanism": "m",
                        "preconditions": ["x"],
                        "evidence_expectations": ["y"],
                        "limitations": ["z"],
                        "stage": "APPROVED",
                    },
                )

    def test_researcher_intervention_list_uses_ephemeral_open_code_identity(self) -> None:
        from research_core.opencode_workflow import dispatch_operation

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.sqlite3")
            engagement = store.create_engagement(
                "researcher workflow lab",
                [ScopeRule.from_origin("https://app.example.test", source_reference="test")],
            )
            result = dispatch_operation(
                store,
                root,
                "researcher_manage",
                {
                    "action": "intervention_list",
                    "engagement_id": engagement.engagement_id,
                },
                session_id="ses_researcher_test",
            )
            self.assertEqual(result["engagement_id"], engagement.engagement_id)
            self.assertIn("adaptive_actions", result)
            self.assertIn("open_objections", result)
            self.assertNotIn("token", json.dumps(result).lower())


if __name__ == "__main__":
    unittest.main()
