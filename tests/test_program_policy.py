"""Program-policy ingestion: never infer authorisation from missing or vague text.

A program's published policy is the authority for what may be tested. This module
reads it into enforceable constraints, and the tests here are mostly about what
happens when the text is *not* clear: the safe answer is always "does not
authorise", never "probably fine".

Four properties are load-bearing:

1. **A draft enforces nothing.** Parsing is not activation.
2. **Ambiguity blocks activation.** A policy that says "and other related domains"
   has not told Zetsu what it may test, so it cannot be activated until a
   researcher resolves what that means.
3. **Contradiction blocks activation.** The same asset in and out of scope is a
   question, not a permission.
4. **Nothing is inferred.** A policy that enumerates no in-scope asset authorises
   nothing; a host outside a recognisable scope section is ambiguous rather than
   assumed in scope.
"""
from __future__ import annotations

import tempfile
import unittest
import unittest.mock
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.program_policy import (
    EntryKind,
    PolicyIngestionRefused,
    PolicyState,
    ProgramPolicyIngestor,
    normalise_scope_path,
    parse_policy,
    path_is_covered,
)
from research_core.store import Store

_POLICY = """# Acme Bug Bounty

## In scope
- api.acme.example.com
- www.acme.example.com
- 203.0.113.0/24

## Out of scope
- admin.acme.example.com
- billing.acme.example.com

## Rules
- Only GET and HEAD requests are permitted
- 60 requests per minute
- You must include header: X-Acme-Research
- Do not perform automated fuzzing or denial of service testing
"""


class ParsingTests(unittest.TestCase):
    def test_a_well_formed_policy_is_read_as_written(self) -> None:
        parsed = parse_policy(_POLICY)
        included = {e.value for e in parsed.in_scope()}
        excluded = {e.value for e in parsed.excluded()}
        self.assertIn("api.acme.example.com", included)
        self.assertIn("203.0.113.0/24", included)
        self.assertIn("admin.acme.example.com", excluded)
        self.assertEqual(parsed.ambiguities, ())

    def test_a_bullet_under_in_scope_is_inclusion_not_exclusion(self) -> None:
        """The first parser read every markdown bullet as an exclusion.

        That inverted the whole policy: a valid document authorised nothing. The
        section heading decides, not the bullet character.
        """
        parsed = parse_policy("## In scope\n- api.acme.example.com\n")
        self.assertEqual(
            [e.value for e in parsed.in_scope()], ["api.acme.example.com"]
        )

    def test_a_bullet_under_out_of_scope_is_exclusion(self) -> None:
        parsed = parse_policy("## Out of scope\n- admin.acme.example.com\n")
        self.assertEqual(
            [e.value for e in parsed.excluded()], ["admin.acme.example.com"]
        )

    def test_multiple_permitted_methods_are_all_extracted(self) -> None:
        """'Only GET and HEAD are permitted' names two methods, not one.

        Matching only the first produced a policy set of {GET}, which then denied
        HEAD -- a policy forbidding what it meant to allow.
        """
        parsed = parse_policy("## Rules\n- Only GET and HEAD requests are permitted\n")
        methods = sorted(
            e.value for e in parsed.entries if e.kind is EntryKind.METHOD_LIMIT
        )
        self.assertEqual(methods, ["GET", "HEAD"])

    def test_a_rate_limit_is_extracted(self) -> None:
        parsed = parse_policy("## Rules\n- 60 requests per minute\n")
        rates = [e.value for e in parsed.entries if e.kind is EntryKind.RATE_LIMIT]
        self.assertEqual(rates, ["60 per minute"])

    def test_a_required_header_is_extracted(self) -> None:
        parsed = parse_policy("## Rules\n- You must include header: X-Acme-Research\n")
        headers = [
            e.value for e in parsed.entries if e.kind is EntryKind.REQUIRED_HEADER
        ]
        self.assertEqual(headers, ["X-Acme-Research"])

    def test_a_prohibition_naming_an_activity_is_confident(self) -> None:
        parsed = parse_policy("## Rules\n- Do not perform automated scanning\n")
        prohibitions = [
            e for e in parsed.entries if e.kind is EntryKind.PROHIBITION
        ]
        self.assertTrue(prohibitions)
        self.assertTrue(prohibitions[0].confident)

    def test_a_prohibition_without_an_activity_is_ambiguous(self) -> None:
        parsed = parse_policy("## Rules\n- Do not be rude\n")
        self.assertTrue(parsed.ambiguities)

    def test_vague_scope_is_recorded_as_ambiguous(self) -> None:
        parsed = parse_policy(
            "## In scope\n- api.acme.example.com and other related domains\n"
        )
        self.assertTrue(
            any(e.kind is EntryKind.AMBIGUOUS for e in parsed.entries),
            parsed.entries,
        )
        self.assertTrue(parsed.ambiguities)

    def test_a_host_outside_a_scope_section_is_ambiguous(self) -> None:
        parsed = parse_policy("- api.acme.example.com\n")
        self.assertTrue(parsed.ambiguities)
        self.assertTrue(parsed.review_required)

    def test_a_contradiction_is_detected(self) -> None:
        parsed = parse_policy(
            "## In scope\n- api.acme.example.com\n"
            "## Out of scope\n- api.acme.example.com\n"
        )
        self.assertTrue(parsed.contradictions)

    def test_a_host_under_an_excluded_parent_is_a_contradiction(self) -> None:
        parsed = parse_policy(
            "## In scope\n- api.acme.example.com\n"
            "## Out of scope\n- acme.example.com\n"
        )
        self.assertTrue(
            any("parent" in item for item in parsed.contradictions),
            parsed.contradictions,
        )

    def test_an_invalid_cidr_is_not_silently_accepted(self) -> None:
        parsed = parse_policy("## In scope\n203.0.113.0/99\n")
        self.assertTrue(parsed.ambiguities)

    def test_the_digest_is_stable(self) -> None:
        self.assertEqual(
            parse_policy(_POLICY).document_sha256,
            parse_policy(_POLICY).document_sha256,
        )

    def test_an_empty_document_is_refused(self) -> None:
        with self.assertRaises(PolicyIngestionRefused):
            parse_policy("   \n\n")


class LifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "policy",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.ingestor = ProgramPolicyIngestor(self.store)

    def _ingest(self, text: str = _POLICY) -> dict:
        return self.ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Acme",
            source_reference="https://acme.example/policy",
            text=text,
        )

    def test_ingestion_starts_as_a_draft(self) -> None:
        self.assertEqual(self._ingest()["state"], PolicyState.DRAFT.value)

    def test_a_draft_enforces_nothing(self) -> None:
        """Parsing is not activation."""
        self._ingest()
        permitted, reason = self.ingestor.permits(
            self.engagement_id, host="api.acme.example.com", method="GET"
        )
        self.assertFalse(permitted)
        self.assertIn("no reviewed program policy", reason)

    def test_the_original_text_is_preserved_with_its_digest(self) -> None:
        policy = self._ingest()
        self.assertEqual(policy["source_text"], _POLICY)
        self.assertEqual(len(policy["document_sha256"]), 64)

    def test_review_activates_and_constrains(self) -> None:
        policy = self._ingest()
        self.ingestor.review(
            policy["policy_id"],
            reviewer="researcher-1",
            role="RESEARCHER",
            rationale="Reviewed the program policy.",
        )
        allowed, _ = self.ingestor.permits(
            self.engagement_id, host="api.acme.example.com", method="GET"
        )
        self.assertTrue(allowed)

    def test_an_excluded_host_is_refused_even_after_review(self) -> None:
        policy = self._ingest()
        self.ingestor.review(
            policy["policy_id"], reviewer="r", role="RESEARCHER", rationale="ok"
        )
        allowed, reason = self.ingestor.permits(
            self.engagement_id, host="admin.acme.example.com", method="GET"
        )
        self.assertFalse(allowed)
        self.assertIn("excluded", reason)

    def test_a_host_not_listed_is_refused(self) -> None:
        policy = self._ingest()
        self.ingestor.review(
            policy["policy_id"], reviewer="r", role="RESEARCHER", rationale="ok"
        )
        allowed, reason = self.ingestor.permits(
            self.engagement_id, host="unlisted.example.com", method="GET"
        )
        self.assertFalse(allowed)
        self.assertIn("not listed", reason)

    def test_a_method_outside_the_policy_is_refused(self) -> None:
        policy = self._ingest()
        self.ingestor.review(
            policy["policy_id"], reviewer="r", role="RESEARCHER", rationale="ok"
        )
        allowed, reason = self.ingestor.permits(
            self.engagement_id, host="api.acme.example.com", method="DELETE"
        )
        self.assertFalse(allowed)
        self.assertIn("DELETE", reason)

    def test_activation_is_refused_while_an_ambiguity_is_unresolved(self) -> None:
        policy = self._ingest(
            "## In scope\n- api.acme.example.com and other related domains\n"
        )
        with self.assertRaises(PolicyIngestionRefused) as caught:
            self.ingestor.review(
                policy["policy_id"], reviewer="r", role="RESEARCHER", rationale="ok"
            )
        self.assertIn("unresolved ambiguities", str(caught.exception))

    def test_activation_is_refused_while_a_contradiction_is_unresolved(self) -> None:
        policy = self._ingest(
            "## In scope\n- api.acme.example.com\n"
            "## Out of scope\n- api.acme.example.com\n"
        )
        with self.assertRaises(PolicyIngestionRefused) as caught:
            self.ingestor.review(
                policy["policy_id"], reviewer="r", role="RESEARCHER", rationale="ok"
            )
        self.assertIn("contradiction", str(caught.exception))

    def test_a_policy_with_no_in_scope_asset_authorises_nothing(self) -> None:
        policy = self._ingest("## Out of scope\n- admin.acme.example.com\n")
        with self.assertRaises(PolicyIngestionRefused) as caught:
            self.ingestor.review(
                policy["policy_id"], reviewer="r", role="RESEARCHER", rationale="ok"
            )
        self.assertIn("authorises nothing", str(caught.exception))

    def test_only_a_researcher_may_activate(self) -> None:
        policy = self._ingest()
        for role in ("AGENT", "SYSTEM", ""):
            with self.assertRaises(PolicyIngestionRefused):
                self.ingestor.review(
                    policy["policy_id"], reviewer="r", role=role, rationale="ok"
                )

    def test_rejection_leaves_no_active_policy(self) -> None:
        policy = self._ingest()
        self.ingestor.reject(
            policy["policy_id"], reviewer="r", rationale="Not authorised for us."
        )
        self.assertIsNone(self.ingestor.active_policy(self.engagement_id))

    def test_a_reviewed_policy_cannot_be_reviewed_again(self) -> None:
        policy = self._ingest()
        self.ingestor.review(
            policy["policy_id"], reviewer="r", role="RESEARCHER", rationale="ok"
        )
        with self.assertRaises(PolicyIngestionRefused):
            self.ingestor.review(
                policy["policy_id"], reviewer="r", role="RESEARCHER", rationale="again"
            )

    def test_resolving_ambiguities_still_needs_an_enumerated_asset(self) -> None:
        """Resolving what a vague line means does not create an asset from it.

        "api.acme.example.com and other related domains" yields one ambiguous
        line and no enumerable asset. A researcher explaining that sentence does
        not turn it into a hostname Zetsu can dial, so activation is still
        refused -- the fix is to add the asset explicitly, not to accept a
        resolution that leaves the policy authorising nothing.
        """
        policy = self._ingest(
            "## In scope\n- api.acme.example.com and other related domains\n"
        )
        resolved = {
            item: "researcher confirmed only api.acme.example.com"
            for item in policy["ambiguities"]
        }
        with self.assertRaises(PolicyIngestionRefused) as caught:
            self.ingestor.review(
                policy["policy_id"],
                reviewer="researcher-1",
                role="RESEARCHER",
                rationale="Resolved each ambiguity explicitly.",
                resolve_ambiguities=resolved,
            )
        self.assertIn("authorises nothing", str(caught.exception))

    def test_an_ambiguous_line_alongside_a_real_asset_can_be_resolved(self) -> None:
        """The realistic case: one clear host plus one vague line."""
        policy = self._ingest(
            "## In scope\n- api.acme.example.com\n- and other related domains\n"
        )
        resolved = {
            item: "researcher confirmed only api.acme.example.com"
            for item in policy["ambiguities"]
        }
        activated = self.ingestor.review(
            policy["policy_id"],
            reviewer="researcher-1",
            role="RESEARCHER",
            rationale="Reviewed; only the explicit host is authorised.",
            resolve_ambiguities=resolved,
        )
        self.assertEqual(activated["state"], PolicyState.REVIEWED.value)
        allowed, _ = self.ingestor.permits(
            self.engagement_id, host="api.acme.example.com", method="GET"
        )
        self.assertTrue(allowed)


_PATH_POLICY = """# Path program

## In scope
- app.acme.example.com
- docs.acme.example.com/guide

## Out of scope
- app.acme.example.com/s/pricing

## Rules
- Only GET and HEAD requests are permitted
"""


class PathScopeTests(unittest.TestCase):
    """A scope entry can name a path, and the path is part of the decision.

    Measured against a real program: the brief listed a host in scope and excluded one
    path on that host. The parser captured the path and discarded it, so the exclusion
    became an exclusion of the whole host and the policy refused the program's primary
    target. The inverse is the more dangerous direction -- a path-scoped inclusion would
    have authorised the entire host -- so both are pinned here.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "path-policy",
            [ScopeRule.from_origin("https://app.acme.example.com", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.ingestor = ProgramPolicyIngestor(self.store)
        self.policy = self.ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Path program",
            source_reference="https://acme.example/policy",
            text=_PATH_POLICY,
        )

    def _activate(self) -> None:
        self.ingestor.review(
            self.policy["policy_id"],
            reviewer="researcher-1",
            role="RESEARCHER",
            rationale="Read from the program page.",
        )

    def _permits(self, host: str, path: str = "/") -> tuple[bool, str]:
        return self.ingestor.permits(
            self.engagement_id, host=host, method="GET", path=path
        )

    def test_a_path_exclusion_is_a_carve_out_not_a_contradiction(self) -> None:
        policy = self.ingestor.get(self.policy["policy_id"])
        self.assertEqual(policy["contradictions"], [])

    def test_the_path_is_kept_separate_from_the_host(self) -> None:
        parsed = parse_policy(_PATH_POLICY)
        entries = {(e.value, e.path) for e in parsed.excluded()}
        self.assertIn(("app.acme.example.com", "/s/pricing"), entries)

    def test_the_host_stays_permitted_outside_the_excluded_path(self) -> None:
        self._activate()
        permitted, reason = self._permits("app.acme.example.com", "/")
        self.assertTrue(permitted, reason)
        permitted, reason = self._permits("app.acme.example.com", "/about")
        self.assertTrue(permitted, reason)

    def test_the_excluded_path_is_refused(self) -> None:
        self._activate()
        permitted, reason = self._permits("app.acme.example.com", "/s/pricing")
        self.assertFalse(permitted)
        self.assertIn("excluded", reason)
        self.assertIn("/s/pricing", reason)

    def test_everything_beneath_the_excluded_path_is_refused(self) -> None:
        self._activate()
        permitted, _ = self._permits(
            "app.acme.example.com", "/s/pricing/comparison"
        )
        self.assertFalse(permitted)

    def test_a_sibling_path_with_the_same_prefix_is_not_refused(self) -> None:
        """`/s/pricing` must not capture `/s/pricing-report`."""
        self._activate()
        permitted, reason = self._permits("app.acme.example.com", "/s/pricing-report")
        self.assertTrue(permitted, reason)

    def test_a_path_only_inclusion_does_not_authorise_the_whole_host(self) -> None:
        self._activate()
        permitted, reason = self._permits("docs.acme.example.com", "/guide")
        self.assertTrue(permitted, reason)
        permitted, reason = self._permits("docs.acme.example.com", "/guide/install")
        self.assertTrue(permitted, reason)
        permitted, reason = self._permits("docs.acme.example.com", "/")
        self.assertFalse(permitted)
        self.assertIn("paths", reason)

    def test_a_policy_written_before_paths_were_modelled_still_enforces(self) -> None:
        """An entry persisted without `path` means the whole host, not no host."""
        legacy = {
            "entries": [
                {
                    "kind": EntryKind.IN_SCOPE_ASSET.value,
                    "value": "app.acme.example.com",
                    "source_line": 3,
                    "source_text": "- app.acme.example.com",
                    "confident": True,
                }
            ]
        }
        with unittest.mock.patch.object(
            ProgramPolicyIngestor, "active_policy", return_value=legacy
        ):
            permitted, reason = self._permits("app.acme.example.com", "/anything")
        self.assertTrue(permitted, reason)

    def test_path_normalisation(self) -> None:
        self.assertEqual(normalise_scope_path("/"), "")
        self.assertEqual(normalise_scope_path(""), "")
        self.assertEqual(normalise_scope_path("/admin/"), "/admin")
        self.assertEqual(normalise_scope_path("admin"), "/admin")
        self.assertEqual(normalise_scope_path("/admin?tab=1"), "/admin")
        self.assertFalse(path_is_covered("/admin", "/administrator"))
        self.assertTrue(path_is_covered("/admin", "/admin/users"))
        self.assertTrue(path_is_covered("", "/anything"))


if __name__ == "__main__":
    unittest.main()


class PathParsingEdgeCaseTests(unittest.TestCase):
    """Policy paths are read from prose, and matched against real request paths.

    Each case below is a way a path rule could be silently voided or escaped; a voided
    exclusion is worse than no policy, because it reads as protection.
    """

    def test_a_sentence_period_is_not_part_of_the_path(self) -> None:
        policy = (
            "## In scope\n- app.example.com\n"
            "## Out of scope\n- app.example.com/s/pricing.\n"
        )
        parsed = parse_policy(policy)
        self.assertIn(("app.example.com", "/s/pricing"), {(e.value, e.path) for e in parsed.excluded()})

    def test_an_ordered_list_marker_is_not_part_of_the_path(self) -> None:
        parsed = parse_policy("## Out of scope\n- app.example.com/s/pricing;\n")
        self.assertEqual([e.path for e in parsed.excluded()], ["/s/pricing"])

    def test_an_exclusion_survives_case_variation_in_the_request(self) -> None:
        """A prohibition is read broadly; changing case must not escape it."""
        from research_core.program_policy import path_is_covered

        self.assertTrue(
            path_is_covered("/s/pricing", "/s/Pricing", ignore_case=True)
        )
        self.assertEqual(
            [e.path for e in parse_policy(
                "## Out of scope\n- app.example.com/s/pricing\n"
            ).excluded()],
            ["/s/pricing"],
        )

    def test_an_inclusion_must_not_widen_by_case(self) -> None:
        """A permission is read narrowly: `/Admin` does not authorise `/admin`."""
        from research_core.program_policy import path_is_covered

        self.assertFalse(path_is_covered("/Admin", "/admin"))
        self.assertFalse(path_is_covered("/Admin", "/admin/users"))

    def test_an_inclusion_covered_by_an_exclusion_is_reported(self) -> None:
        """Enforcement checks exclusions first, so this include can never match."""
        parsed = parse_policy(
            "## In scope\n- app.example.com/admin/users\n"
            "## Out of scope\n- app.example.com/admin\n"
        )
        self.assertTrue(
            any("covered by the exclusion" in item for item in parsed.contradictions),
            parsed.contradictions,
        )

    def test_a_legal_carve_out_is_not_reported_as_a_contradiction(self) -> None:
        parsed = parse_policy(
            "## In scope\n- app.example.com\n"
            "## Out of scope\n- app.example.com/s/pricing\n"
        )
        self.assertEqual(parsed.contradictions, ())
