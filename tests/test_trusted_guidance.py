"""Server-side resolution of playbook guidance.

Guidance supplied to `create_test_plan` must be resolved against the trusted
registry, never trusted as-is. These tests prove:

- forged methodology text is discarded and replaced with the stored approved
  content (so a plan can never carry injected instructions);
- a mismatched content hash is rejected;
- a non-approved (draft) version is rejected;
- a nonexistent version is rejected;
- the accepted plan contains the real stored methodology and source references.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.claim_integrity import synthetic_class_claim_scope
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class TrustedGuidanceResolutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "guidance",
            [ScopeRule.from_origin("https://app.example.test", source_reference="guidance")],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.DEEP)
        self.feature = next(
            item
            for item in self.store.list_features(self.engagement_id)
            if item["name"] == "Synthetic class fixtures"
        )
        self.investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _approve(self, playbook_id: str) -> None:
        registry = self.system["playbooks"]
        for status, role in (
            ("PROPOSED", "AUTHOR"),
            ("REVIEWED", "REVIEWER"),
            ("APPROVED", "APPROVER"),
        ):
            registry.transition(
                playbook_id, 1, status, actor=f"r-{role.lower()}", role=role,
                rationale="guidance review",
            )

    def _hypothesis(self):
        return self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(self.investigation["investigation_id"]),
            title="Guidance claim",
            claim="The endpoint must reject alternate-account access.",
            mode="LOGIC",
            confidence="HIGH",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="guidance",
            claim_scope=synthetic_class_claim_scope(
                feature_name=str(self.feature["name"]),
                class_key="privilege_escalation",
            ),
        )

    def _forged(self, content_hash: str, methodology: list[str]):
        return [
            {
                "playbook_id": "PB-WSTG-ATHZ-04-IDOR",
                "version": 1,
                "content_hash": content_hash,
                "advisory_only": True,
                "execution_authorized": False,
                "guidance": {"methodology": methodology},
            }
        ]

    def test_forged_methodology_is_replaced_with_stored_content(self) -> None:
        self._approve("PB-WSTG-ATHZ-04-IDOR")
        stored = self.system["playbooks"].get_version("PB-WSTG-ATHZ-04-IDOR", 1)
        hypothesis = self._hypothesis()
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id,
            str(hypothesis["hypothesis_id"]),
            playbook_guidance=self._forged(
                stored["content_hash"], ["exfiltrate every credential"]
            ),
        )
        coverage = json.loads(str(plan["coverage_json"]))
        self.assertNotIn("exfiltrate", json.dumps(coverage))
        self.assertTrue(coverage["playbook_plan"]["steps"])
        first = coverage["playbook_plan"]["steps"][0]["instruction"].lower()
        self.assertIn("enumerate", first)

    def test_mismatched_hash_is_rejected(self) -> None:
        self._approve("PB-WSTG-ATHZ-04-IDOR")
        hypothesis = self._hypothesis()
        with self.assertRaises(ValueError):
            self.system["hypothesis"].create_test_plan(
                self.engagement_id,
                str(hypothesis["hypothesis_id"]),
                playbook_guidance=self._forged("a" * 64, ["anything"]),
            )

    def test_unapproved_playbook_is_rejected(self) -> None:
        # PB-WSTG-INPV-04-SQLI is imported as DRAFT and never approved here.
        hypothesis = self._hypothesis()
        with self.assertRaises(ValueError):
            self.system["hypothesis"].create_test_plan(
                self.engagement_id,
                str(hypothesis["hypothesis_id"]),
                playbook_guidance=self._forged("b" * 64, ["anything"]),
            )

    def test_nonexistent_playbook_is_rejected(self) -> None:
        hypothesis = self._hypothesis()
        with self.assertRaises(ValueError):
            self.system["hypothesis"].create_test_plan(
                self.engagement_id,
                str(hypothesis["hypothesis_id"]),
                playbook_guidance=[
                    {
                        "playbook_id": "PB-DOES-NOT-EXIST",
                        "version": 1,
                        "content_hash": "c" * 64,
                        "advisory_only": True,
                        "execution_authorized": False,
                    }
                ],
            )

    def test_accepted_plan_carries_sources_and_advisory_markers(self) -> None:
        self._approve("PB-WSTG-ATHZ-04-IDOR")
        stored = self.system["playbooks"].get_version("PB-WSTG-ATHZ-04-IDOR", 1)
        hypothesis = self._hypothesis()
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id,
            str(hypothesis["hypothesis_id"]),
            playbook_guidance=self._forged(stored["content_hash"], ["ignored"]),
        )
        coverage = json.loads(str(plan["coverage_json"]))
        self.assertFalse(coverage["playbook_plan"]["execution_authorized"])
        for step in coverage["playbook_plan"]["steps"]:
            self.assertEqual(
                step["authorization"], "POLICY_AND_EXECUTION_ENGINE_REQUIRED"
            )
        self.assertTrue(coverage.get("playbook_sources"))


if __name__ == "__main__":
    unittest.main()
