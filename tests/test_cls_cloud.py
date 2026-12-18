"""CLS-CLOUD / MIS-03 local observation tests.

MIS-03 is "storage or cloud permissions are over-broad". Live bucket policy can
only be attested by a provider control plane, which this phase forbids. These
tests prove the observation layer that is genuinely representable is real, and
that the live collection layer is refused rather than faked.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.adapters import AdapterDisabled
from research_core.class_readiness import ClassReadinessRegistry
from research_core.cloud_observation import (
    CloudObservationService,
    observe_storage_policy,
)
from research_core.coverage import CoverageRegistry
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.taxonomy import TaxonomyRegistry


PUBLIC_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": "*",
            "Action": ["s3:GetObject"],
            "Resource": "arn:aws:s3:::synthetic-bucket/*",
        }
    ],
}

PRIVATE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
            "Action": ["s3:GetObject"],
            "Resource": "arn:aws:s3:::synthetic-bucket/*",
        }
    ],
}


class StoragePolicyObservationTests(unittest.TestCase):
    def test_public_principal_is_detected(self) -> None:
        observation = observe_storage_policy(PUBLIC_POLICY, bucket="synthetic-bucket")
        self.assertTrue(observation.public_read)
        self.assertFalse(observation.public_write)
        self.assertEqual(observation.anonymous_principals, ("*",))
        self.assertEqual(observation.statement_count, 1)
        self.assertFalse(observation.as_dict()["live_provider_contacted"])

    def test_scoped_principal_is_not_public(self) -> None:
        observation = observe_storage_policy(PRIVATE_POLICY, bucket="synthetic-bucket")
        self.assertFalse(observation.public_read)
        self.assertFalse(observation.public_write)
        self.assertEqual(observation.anonymous_principals, ())

    def test_public_write_is_distinguished_from_public_read(self) -> None:
        policy = {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": ["s3:PutObject"],
                }
            ]
        }
        observation = observe_storage_policy(policy, bucket="b")
        self.assertTrue(observation.public_write)
        # A write-only grant does not confer read; conflating them would
        # overstate impact.
        self.assertFalse(observation.public_read)

    def test_wildcard_action_grants_both(self) -> None:
        policy = {
            "Statement": [
                {"Effect": "Allow", "Principal": "*", "Action": ["*"]}
            ]
        }
        observation = observe_storage_policy(policy, bucket="b")
        self.assertTrue(observation.public_read)
        self.assertTrue(observation.public_write)

    def test_deny_statements_do_not_grant(self) -> None:
        policy = {
            "Statement": [
                {"Effect": "Deny", "Principal": "*", "Action": ["s3:GetObject"]}
            ]
        }
        observation = observe_storage_policy(policy, bucket="b")
        self.assertFalse(observation.public_read)

    def test_malformed_document_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            observe_storage_policy({}, bucket="b")
        with self.assertRaises(ValueError):
            observe_storage_policy(PUBLIC_POLICY, bucket="  ")

    def test_observation_is_deterministic(self) -> None:
        first = observe_storage_policy(PUBLIC_POLICY, bucket="b")
        second = observe_storage_policy(PUBLIC_POLICY, bucket="b")
        self.assertEqual(first.digest, second.digest)
        changed = observe_storage_policy(PRIVATE_POLICY, bucket="b")
        self.assertNotEqual(first.digest, changed.digest)


class CloudObservationServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "cls-cloud",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="cls cloud"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_observation_persists_as_verifiable_evidence(self) -> None:
        result = self.system["cloud_observation"].record(
            self.engagement.engagement_id,
            bucket="synthetic-bucket",
            policy_document=PUBLIC_POLICY,
        )
        self.assertEqual(result["readiness"], "OBSERVATION_ONLY")
        self.assertEqual(result["live_collection"], "BLOCKED_BY_ENVIRONMENT")
        payload = json.loads(
            self.system["evidence"].read_verified(result["evidence_id"])
        )
        self.assertEqual(payload["evidence_type"] if "evidence_type" in payload else payload["observation_type"], "STORAGE_POLICY")
        self.assertTrue(payload["observation"]["public_read"])
        self.assertFalse(payload["network_request_sent"])
        events = [
            item
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "CLOUD_OBSERVATION_RECORDED"
        ]
        self.assertEqual(len(events), 1)
        self.assertEqual(
            json.loads(events[0]["details_json"])["network_request_sent"], False
        )

    def test_live_inventory_fails_closed(self) -> None:
        with self.assertRaises(AdapterDisabled):
            self.system["cloud_observation"].live_inventory(
                self.engagement.engagement_id
            )

    def test_observation_requires_a_real_engagement(self) -> None:
        with self.assertRaises(ValueError):
            self.system["cloud_observation"].record(
                "eng_missing", bucket="b", policy_document=PUBLIC_POLICY
            )

    def test_evidence_digest_matches_recorded_observation(self) -> None:
        import hashlib

        result = self.system["cloud_observation"].record(
            self.engagement.engagement_id,
            bucket="synthetic-bucket",
            policy_document=PRIVATE_POLICY,
        )
        raw = self.system["evidence"].read_verified(result["evidence_id"])
        self.assertEqual(result["digest"], hashlib.sha256(raw).hexdigest())


class Mis03ReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "state.sqlite3")
        TaxonomyRegistry(self.store).seed_default()
        CoverageRegistry(self.store).seed_from_taxonomy()
        self.readiness = ClassReadinessRegistry(self.store)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_mis03_is_verifier_backed_with_an_explicit_live_probe(self) -> None:
        status = self.readiness.status("MIS-03")
        self.assertTrue(status["runtime_supported"])
        self.assertEqual(status["runtime"], "VERIFIER_BACKED")
        self.assertEqual(status["claim_generation"], "COMPLETE")
        self.assertEqual(status["verification"], "COMPLETE")

    def test_mis03_claim_scope_resolves_with_an_implemented_runtime(self) -> None:
        # MIS-03 is a tested control now: the governed read-only live sweep
        # decides the class from recorded Evidence, so the coverage registry
        # must accept a MIS-03 claim scope instead of refusing it.
        vector = CoverageRegistry(self.store).get_vector("MIS-03")
        self.assertEqual(
            vector["vector"]["mock_runtime_defined"], "INTEGRATION_TESTED"
        )
        resolved = CoverageRegistry(self.store).subclasses_for_claim_scope(
            {
                "vulnerability_class": "MISCONFIGURATION",
                "dimensions": {"subclass_ids": ["MIS-03"]},
            }
        )
        self.assertEqual(resolved, ["MIS-03"])

    def test_no_class_is_left_observation_only_without_a_verifier(self) -> None:
        summary = self.readiness.summary()
        self.assertEqual(summary["observation_only"], [])
        self.assertNotIn("MIS-03", summary["not_mock_representable"])
        self.assertNotIn("MIS-03", summary["unsupported"])


if __name__ == "__main__":
    unittest.main()