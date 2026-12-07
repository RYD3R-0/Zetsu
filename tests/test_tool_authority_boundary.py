"""Adversarial tests for the tool authority boundary (Phase 13).

These target the guarantees the authority claims: live policy freshness,
revocation across processes, principal binding at consumption, kill-switch
enforcement, and canonical argument fingerprinting. A grant is authorization for
one exact operation, not a bearer token and not a durable licence.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.tool_authority import (
    ToolAuthority,
    ToolAuthorityDenied,
    argument_fingerprint,
)
from research_core.tool_catalog import ToolCall, ToolDenied


class ToolAuthorityBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "authority",
            [ScopeRule.from_origin("https://app.example.test", source_reference="authority")],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.catalog = self.system["tool_catalog"]
        self.identity = self.system["identity_authority"]
        self.token = self.identity.issue(
            principal_id="local-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement_id,
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _grant(self, **arguments) -> str:
        return self.catalog.issue_grant(
            identity_token=self.token,
            engagement_id=self.engagement_id,
            tool_name="coverage_lookup",
            arguments=arguments,
        )

    _UNSET = object()

    def _call(self, grant_id: str, *, token=_UNSET, **arguments):
        return self.catalog.call(
            ToolCall(
                engagement_id=self.engagement_id,
                tool_name="coverage_lookup",
                purpose="authority boundary test",
                authorization_reference="test",
                grant_id=grant_id,
                identity_token=(
                    self.token if token is ToolAuthorityBoundaryTests._UNSET else token
                ),
                arguments=arguments,
            )
        )

    def _denial_reasons(self) -> list[str]:
        return [
            str(item["details_json"])
            for item in self.store.list_events(self.engagement_id)
            if item["event_type"] == "TOOL_GRANT_DENIED"
        ]

    # --- principal binding ---------------------------------------------------

    def test_holding_the_grant_id_is_not_authority(self) -> None:
        grant = self._grant(subclass_id="INJ-04")
        with self.assertRaises(ToolDenied):
            self._call(grant, token=None, subclass_id="INJ-04")
        self.assertTrue(
            any("consuming_identity_required" in item for item in self._denial_reasons())
        )

    def test_another_principal_cannot_consume_the_grant(self) -> None:
        grant = self._grant(subclass_id="INJ-04")
        other_token = self.identity.issue(
            principal_id="another-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement_id,
        )
        with self.assertRaises(ToolDenied):
            self._call(grant, token=other_token, subclass_id="INJ-04")
        self.assertTrue(
            any("consuming_principal_mismatch" in item for item in self._denial_reasons())
        )
        # The legitimate principal can still use it afterwards.
        result = self._call(grant, subclass_id="INJ-04")
        self.assertEqual(result.status, "COMPLETED")

    # --- live state recheck --------------------------------------------------

    def test_kill_switch_after_issue_blocks_consumption(self) -> None:
        grant = self._grant(subclass_id="INJ-04")
        self.store.set_global_kill_switch(
            True, reason="authority boundary test"
        )
        with self.assertRaises(ToolDenied):
            self._call(grant, subclass_id="INJ-04")
        self.assertTrue(
            any("global_kill_switch_active" in item for item in self._denial_reasons())
        )

    def test_policy_version_change_after_issue_blocks_consumption(self) -> None:
        grant = self._grant(subclass_id="INJ-04")
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE engagements SET policy_version = policy_version + 1 "
                "WHERE engagement_id = ?",
                (self.engagement_id,),
            )
        with self.assertRaises(ToolDenied):
            self._call(grant, subclass_id="INJ-04")
        self.assertTrue(
            any("policy_version_changed" in item for item in self._denial_reasons())
        )

    # --- revocation ----------------------------------------------------------

    def test_revoke_all_invalidates_persisted_grants(self) -> None:
        grant = self._grant(subclass_id="INJ-04")
        authority = self.system["tool_authority"]
        revoked = authority.revoke_all(reason="test revoke")
        self.assertGreaterEqual(int(revoked), 1)
        # A fresh authority instance has no in-memory state, so this proves the
        # persisted grant was invalidated rather than merely forgotten.
        fresh = ToolAuthority(self.store, self.identity)
        with self.assertRaises(ToolAuthorityDenied):
            fresh.consume(
                grant,
                engagement_id=self.engagement_id,
                tool_name="coverage_lookup",
                arguments={"subclass_id": "INJ-04"},
                required_permissions=("research:read",),
                identity_token=self.token,
            )

    # --- argument canonicalization -------------------------------------------

    def test_non_json_argument_types_are_rejected_not_coerced(self) -> None:
        with self.assertRaises(ToolAuthorityDenied):
            argument_fingerprint({"value": {1, 2, 3}})
        with self.assertRaises(ToolAuthorityDenied):
            argument_fingerprint({"value": b"bytes"})
        with self.assertRaises(ToolAuthorityDenied):
            argument_fingerprint({1: "non-string key"})

    def test_nan_and_infinity_are_rejected(self) -> None:
        with self.assertRaises(ToolAuthorityDenied):
            argument_fingerprint({"value": float("nan")})
        with self.assertRaises(ToolAuthorityDenied):
            argument_fingerprint({"value": float("inf")})

    def test_fingerprint_is_order_independent_and_value_sensitive(self) -> None:
        self.assertEqual(
            argument_fingerprint({"a": "1", "b": "2"}),
            argument_fingerprint({"b": "2", "a": "1"}),
        )
        self.assertNotEqual(
            argument_fingerprint({"a": 1}), argument_fingerprint({"a": "1"})
        )

    # --- persistence across processes ---------------------------------------

    # --- scope separation ----------------------------------------------------

    def test_local_inspection_survives_pause_but_execution_does_not(self) -> None:
        from research_core.tool_authority import AuthorityScope

        authority = self.system["tool_authority"]
        inspection = authority.issue(
            self.token,
            engagement_id=self.engagement_id,
            tool_name="coverage_lookup",
            arguments={"subclass_id": "INJ-04"},
            required_permissions=("research:read",),
            scope=AuthorityScope.LOCAL_INSPECTION,
        )
        execution = authority.issue(
            self.token,
            engagement_id=self.engagement_id,
            tool_name="coverage_lookup",
            arguments={"subclass_id": "INJ-04"},
            required_permissions=("research:read",),
            scope=AuthorityScope.EXECUTION,
        )
        self.store.pause_engagement(
            self.engagement_id, reason="researcher pause for scope test"
        )
        # Inspection of learned state remains possible while paused.
        authority.consume(
            inspection.grant_id,
            engagement_id=self.engagement_id,
            tool_name="coverage_lookup",
            arguments={"subclass_id": "INJ-04"},
            required_permissions=("research:read",),
            identity_token=self.token,
        )
        # Execution authority does not.
        with self.assertRaises(ToolAuthorityDenied):
            authority.consume(
                execution.grant_id,
                engagement_id=self.engagement_id,
                tool_name="coverage_lookup",
                arguments={"subclass_id": "INJ-04"},
                required_permissions=("research:read",),
                identity_token=self.token,
            )

    def test_execution_grant_requires_active_engagement(self) -> None:
        from research_core.tool_authority import AuthorityScope

        self.store.pause_engagement(
            self.engagement_id, reason="paused before execution grant"
        )
        with self.assertRaises(ToolAuthorityDenied):
            self.system["tool_authority"].issue(
                self.token,
                engagement_id=self.engagement_id,
                tool_name="coverage_lookup",
                arguments={"subclass_id": "INJ-04"},
                required_permissions=("research:read",),
                scope=AuthorityScope.EXECUTION,
            )

    def test_caller_cannot_downgrade_scope_through_the_catalog(self) -> None:
        # The catalog derives scope from the contract; the CLI has no scope flag.
        grant = self._grant(subclass_id="INJ-04")
        record = self.store.get_tool_grant(grant)
        self.assertEqual(record["scope"], "LOCAL_INSPECTION")

    def test_nested_unsupported_argument_types_are_rejected(self) -> None:
        with self.assertRaises(ToolAuthorityDenied):
            argument_fingerprint({"outer": {"inner": {1, 2}}})
        with self.assertRaises(ToolAuthorityDenied):
            argument_fingerprint({"outer": [1, b"bytes"]})
        with self.assertRaises(ToolAuthorityDenied):
            argument_fingerprint({"outer": {"nested": float("inf")}})

    def test_nested_json_values_are_accepted_and_fingerprinted(self) -> None:
        left = argument_fingerprint(
            {"outer": {"b": [1, 2, {"c": True}], "a": None}}
        )
        right = argument_fingerprint(
            {"outer": {"a": None, "b": [1, 2, {"c": True}]}}
        )
        self.assertEqual(left, right)

    def test_grant_survives_a_new_authority_instance(self) -> None:
        grant = self._grant(subclass_id="INJ-04")
        fresh = ToolAuthority(self.store, self.identity)
        consumed = fresh.consume(
            grant,
            engagement_id=self.engagement_id,
            tool_name="coverage_lookup",
            arguments={"subclass_id": "INJ-04"},
            required_permissions=("research:read",),
            identity_token=self.token,
        )
        self.assertEqual(consumed.grant_id, grant)
        # And it is single-use across instances.
        with self.assertRaises(ToolAuthorityDenied):
            fresh.consume(
                grant,
                engagement_id=self.engagement_id,
                tool_name="coverage_lookup",
                arguments={"subclass_id": "INJ-04"},
                required_permissions=("research:read",),
                identity_token=self.token,
            )


if __name__ == "__main__":
    unittest.main()
