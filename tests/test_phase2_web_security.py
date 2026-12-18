"""Phase 2 authentication, session, REST, GraphQL, and sensitive-data tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path

from research_core.auth_mock import SYNTHETIC_ACCOUNTS, SyntheticAuthDomain
from research_core.claim_integrity import (
    authentication_claim_scope,
    business_logic_claim_scope,
    graphql_claim_scope,
    rest_api_claim_scope,
)
from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.entities import ReconDepth
from research_core.execution import ExecutionEngine, MockBusinessLogicRuntime
from research_core.factory import build_mock_system
from research_core.rest_graphql_mock import (
    MockAuthenticationRuntime,
    MockGraphQLRuntime,
    MockRestApiRuntime,
)
from research_core.store import Store
from research_core.verification_writer import (
    TEST_FIXTURE,
    verification_writer,
)


class Phase2WebSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase2-web-security",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase2 fixture"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 2 Program",
            platform="local-fixture",
            source_reference="phase2 fixture",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.auth = self.system["auth"]
        self.auth.seed_engagement(self.engagement.engagement_id)
        self.stateful = self.system["stateful"]
        self.stateful.seed_engagement(self.engagement.engagement_id)
        self.session_a = self.store.create_account_session(
            self.engagement.engagement_id,
            label="account-a",
            role="USER",
            tenant="tenant-a",
        )
        self.session_b = self.store.create_account_session(
            self.engagement.engagement_id,
            label="account-b",
            role="USER",
            tenant="tenant-b",
        )
        self.session_admin = self.store.create_account_session(
            self.engagement.engagement_id,
            label="account-admin",
            role="ADMIN",
            tenant="tenant-a",
        )
        self.session_mfa = self.store.create_account_session(
            self.engagement.engagement_id,
            label="account-mfa",
            role="USER",
            tenant="tenant-a",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _intent(
        self,
        path: str,
        *,
        method: str = "GET",
        account: str = "account-a",
        session: dict | None = None,
        operation_class: OperationClass = OperationClass.READ_ONLY,
        variation: str = "baseline",
        headers: tuple[tuple[str, str], ...] = (),
        protocol: str = "",
        idempotency_key: str | None = None,
    ) -> OperationIntent:
        return OperationIntent(
            self.engagement.engagement_id,
            method,
            f"https://app.example.test{path}",
            operation_class,
            f"Phase 2 fixture {method} {path}",
            account_context=account,
            variation=variation,
            session_id=str((session or self.session_a)["session_id"]),
            idempotency_key=idempotency_key,
            request_headers=headers,
            protocol=protocol,
        )

    def _execute(self, intent: OperationIntent, runtime_key: str, *, engine=None):
        return (engine or self.system["execution"]).execute(
            intent, runtime_key=runtime_key
        )

    def _execute_approved(
        self, intent: OperationIntent, runtime_key: str, *, engine=None
    ):
        engine = engine or self.system["execution"]
        pending = engine.execute(intent, runtime_key=runtime_key)
        self.assertEqual(pending.status.value, "AWAITING_APPROVAL")
        from research_core.authority import operation_fingerprint

        fingerprint = operation_fingerprint(intent)
        approval = [
            item
            for item in self.store.list_approvals(self.engagement.engagement_id)
            if item["operation_fingerprint"] == fingerprint
            and item["state"] == "PENDING"
        ][-1]
        self.store.decide_approval(
            str(approval["approval_id"]),
            approved=True,
            approver="phase2-researcher",
        )
        return engine.execute(
            intent,
            approval_id=str(approval["approval_id"]),
            runtime_key=runtime_key,
        )

    def _login_token(self, label: str, *, secure: bool = True) -> str:
        fixture = SYNTHETIC_ACCOUNTS[label]
        result = self.auth.login(
            self.engagement.engagement_id,
            label=label,
            credential=str(fixture["password"]),
            mfa_code=str(fixture["mfa_code"]) if fixture["mfa_enabled"] else None,
            secure=secure,
        )
        self.assertTrue(result["body"]["authenticated"], result)
        self.assertIsNotNone(result["session_token"])
        return str(result["session_token"])

    def _evidence_body(self, result) -> dict:
        self.assertIsNotNone(result.evidence_id)
        payload = json.loads(
            self.system["evidence"].read_verified(str(result.evidence_id))
        )
        return json.loads(payload["response"]["body"])

    def _prepare_feature(self, name: str):
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == name
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        return feature, investigation

    def _hypothesis(self, feature, scope, title="Phase 2 claim"):
        investigations = [
            item
            for item in self.system["hunting"].list_feature_investigations(
                self.engagement.engagement_id
            )
            if str(item["feature_id"]) == str(feature["feature_id"])
        ]
        if not investigations:
            investigations = [
                self.system["hunting"].start_feature_investigation(
                    self.engagement.engagement_id,
                    feature_id=str(feature["feature_id"]),
                    feature_model={"roles": ["account-a", "account-b"]},
                )
            ]
        return self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigations[0]["investigation_id"]),
            title=title,
            claim=f"Structured claim for {title}.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Phase 2 web-security fixture.",
            claim_scope=scope,
        )

    def _attempt(self, hypothesis):
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
        )
        return attempt, plan

    def _positive_conclusion(self, hypothesis, attempt, evidence_ids):
        scope = json.loads(str(hypothesis["claim_scope_json"]))
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="SUPPORTED",
            evidence_ids=evidence_ids,
            rationale="Phase 2 positive fixture.",
        )
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            test_attempt_id=str(attempt["test_attempt_id"]),
            title="Phase 2 positive finding",
            vulnerability_class=str(scope.get("vulnerability_class")),
            impact="Phase 2 synthetic boundary failure.",
        )
        with verification_writer(TEST_FIXTURE):
                    self.store.create_verification(
                str(finding["finding_id"]),
                outcome="VERIFIED",
                rationale="Deterministic phase 2 fixture verification.",
                evidence_ids=evidence_ids,
            )
        verification = self.system["conclusion_verifier"].verify(
            str(hypothesis["hypothesis_id"])
        )
        self.assertEqual(verification["outcome"], "VERIFIED_POSITIVE")
        conclusion = self.system["hypothesis"].evaluate_conclusion(
            str(hypothesis["hypothesis_id"])
        )
        self.assertEqual(conclusion["conclusion"], "CONFIRMED")
        return finding

    def _secure_engine(self, runtime) -> ExecutionEngine:
        return ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            runtime,
            runtimes={runtime.__class__.__name__: runtime},
        )

    def test_login_enumeration_and_mfa_boundaries(self) -> None:
        unknown_secure = self.auth.login(
            self.engagement.engagement_id,
            label="missing-account",
            credential="wrong",
            secure=True,
        )
        wrong_secure = self.auth.login(
            self.engagement.engagement_id,
            label="account-a",
            credential="wrong",
            secure=True,
        )
        self.assertEqual(unknown_secure["body"]["error_code"], "INVALID_CREDENTIALS")
        self.assertEqual(wrong_secure["body"]["error_code"], "INVALID_CREDENTIALS")
        self.assertNotIn("account_exists", unknown_secure["body"])
        unknown_vulnerable = self.auth.login(
            self.engagement.engagement_id,
            label="missing-account",
            credential="wrong",
            secure=False,
        )
        wrong_vulnerable = self.auth.login(
            self.engagement.engagement_id,
            label="account-a",
            credential="wrong",
            secure=False,
        )
        self.assertEqual(unknown_vulnerable["body"]["error_code"], "UNKNOWN_ACCOUNT")
        self.assertEqual(wrong_vulnerable["body"]["error_code"], "INVALID_PASSWORD")
        self.assertFalse(unknown_vulnerable["body"]["account_exists"])
        self.assertTrue(wrong_vulnerable["body"]["account_exists"])

        secure_mfa = self.auth.login(
            self.engagement.engagement_id,
            label="account-mfa",
            credential=SYNTHETIC_ACCOUNTS["account-mfa"]["password"],
            secure=True,
        )
        self.assertFalse(secure_mfa["body"]["authenticated"])
        self.assertEqual(secure_mfa["body"]["auth_stage"], "MFA_REQUIRED")
        self.assertIsNone(secure_mfa["session_token"])
        vulnerable_mfa = self.auth.login(
            self.engagement.engagement_id,
            label="account-mfa",
            credential=SYNTHETIC_ACCOUNTS["account-mfa"]["password"],
            secure=False,
        )
        self.assertTrue(vulnerable_mfa["body"]["authenticated"])
        self.assertTrue(vulnerable_mfa["body"]["mfa_bypassed"])
        self.assertEqual(vulnerable_mfa["body"]["auth_level"], "PRIMARY")
        full = self.auth.login(
            self.engagement.engagement_id,
            label="account-mfa",
            credential=SYNTHETIC_ACCOUNTS["account-mfa"]["password"],
            mfa_code=SYNTHETIC_ACCOUNTS["account-mfa"]["mfa_code"],
            secure=True,
        )
        self.assertTrue(full["body"]["authenticated"])
        self.assertEqual(full["body"]["auth_level"], "MFA")

    def test_password_reset_token_binding_expiry_and_reuse(self) -> None:
        request = self.auth.request_password_reset(
            self.engagement.engagement_id, label="account-a", secure=True
        )
        token = str(request["token"])
        valid = self.auth.validate_reset_token(
            self.engagement.engagement_id,
            label="account-a",
            token=token,
            secure=True,
        )
        self.assertTrue(valid["body"]["token_valid"])
        wrong_account = self.auth.validate_reset_token(
            self.engagement.engagement_id,
            label="account-b",
            token=token,
            secure=True,
        )
        self.assertFalse(wrong_account["body"]["token_valid"])
        reset = self.auth.reset_password(
            self.engagement.engagement_id,
            label="account-a",
            token=token,
            new_password="Synthetic-Reset-A!",
            secure=True,
        )
        self.assertTrue(reset["body"]["password_reset"])
        reused = self.auth.reset_password(
            self.engagement.engagement_id,
            label="account-a",
            token=token,
            new_password="Synthetic-Reset-B!",
            secure=True,
        )
        self.assertFalse(reused["body"]["password_reset"])
        self.assertTrue(reused["body"]["token_reused"])

        vulnerable = self.auth.request_password_reset(
            self.engagement.engagement_id, label="account-a", secure=False
        )
        vulnerable_token = str(vulnerable["token"])
        first = self.auth.reset_password(
            self.engagement.engagement_id,
            label="account-a",
            token=vulnerable_token,
            new_password="Synthetic-Vulnerable-1!",
            secure=False,
        )
        second = self.auth.reset_password(
            self.engagement.engagement_id,
            label="account-a",
            token=vulnerable_token,
            new_password="Synthetic-Vulnerable-2!",
            secure=False,
        )
        self.assertTrue(first["body"]["password_reset"])
        self.assertTrue(second["body"]["password_reset"])
        self.assertTrue(second["body"]["token_reused"])

        expired = self.auth.request_password_reset(
            self.engagement.engagement_id, label="account-a", secure=True
        )
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE synthetic_reset_tokens SET expires_at = ? "
                "WHERE engagement_id = ? AND token_hash IS NOT NULL",
                ("2000-01-01T00:00:00+00:00", self.engagement.engagement_id),
            )
        expired_validation = self.auth.validate_reset_token(
            self.engagement.engagement_id,
            label="account-a",
            token=str(expired["token"]),
            secure=True,
        )
        self.assertFalse(expired_validation["body"]["token_valid"])
        self.assertTrue(expired_validation["body"]["token_expired"])

    def test_session_rotation_fixation_logout_expiry_and_concurrency(self) -> None:
        secure_pre = self.auth.create_pre_auth_session(
            self.engagement.engagement_id, label="account-a"
        )
        secure_login = self.auth.login(
            self.engagement.engagement_id,
            label="account-a",
            credential=SYNTHETIC_ACCOUNTS["account-a"]["password"],
            secure=True,
            pre_auth_session_token=str(secure_pre["session_token"]),
        )
        self.assertTrue(secure_login["body"]["session_rotated"])
        self.assertFalse(
            self.auth.resolve_session(str(secure_pre["session_token"]))["valid"]
        )
        self.assertTrue(
            self.auth.resolve_session(str(secure_login["session_token"]))["valid"]
        )
        vulnerable_pre = self.auth.create_pre_auth_session(
            self.engagement.engagement_id, label="account-b"
        )
        vulnerable_login = self.auth.login(
            self.engagement.engagement_id,
            label="account-b",
            credential=SYNTHETIC_ACCOUNTS["account-b"]["password"],
            secure=False,
            pre_auth_session_token=str(vulnerable_pre["session_token"]),
        )
        self.assertFalse(vulnerable_login["body"]["session_rotated"])
        self.assertEqual(
            vulnerable_login["session_token"], vulnerable_pre["session_token"]
        )
        self.assertTrue(
            self.auth.resolve_session(str(vulnerable_login["session_token"]))["valid"]
        )

        token = self._login_token("account-a")
        logout = self.auth.logout(self.engagement.engagement_id, token, secure=True)
        self.assertFalse(logout["body"]["session_valid"])
        self.assertFalse(self.auth.resolve_session(token)["valid"])
        vulnerable_token = self._login_token("account-b", secure=False)
        vulnerable_logout = self.auth.logout(
            self.engagement.engagement_id, vulnerable_token, secure=False
        )
        self.assertTrue(vulnerable_logout["body"]["session_valid"])
        self.assertTrue(self.auth.resolve_session(vulnerable_token)["valid"])

        expiring = self._login_token("account-a")
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE synthetic_auth_sessions SET expires_at = ? "
                "WHERE engagement_id = ? AND state = 'ACTIVE'",
                ("2000-01-01T00:00:00+00:00", self.engagement.engagement_id),
            )
        self.assertFalse(self.auth.resolve_session(expiring)["valid"])
        first = self._login_token("account-a")
        second = self._login_token("account-a")
        self.assertNotEqual(
            self.auth.resolve_session(first)["session_ref"],
            self.auth.resolve_session(second)["session_ref"],
        )

    def test_authentication_claim_and_coverage(self) -> None:
        feature, _ = self._prepare_feature("Authentication and sessions")
        scope = authentication_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/auth/login",
            method="POST",
            mechanism="mfa_bypass",
            account_identity="account-mfa",
            principal_context="account-mfa",
            owner_tenant="tenant-a",
            principal_tenant="tenant-a",
            operation_class="STATE_CHANGING",
            subclass_ids=["AUTH-04"],
        )
        hypothesis = self._hypothesis(feature, scope, "MFA bypass claim")
        attempt, plan = self._attempt(hypothesis)
        coverage = json.loads(str(plan["coverage_json"]))
        self.assertEqual(coverage["auth_mechanism"], "mfa_bypass")
        self.assertEqual(coverage["subclass_ids"], ["AUTH-04"])
        self.assertIn("mfa", plan["evidence_requirements"].lower())
        headers = (
            ("X-Mock-Auth-Mechanism", "mfa_bypass"),
            ("X-Mock-Auth-Label", "account-mfa"),
            (
                "X-Mock-Auth-Credential",
                SYNTHETIC_ACCOUNTS["account-mfa"]["password"],
            ),
            ("X-Mock-Auth-Mfa-Code", "135790"),
        )
        baseline = self._execute_approved(
            self._intent(
                "/auth/login",
                method="POST",
                account="account-mfa",
                session=self.session_mfa,
                operation_class=OperationClass.STATE_CHANGING,
                headers=headers,
            ),
            "authentication",
        )
        alternate = self._execute_approved(
            self._intent(
                "/auth/login",
                method="POST",
                account="account-mfa",
                session=self.session_mfa,
                operation_class=OperationClass.STATE_CHANGING,
                variation="alternate-account",
                headers=tuple(
                    pair for pair in headers if pair[0] != "X-Mock-Auth-Mfa-Code"
                ),
            ),
            "authentication",
        )
        self._positive_conclusion(
            hypothesis,
            attempt,
            [str(baseline.evidence_id), str(alternate.evidence_id)],
        )
        result = self.system["coverage_evidence"].record_conclusion(
            str(hypothesis["hypothesis_id"]),
            actor="phase2-researcher",
            integration_tested=False,
        )
        self.assertTrue(result["recorded"])
        self.assertEqual(
            self.system["coverage"].get_vector("AUTH-04")["vector"][
                "positive_verification_supported"
            ],
            "MOCK_TESTED",
        )
        self.assertTrue(
            self.system["coverage"].evidence_links(
                "AUTH-04", engagement_id=self.engagement.engagement_id
            )
        )

    def test_rest_processing_job_result_authorization(self) -> None:
        upload = self.stateful.upload_file(
            self._intent(
                "/api/files",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                headers=(
                    ("X-Mock-Filename", "job.pdf"),
                    ("X-Mock-Content-Type", "application/pdf"),
                    ("X-Mock-Signature", "PDF"),
                    ("X-Mock-Size", "1024"),
                ),
            ),
            secure=True,
        )
        file_id = str(upload["file_id"])
        processed = self.stateful.process_file(
            self._intent(
                f"/api/files/{file_id}/process",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                headers=(("X-Mock-Processor", "metadata"),),
            ),
            secure=True,
        )
        job_id = str(processed["job_id"])
        token_a = self._login_token("account-a")
        token_b = self._login_token("account-b")
        owner = self._execute(
            self._intent(
                f"/api/rest/jobs/{job_id}",
                headers=(("X-Mock-Auth-Session", token_a),),
            ),
            "rest_api",
        )
        owner_body = self._evidence_body(owner)
        self.assertTrue(owner_body["authorized"])
        self.assertEqual(owner_body["data"]["job_id"], job_id)
        cross = self._execute(
            self._intent(
                f"/api/rest/jobs/{job_id}",
                account="account-b",
                session=self.session_b,
                variation="alternate-account",
                headers=(("X-Mock-Auth-Session", token_b),),
            ),
            "rest_api",
        )
        cross_body = self._evidence_body(cross)
        self.assertFalse(cross_body["authorized"])
        self.assertTrue(cross_body["cross_user_access"])
        self.assertTrue(cross_body["data_exposed"])
        secure_runtime = MockRestApiRuntime(
            self.auth, self.stateful, secure=True
        )
        secure_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            secure_runtime,
            runtimes={"rest_api": secure_runtime},
        )
        denied = secure_engine.execute(
            self._intent(
                f"/api/rest/jobs/{job_id}",
                account="account-b",
                session=self.session_b,
                headers=(("X-Mock-Auth-Session", token_b),),
            ),
            runtime_key="rest_api",
        )
        denied_body = self._evidence_body(denied)
        self.assertFalse(denied_body["authorized"])
        self.assertFalse(denied_body["data_exposed"])

    def test_upload_quota_duplicate_and_overwrite_behavior(self) -> None:
        def upload(name, *, overwrite=False, secure=True):
            headers = [
                ("X-Mock-Filename", name),
                ("X-Mock-Content-Type", "application/pdf"),
                ("X-Mock-Signature", "PDF"),
                ("X-Mock-Size", "1024"),
            ]
            if overwrite:
                headers.append(("X-Mock-Overwrite", "1"))
            return self.stateful.upload_file(
                self._intent(
                    "/api/files",
                    method="POST",
                    operation_class=OperationClass.STATE_CHANGING,
                    headers=tuple(headers),
                ),
                secure=secure,
            )

        first = upload("duplicate.pdf")
        self.assertTrue(first["upload_authorized"])
        duplicate = upload("duplicate.pdf")
        self.assertFalse(duplicate["upload_authorized"])
        self.assertIn("DUPLICATE_FILENAME", duplicate["validation_reasons"])
        overwritten = upload("duplicate.pdf", overwrite=True)
        self.assertTrue(overwritten["upload_authorized"])
        self.assertTrue(overwritten["overwrite_applied"])
        old = self.stateful.get_file(
            self.engagement.engagement_id, str(first["file_id"])
        )
        self.assertEqual(old["state"], "SUPERSEDED")
        vulnerable_duplicate = upload(
            "duplicate.pdf", secure=False
        )
        self.assertTrue(vulnerable_duplicate["upload_authorized"])
        self.assertTrue(vulnerable_duplicate["duplicate_filename"])

        for index in range(6):
            response = upload(f"quota-{index}.pdf")
            self.assertTrue(response["upload_authorized"], response)
        quota = upload("quota-overflow.pdf")
        self.assertFalse(quota["upload_authorized"])
        self.assertIn("UPLOAD_QUOTA_EXCEEDED", quota["validation_reasons"])

    def test_bl05_replay_claim_and_coverage(self) -> None:
        feature, _ = self._prepare_feature("Checkout workflow")
        scope = business_logic_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/cart",
            method="POST",
            workflow_name="checkout",
            transition_name="add-item-replay",
            owner_context="account-a",
            principal_context="account-a",
            owner_tenant="tenant-a",
            principal_tenant="tenant-a",
            stateful=True,
            mechanism="replay",
            operation_class="STATE_CHANGING",
            initial_state="open",
            expected_baseline_state="open",
            expected_insecure_state="open",
            subclass_ids=["BL-05"],
        )
        hypothesis = self._hypothesis(feature, scope, "BL-05 replay claim")
        attempt, _ = self._attempt(hypothesis)
        runtime = MockBusinessLogicRuntime(
            state=self.stateful, secure=False, enforce_idempotency=False
        )
        engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            runtime,
            runtimes={"business_logic": runtime},
        )
        headers = (
            ("X-Mock-Action", "add-item"),
            ("X-Mock-Sku", "widget"),
            ("X-Mock-Quantity", "1"),
            ("X-Mock-Resource-Owner", "account-a"),
            ("X-Mock-Idempotency-Key", "phase2-replay-key"),
        )
        baseline = self._execute_approved(
            self._intent(
                "/api/cart",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                headers=headers,
            ),
            "business_logic",
            engine=engine,
        )
        alternate = self._execute_approved(
            self._intent(
                "/api/cart",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                variation="alternate-account",
                headers=headers,
            ),
            "business_logic",
            engine=engine,
        )
        self._positive_conclusion(
            hypothesis,
            attempt,
            [str(baseline.evidence_id), str(alternate.evidence_id)],
        )
        self.assertTrue(
            self.system["coverage_evidence"].record_conclusion(
                str(hypothesis["hypothesis_id"]),
                actor="phase2-researcher",
                integration_tested=False,
            )["recorded"]
        )
        self.assertEqual(
            self.system["coverage"].get_vector("BL-05")["vector"][
                "positive_verification_supported"
            ],
            "MOCK_TESTED",
        )

    def test_bl03_stale_version_claim_and_coverage(self) -> None:
        feature, _ = self._prepare_feature("Checkout workflow")
        scope = business_logic_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/cart",
            method="POST",
            workflow_name="checkout",
            transition_name="add-item-stale-version",
            owner_context="account-a",
            principal_context="account-a",
            owner_tenant="tenant-a",
            principal_tenant="tenant-a",
            stateful=True,
            mechanism="stale_version",
            operation_class="STATE_CHANGING",
            initial_state="open",
            expected_baseline_state="open",
            expected_insecure_state="open",
            subclass_ids=["BL-03"],
        )
        hypothesis = self._hypothesis(feature, scope, "BL-03 stale claim")
        attempt, _ = self._attempt(hypothesis)
        runtime = MockBusinessLogicRuntime(
            state=self.stateful, secure=False, enforce_expected_version=False
        )
        engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            runtime,
            runtimes={"business_logic": runtime},
        )
        headers = (
            ("X-Mock-Action", "add-item"),
            ("X-Mock-Sku", "widget"),
            ("X-Mock-Quantity", "1"),
            ("X-Mock-Resource-Owner", "account-a"),
            ("X-Mock-Expected-Version", "1"),
        )
        baseline = self._execute_approved(
            self._intent(
                "/api/cart",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                headers=headers,
            ),
            "business_logic",
            engine=engine,
        )
        alternate = self._execute_approved(
            self._intent(
                "/api/cart",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                variation="alternate-account",
                headers=headers,
            ),
            "business_logic",
            engine=engine,
        )
        self._positive_conclusion(
            hypothesis,
            attempt,
            [str(baseline.evidence_id), str(alternate.evidence_id)],
        )
        self.assertTrue(
            self.system["coverage_evidence"].record_conclusion(
                str(hypothesis["hypothesis_id"]),
                actor="phase2-researcher",
                integration_tested=False,
            )["recorded"]
        )
        self.assertEqual(
            self.system["coverage"].get_vector("BL-03")["vector"][
                "positive_verification_supported"
            ],
            "MOCK_TESTED",
        )

    def test_login_enumeration_claim_and_coverage(self) -> None:
        feature, _ = self._prepare_feature("Authentication and sessions")
        scope = authentication_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/auth/login",
            method="POST",
            mechanism="login_enumeration",
            account_identity="account-a",
            principal_context="missing-account",
            owner_tenant="tenant-a",
            principal_tenant="tenant-a",
            operation_class="STATE_CHANGING",
            subclass_ids=["AUTH-01"],
        )
        hypothesis = self._hypothesis(feature, scope, "Login enumeration claim")
        attempt, _ = self._attempt(hypothesis)
        baseline = self._execute_approved(
            self._intent(
                "/auth/login",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                headers=(
                    ("X-Mock-Auth-Mechanism", "login_enumeration"),
                    ("X-Mock-Auth-Label", "account-a"),
                    ("X-Mock-Auth-Credential", "wrong-synthetic-password"),
                ),
            ),
            "authentication",
        )
        alternate = self._execute_approved(
            self._intent(
                "/auth/login",
                method="POST",
                account="missing-account",
                operation_class=OperationClass.STATE_CHANGING,
                variation="alternate-account",
                headers=(
                    ("X-Mock-Auth-Mechanism", "login_enumeration"),
                    ("X-Mock-Auth-Label", "missing-account"),
                    ("X-Mock-Auth-Credential", "wrong-synthetic-password"),
                ),
            ),
            "authentication",
        )
        self._positive_conclusion(
            hypothesis,
            attempt,
            [str(baseline.evidence_id), str(alternate.evidence_id)],
        )
        self.assertTrue(
            self.system["coverage_evidence"].record_conclusion(
                str(hypothesis["hypothesis_id"]),
                actor="phase2-researcher",
                integration_tested=False,
            )["recorded"]
        )
        self.assertEqual(
            self.system["coverage"].get_vector("AUTH-01")["vector"][
                "positive_verification_supported"
            ],
            "MOCK_TESTED",
        )

    def test_reset_token_reuse_claim_and_coverage(self) -> None:
        feature, _ = self._prepare_feature("Authentication and sessions")
        reset = self.auth.request_password_reset(
            self.engagement.engagement_id, label="account-a", secure=False
        )
        token = str(reset["token"])
        scope = authentication_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/auth/reset",
            method="POST",
            mechanism="reset_token_reuse",
            account_identity="account-a",
            principal_context="account-a",
            owner_tenant="tenant-a",
            principal_tenant="tenant-a",
            operation_class="STATE_CHANGING",
            subclass_ids=["AUTH-03"],
        )
        hypothesis = self._hypothesis(feature, scope, "Reset token reuse claim")
        attempt, _ = self._attempt(hypothesis)
        baseline = self._execute_approved(
            self._intent(
                "/auth/reset",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                headers=(
                    ("X-Mock-Auth-Mechanism", "reset_token_reuse"),
                    ("X-Mock-Auth-Action", "reset"),
                    ("X-Mock-Auth-Label", "account-a"),
                    ("X-Mock-Auth-Session", token),
                    ("X-Mock-Auth-New-Password", "Synthetic-Reuse-1!"),
                ),
            ),
            "authentication",
        )
        alternate = self._execute_approved(
            self._intent(
                "/auth/reset",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                variation="alternate-account",
                headers=(
                    ("X-Mock-Auth-Mechanism", "reset_token_reuse"),
                    ("X-Mock-Auth-Action", "reset"),
                    ("X-Mock-Auth-Label", "account-a"),
                    ("X-Mock-Auth-Session", token),
                    ("X-Mock-Auth-New-Password", "Synthetic-Reuse-2!"),
                ),
            ),
            "authentication",
        )
        self._positive_conclusion(
            hypothesis,
            attempt,
            [str(baseline.evidence_id), str(alternate.evidence_id)],
        )
        self.assertTrue(
            self.system["coverage_evidence"].record_conclusion(
                str(hypothesis["hypothesis_id"]),
                actor="phase2-researcher",
                integration_tested=False,
            )["recorded"]
        )
        self.assertEqual(
            self.system["coverage"].get_vector("AUTH-03")["vector"][
                "positive_verification_supported"
            ],
            "MOCK_TESTED",
        )

    def test_session_invalidation_claim_and_coverage(self) -> None:
        feature, _ = self._prepare_feature("Authentication and sessions")
        secure_token = self._login_token("account-a")
        vulnerable_token = self._login_token("account-a", secure=False)
        scope = authentication_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/auth/session",
            method="POST",
            mechanism="session_invalidation",
            account_identity="account-a",
            principal_context="account-a",
            owner_tenant="tenant-a",
            principal_tenant="tenant-a",
            operation_class="STATE_CHANGING",
            subclass_ids=["AUTH-05"],
        )
        hypothesis = self._hypothesis(feature, scope, "Session invalidation claim")
        attempt, _ = self._attempt(hypothesis)
        secure_auth = MockAuthenticationRuntime(self.auth, secure=True)
        secure_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            secure_auth,
            runtimes={"authentication": secure_auth},
        )
        baseline = self._execute_approved(
            self._intent(
                "/auth/session",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                headers=(
                    ("X-Mock-Auth-Mechanism", "session_invalidation"),
                    ("X-Mock-Auth-Action", "logout"),
                    ("X-Mock-Auth-Session", secure_token),
                ),
            ),
            "authentication",
            engine=secure_engine,
        )
        alternate = self._execute_approved(
            self._intent(
                "/auth/session",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                variation="alternate-account",
                headers=(
                    ("X-Mock-Auth-Mechanism", "session_invalidation"),
                    ("X-Mock-Auth-Action", "logout"),
                    ("X-Mock-Auth-Session", vulnerable_token),
                ),
            ),
            "authentication",
        )
        self._positive_conclusion(
            hypothesis,
            attempt,
            [str(baseline.evidence_id), str(alternate.evidence_id)],
        )
        self.assertTrue(
            self.system["coverage_evidence"].record_conclusion(
                str(hypothesis["hypothesis_id"]),
                actor="phase2-researcher",
                integration_tested=False,
            )["recorded"]
        )
        self.assertEqual(
            self.system["coverage"].get_vector("AUTH-05")["vector"][
                "positive_verification_supported"
            ],
            "MOCK_TESTED",
        )

    def test_rest_bola_claim_and_token_redaction(self) -> None:
        feature, _ = self._prepare_feature("REST tenant administration")
        token_a = self._login_token("account-a")
        token_b = self._login_token("account-b")
        scope = rest_api_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/rest/accounts/{account_id}",
            method="GET",
            mechanism="BOLA",
            object_owner="account-a",
            actor="account-a",
            principal_context="account-b",
            resource_id="account-a",
            subclass_ids=["AZ-01"],
        )
        hypothesis = self._hypothesis(feature, scope, "REST BOLA claim")
        attempt, plan = self._attempt(hypothesis)
        coverage = json.loads(str(plan["coverage_json"]))
        self.assertEqual(coverage["api_surface"], "REST")
        baseline = self._execute(
            self._intent(
                "/api/rest/accounts/account-a",
                headers=(("X-Mock-Auth-Session", token_a),),
            ),
            "rest_api",
        )
        alternate = self._execute(
            self._intent(
                "/api/rest/accounts/account-a",
                account="account-b",
                session=self.session_b,
                variation="alternate-account",
                headers=(("X-Mock-Auth-Session", token_b),),
            ),
            "rest_api",
        )
        self._positive_conclusion(
            hypothesis,
            attempt,
            [str(baseline.evidence_id), str(alternate.evidence_id)],
        )
        payload = json.loads(
            self.system["evidence"].read_verified(str(alternate.evidence_id))
        )
        self.assertTrue(payload["request"]["auth_session_supplied"])
        self.assertNotIn(token_b, json.dumps(payload["request"]))
        result = self.system["coverage_evidence"].record_conclusion(
            str(hypothesis["hypothesis_id"]),
            actor="phase2-researcher",
            integration_tested=False,
        )
        self.assertTrue(result["recorded"])
        self.assertTrue(
            self.system["coverage"].evidence_links(
                "AZ-01", engagement_id=self.engagement.engagement_id
            )
        )

    def test_rest_bfla_and_secure_tenant_boundary(self) -> None:
        feature, _ = self._prepare_feature("REST tenant administration")
        admin_token = self._login_token("account-admin")
        user_token = self._login_token("account-a")
        scope = rest_api_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/rest/admin/users",
            method="GET",
            mechanism="BFLA",
            actor="account-admin",
            principal_context="account-a",
            principal_tenant="tenant-a",
            subclass_ids=["AZ-02"],
        )
        hypothesis = self._hypothesis(feature, scope, "REST BFLA claim")
        attempt, _ = self._attempt(hypothesis)
        baseline = self._execute(
            self._intent(
                "/api/rest/admin/users",
                account="account-admin",
                session=self.session_admin,
                headers=(("X-Mock-Auth-Session", admin_token),),
            ),
            "rest_api",
        )
        alternate = self._execute(
            self._intent(
                "/api/rest/admin/users",
                account="account-a",
                session=self.session_a,
                variation="alternate-account",
                headers=(("X-Mock-Auth-Session", user_token),),
            ),
            "rest_api",
        )
        self._positive_conclusion(
            hypothesis,
            attempt,
            [str(baseline.evidence_id), str(alternate.evidence_id)],
        )
        self.assertTrue(
            self.system["coverage_evidence"].record_conclusion(
                str(hypothesis["hypothesis_id"]),
                actor="phase2-researcher",
                integration_tested=False,
            )["recorded"]
        )
        self.assertEqual(
            self.system["coverage"].get_vector("AZ-02")["vector"][
                "positive_verification_supported"
            ],
            "MOCK_TESTED",
        )

        secure_runtime = MockRestApiRuntime(
            self.auth, self.stateful, secure=True
        )
        secure_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            secure_runtime,
            runtimes={"rest_api": secure_runtime},
        )
        denied = secure_engine.execute(
            self._intent(
                "/api/rest/admin/users",
                account="account-a",
                session=self.session_a,
                headers=(("X-Mock-Auth-Session", user_token),),
            ),
            runtime_key="rest_api",
        )
        self.assertEqual(denied.status.value, "COMPLETED")
        denied_body = self._evidence_body(denied)
        self.assertEqual(denied_body["status"] if "status" in denied_body else 200, 200)
        self.assertFalse(denied_body["function_authorized"])
        self.assertFalse(denied_body["admin_data_exposed"])

    def test_graphql_object_property_and_depth(self) -> None:
        feature, _ = self._prepare_feature("GraphQL profile")
        object_scope = graphql_claim_scope(
            feature_name=str(feature["name"]),
            mechanism="object",
            graphql_operation_type="query",
            root_field="account",
            nested_path="profile.email",
            object_owner="account-a",
            actor="account-a",
            principal_context="account-b",
            subclass_ids=["AZ-01"],
        )
        hypothesis = self._hypothesis(feature, object_scope, "GraphQL object claim")
        attempt, plan = self._attempt(hypothesis)
        coverage = json.loads(str(plan["coverage_json"]))
        self.assertEqual(coverage["api_surface"], "GRAPHQL")
        headers = (
            ("X-Mock-GraphQL-Operation", "query"),
            ("X-Mock-GraphQL-Field", "account"),
            ("X-Mock-GraphQL-Id", "account-a"),
            ("X-Mock-GraphQL-Nested", "profile.email"),
        )
        baseline = self._execute(
            self._intent(
                "/graphql",
                method="POST",
                headers=headers,
                protocol="GRAPHQL_QUERY",
            ),
            "graphql",
        )
        alternate = self._execute(
            self._intent(
                "/graphql",
                method="POST",
                account="account-b",
                session=self.session_b,
                variation="alternate-account",
                headers=headers,
                protocol="GRAPHQL_QUERY",
            ),
            "graphql",
        )
        self._positive_conclusion(
            hypothesis,
            attempt,
            [str(baseline.evidence_id), str(alternate.evidence_id)],
        )
        self.assertTrue(
            self.system["coverage_evidence"].record_conclusion(
                str(hypothesis["hypothesis_id"]),
                actor="phase2-researcher",
                integration_tested=False,
            )["recorded"]
        )

        property_scope = graphql_claim_scope(
            feature_name=str(feature["name"]),
            mechanism="property",
            graphql_operation_type="mutation",
            root_field="updateProfile",
            object_owner="account-a",
            actor="account-a",
            principal_context="account-a",
            principal_tenant="tenant-a",
            property_name="role",
            operation_class="STATE_CHANGING",
            subclass_ids=["AZ-05"],
        )
        property_hypothesis = self._hypothesis(
            feature, property_scope, "GraphQL property claim"
        )
        property_attempt, _ = self._attempt(property_hypothesis)
        baseline_mutation = self._execute_approved(
            self._intent(
                "/graphql",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                headers=(
                    ("X-Mock-GraphQL-Operation", "mutation"),
                    ("X-Mock-GraphQL-Field", "updateProfile"),
                    ("X-Mock-GraphQL-Property", "email"),
                    ("X-Mock-GraphQL-Value", "phase2@example.test"),
                ),
                protocol="GRAPHQL_QUERY",
            ),
            "graphql",
        )
        alternate_mutation = self._execute_approved(
            self._intent(
                "/graphql",
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                variation="alternate-account",
                headers=(
                    ("X-Mock-GraphQL-Operation", "mutation"),
                    ("X-Mock-GraphQL-Field", "updateProfile"),
                    ("X-Mock-GraphQL-Property", "role"),
                    ("X-Mock-GraphQL-Value", "ADMIN"),
                ),
                protocol="GRAPHQL_QUERY",
            ),
            "graphql",
        )
        self._positive_conclusion(
            property_hypothesis,
            property_attempt,
            [str(baseline_mutation.evidence_id), str(alternate_mutation.evidence_id)],
        )
        self.assertTrue(
            self.system["coverage_evidence"].record_conclusion(
                str(property_hypothesis["hypothesis_id"]),
                actor="phase2-researcher",
                integration_tested=False,
            )["recorded"]
        )

        secure_graphql = MockGraphQLRuntime(
            self.auth, self.stateful, secure=True
        )
        secure_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            secure_graphql,
            runtimes={"graphql": secure_graphql},
        )
        limited = secure_engine.execute(
            self._intent(
                "/graphql",
                method="POST",
                headers=(
                    ("X-Mock-GraphQL-Operation", "query"),
                    ("X-Mock-GraphQL-Field", "search"),
                    ("X-Mock-GraphQL-Depth", "10"),
                ),
                protocol="GRAPHQL_QUERY",
            ),
            runtime_key="graphql",
        )
        self.assertEqual(limited.status.value, "COMPLETED")
        limited_body = self._evidence_body(limited)
        self.assertTrue(limited_body["depth_limited"])

    def test_graphql_query_protocol_policy(self) -> None:
        denied = self._execute(
            self._intent(
                "/graphql",
                method="POST",
                headers=(("X-Mock-GraphQL-Operation", "query"),),
            ),
            "graphql",
        )
        self.assertEqual(denied.status.value, "BLOCKED_BY_POLICY")
        allowed = self._execute(
            self._intent(
                "/graphql",
                method="POST",
                headers=(
                    ("X-Mock-GraphQL-Operation", "query"),
                    ("X-Mock-GraphQL-Field", "viewer"),
                ),
                protocol="GRAPHQL_QUERY",
            ),
            "graphql",
        )
        self.assertEqual(allowed.status.value, "COMPLETED")

    def test_sensitive_data_context_redaction_and_isolation(self) -> None:
        token_a = self._login_token("account-a")
        token_b = self._login_token("account-b")
        self._execute(
            self._intent(
                "/api/rest/accounts/account-a",
                headers=(("X-Mock-Auth-Session", token_a),),
            ),
            "rest_api",
        )
        cross = self._execute(
            self._intent(
                "/api/rest/accounts/account-a",
                account="account-b",
                session=self.session_b,
                variation="alternate-account",
                headers=(("X-Mock-Auth-Session", token_b),),
            ),
            "rest_api",
        )
        cross_body = self._evidence_body(cross)
        marker = str(cross_body["sensitive_fields"]["synthetic_api_key"])
        result = self.system["sensitive_data"].analyze_context(
            self.engagement.engagement_id
        )
        self.assertGreaterEqual(result["observations"], 1)
        observations = self.system["sensitive_data"].list_observations(
            self.engagement.engagement_id
        )
        key_observations = [
            item for item in observations if item["category"] == "SYNTHETIC_API_KEY"
        ]
        self.assertTrue(key_observations)
        self.assertTrue(
            any(item["exposure_status"] == "OBSERVED_EXPOSURE" for item in key_observations)
        )
        self.assertNotIn(marker, json.dumps(observations))
        summary = self.system["dashboard"].summary(self.engagement.engagement_id)
        self.assertNotIn(marker, json.dumps(summary["sensitive_data_observations"]))
        other = self.store.create_engagement(
            "phase2-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="other fixture"
                )
            ],
        )
        self.assertEqual(
            self.system["sensitive_data"].list_observations(other.engagement_id),
            [],
        )

    def test_researcher_interface_and_cli_phase2_views(self) -> None:
        self._login_token("account-a")
        summary = self.system["dashboard"].summary(self.engagement.engagement_id)
        self.assertTrue(summary["auth_accounts"])
        self.assertTrue(summary["auth_sessions"])
        self.assertTrue(summary["rest_authorization_matrix"])
        self.assertIn("query", summary["graphql_schema"])
        from research_core.web_ui import WebControlCenter

        page = WebControlCenter(self.system, self.store)._render(
            summary, "phase2-session", "csrf"
        )
        self.assertIn("Authentication and sessions", page)
        self.assertIn("REST authorization matrix", page)
        self.assertIn("GraphQL schema", page)
        self.assertIn("Sensitive data observations", page)
        self.assertNotIn(SYNTHETIC_ACCOUNTS["account-a"]["password"], page)
        from research_core.cli import main

        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "auth",
                    "accounts",
                    self.engagement.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("account-admin", output.getvalue())
        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "api",
                    "rest-matrix",
                    self.engagement.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("GET /api/rest/admin/users", output.getvalue())

    def test_coverage_guards_for_unsupported_auth_and_api_subclasses(self) -> None:
        # Guards must still reject subclasses with no approved runtime. AUTH-06 and
        # AZ-03 now have deterministic fixtures, so the guard is asserted against
        # subclasses that remain genuinely not mock-representable, and a supported
        # subclass is asserted to be accepted so the guard is not dead.
        for family, unsupported in (
            ("INJECTION", "FAKE-99"),
            ("BROWSER_SECURITY", "FAKE-99"),
        ):
            with self.assertRaises(ValueError):
                self.system["coverage"].subclasses_for_claim_scope(
                    {
                        "vulnerability_class": family,
                        "dimensions": {"subclass_ids": [unsupported]},
                    }
                )
        with self.assertRaises(ValueError):
            self.system["coverage"].subclasses_for_claim_scope(
                {
                    "vulnerability_class": "AUTHENTICATION",
                    "dimensions": {"subclass_ids": ["SRF-04"]},
                }
            )
        self.assertEqual(
            self.system["coverage"].subclasses_for_claim_scope(
                {
                    "vulnerability_class": "BROKEN_ACCESS_CONTROL",
                    "dimensions": {"subclass_ids": ["AZ-03"]},
                }
            ),
            ["AZ-03"],
        )

    def test_orchestrator_generates_and_executes_rest_graphql_claims(self) -> None:
        summary = self.system["orchestrator"].run_mock_engagement(
            self.engagement.engagement_id
        )
        self.assertTrue(summary.awaiting_researcher)
        api_surfaces = set()
        for hypothesis in self.store.list_hypotheses(
            self.engagement.engagement_id
        ):
            scope = json.loads(str(hypothesis["claim_scope_json"] or "{}"))
            surface = str((scope.get("dimensions") or {}).get("api_surface", ""))
            if surface not in {"REST", "GRAPHQL"}:
                continue
            api_surfaces.add(surface)
            attempts = [
                item
                for item in self.store.list_test_attempts(
                    self.engagement.engagement_id
                )
                if str(item["hypothesis_id"]) == str(hypothesis["hypothesis_id"])
            ]
            if attempts and attempts[-1]["result"] == "SUPPORTED":
                self.assertEqual(hypothesis["conclusion"], "CONFIRMED")
        self.assertIn("REST", api_surfaces)
        self.assertIn("GRAPHQL", api_surfaces)
        event_types = {
            item["event_type"]
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
        }
        self.assertIn("SENSITIVE_DATA_ANALYZED", event_types)


if __name__ == "__main__":
    unittest.main()
