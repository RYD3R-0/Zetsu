"""Phase 1 stateful workflow, file lifecycle, claim, and coverage tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from io import StringIO
from pathlib import Path

from research_core.authority import operation_fingerprint
from research_core.claim_integrity import (
    business_logic_claim_scope,
    file_handling_claim_scope,
)
from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.entities import ReconDepth
from research_core.execution import (
    ExecutionEngine,
    MockBusinessLogicRuntime,
    MockFileHandlingRuntime,
)
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.verification_writer import (
    TEST_FIXTURE,
    verification_writer,
)


class StatefulPhase1Tests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase1-stateful",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase1 fixture"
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
            name="Phase 1 Program",
            platform="local-fixture",
            source_reference="phase1 fixture",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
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
        self.session_c = self.store.create_account_session(
            self.engagement.engagement_id,
            label="account-c",
            role="USER",
            tenant="tenant-c",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _intent(
        self,
        method: str,
        path: str,
        *,
        account: str = "account-a",
        session: dict | None = None,
        operation_class: OperationClass = OperationClass.READ_ONLY,
        variation: str = "baseline",
        headers: tuple[tuple[str, str], ...] = (),
        idempotency_key: str | None = None,
    ) -> OperationIntent:
        return OperationIntent(
            self.engagement.engagement_id,
            method,
            f"https://app.example.test{path}",
            operation_class,
            f"Phase 1 stateful fixture {method} {path}",
            account_context=account,
            variation=variation,
            session_id=str((session or self.session_a)["session_id"]),
            idempotency_key=idempotency_key,
            request_headers=headers,
        )

    def _execute_approved(
        self,
        intent: OperationIntent,
        *,
        runtime_key: str,
        execution: ExecutionEngine | None = None,
    ) -> object:
        engine = execution or self.system["execution"]
        pending = engine.execute(intent, runtime_key=runtime_key)
        self.assertEqual(pending.status.value, "AWAITING_APPROVAL")
        fingerprint = operation_fingerprint(intent)
        approvals = [
            item
            for item in self.store.list_approvals(self.engagement.engagement_id)
            if item["operation_fingerprint"] == fingerprint
            and item["state"] == "PENDING"
        ]
        self.assertTrue(approvals)
        approval = approvals[-1]
        self.store.decide_approval(
            str(approval["approval_id"]),
            approved=True,
            approver="phase1-researcher",
        )
        return engine.execute(
            intent,
            approval_id=str(approval["approval_id"]),
            runtime_key=runtime_key,
        )

    def _secure_execution(self) -> ExecutionEngine:
        stateful = self.stateful
        return ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            MockBusinessLogicRuntime(state=stateful, secure=True),
            runtimes={
                "business_logic": MockBusinessLogicRuntime(
                    state=stateful, secure=True
                ),
                "file_handling": MockFileHandlingRuntime(
                    state=stateful, secure=True
                ),
            },
        )

    def _evidence_body(self, result) -> dict:
        self.assertIsNotNone(result.evidence_id)
        payload = json.loads(
            self.system["evidence"].read_verified(str(result.evidence_id))
        )
        response = payload["response"]
        return json.loads(response["body"])

    def _prepare_feature(self, name: str = "Checkout workflow"):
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

    def _hypothesis(self, feature, scope, title="Phase 1 stateful claim"):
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
            rationale="Phase 1 stateful claim fixture.",
            claim_scope=scope,
        )

    def _attempt(self, hypothesis) -> dict:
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
            rationale="Stateful positive fixture.",
        )
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            test_attempt_id=str(attempt["test_attempt_id"]),
            title="Stateful positive finding",
            vulnerability_class=str(scope.get("vulnerability_class", "BUSINESS_LOGIC")),
            impact="Stateful synthetic boundary failure.",
        )
        with verification_writer(TEST_FIXTURE):
                    self.store.create_verification(
                str(finding["finding_id"]),
                outcome="VERIFIED",
                rationale="Independent deterministic stateful fixture verification.",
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

    def test_workflow_owner_tenant_and_stateful_vulnerable_boundaries(self) -> None:
        secure_intent = self._intent(
            "POST",
            "/api/orders/order-account-a-1/pay",
            account="account-b",
            session=self.session_b,
            operation_class=OperationClass.STATE_CHANGING,
            variation="alternate-account",
        )
        secure = self.stateful.apply_workflow(secure_intent, secure=True)
        self.assertEqual(secure["status"], 403)
        self.assertFalse(secure["transition_applied"])
        self.assertEqual(secure["state_owner"], "account-a")
        self.assertEqual(
            self.stateful.get_resource(
                self.engagement.engagement_id, "order-account-a-1"
            )["state"],
            "created",
        )
        vulnerable = self.stateful.apply_workflow(secure_intent, secure=False)
        self.assertEqual(vulnerable["status"], 200)
        self.assertTrue(vulnerable["transition_applied"])
        self.assertEqual(vulnerable["state_after"], "paid")
        self.assertEqual(vulnerable["state_owner"], "account-b")
        self.assertTrue(vulnerable["cross_user_access"])
        self.assertTrue(vulnerable["cross_tenant_access"])
        self.assertEqual(
            self.stateful.get_resource(
                self.engagement.engagement_id, "order-account-a-1"
            )["state"],
            "paid",
        )
        cross_tenant = self._intent(
            "POST",
            "/api/orders/order-account-a-1/pay",
            account="account-c",
            session=self.session_c,
            operation_class=OperationClass.STATE_CHANGING,
            variation="alternate-account",
        )
        denied = self.stateful.apply_workflow(cross_tenant, secure=True)
        self.assertEqual(denied["status"], 403)
        self.assertFalse(denied["transition_applied"])
        self.assertTrue(denied["cross_tenant_access"])

    def test_state_changing_workflow_requires_real_approval(self) -> None:
        intent = self._intent(
            "POST",
            "/api/cart",
            operation_class=OperationClass.STATE_CHANGING,
            headers=(
                ("X-Mock-Action", "add-item"),
                ("X-Mock-Sku", "widget"),
                ("X-Mock-Quantity", "1"),
            ),
        )
        pending = self.system["execution"].execute(
            intent, runtime_key="business_logic"
        )
        self.assertEqual(pending.status.value, "AWAITING_APPROVAL")
        self.assertIsNone(pending.evidence_id)
        self.assertTrue(
            self.store.list_approvals(self.engagement.engagement_id)
        )
        completed = self._execute_approved(intent, runtime_key="business_logic")
        self.assertEqual(completed.status.value, "COMPLETED")
        body = self._evidence_body(completed)
        self.assertEqual(body["state_before"], "open")
        self.assertEqual(body["state_after"], "open")
        self.assertTrue(body["transition_applied"])
        self.assertEqual(body["state_owner"], "account-a")
        operation = self.store.get_execution_operation(
            str(completed.operation_id)
        )
        self.assertEqual(operation["operation_class"], "STATE_CHANGING")
    def test_price_coupon_inventory_and_invalid_transitions(self) -> None:
        add_price = self._intent(
            "POST",
            "/api/cart",
            headers=(
                ("X-Mock-Action", "add-item"),
                ("X-Mock-Sku", "widget"),
                ("X-Mock-Quantity", "2"),
                ("X-Mock-Price", "1.00"),
            ),
        )
        secure = self.stateful.apply_workflow(add_price, secure=True)
        self.assertEqual(secure["status"], 200)
        self.assertEqual(secure["price_source"], "server")
        self.assertEqual(secure["unit_price"], 25.0)
        self.assertTrue(secure.get("client_price_rejected"))
        self.stateful.reset_engagement(self.engagement.engagement_id)
        vulnerable = self.stateful.apply_workflow(add_price, secure=False)
        self.assertEqual(vulnerable["price_source"], "client")
        self.assertEqual(vulnerable["unit_price"], 1.0)
        self.assertTrue(vulnerable["client_price_accepted"])

        coupon = self._intent(
            "POST",
            "/api/cart",
            headers=(("X-Mock-Action", "apply-coupon"),),
        )
        first = self.stateful.apply_workflow(coupon, secure=True)
        self.assertTrue(first["coupon_applied"])
        second = self.stateful.apply_workflow(coupon, secure=True)
        self.assertEqual(second["status"], 409)
        self.assertFalse(second["coupon_applied"])
        self.assertTrue(second["coupon_reuse_blocked"])
        self.stateful.reset_engagement(self.engagement.engagement_id)
        stateful_first = self.stateful.apply_workflow(coupon, secure=False)
        stateful_second = self.stateful.apply_workflow(coupon, secure=False)
        self.assertTrue(stateful_first["coupon_applied"])
        self.assertTrue(stateful_second["coupon_applied"])
        self.assertTrue(stateful_second["coupon_reuse"])

        invalid_refund = self._intent(
            "POST",
            "/api/orders/order-account-a-1/refund",
            operation_class=OperationClass.STATE_CHANGING,
        )
        invalid = self.stateful.apply_workflow(invalid_refund, secure=False)
        self.assertEqual(invalid["status"], 409)
        self.assertFalse(invalid["transition_applied"])
        self.assertEqual(invalid["reason"], "invalid_transition")
        pay = self._intent(
            "POST",
            "/api/orders/order-account-a-1/pay",
            operation_class=OperationClass.STATE_CHANGING,
        )
        paid = self.stateful.apply_workflow(pay, secure=False)
        self.assertEqual(paid["state_after"], "paid")
        refunded = self.stateful.apply_workflow(invalid_refund, secure=False)
        self.assertEqual(refunded["status"], 200)
        self.assertEqual(refunded["state_after"], "refunded")

        checkout = self._intent(
            "POST",
            "/api/cart",
            headers=(
                ("X-Mock-Action", "add-item"),
                ("X-Mock-Sku", "widget"),
                ("X-Mock-Quantity", "2"),
            ),
        )
        self.stateful.apply_workflow(checkout, secure=False)
        checkout_result = self.stateful.apply_workflow(
            self._intent(
                "POST",
                "/api/cart",
                headers=(("X-Mock-Action", "checkout"),),
            ),
            secure=False,
        )
        self.assertTrue(checkout_result["inventory_reserved"])
        self.assertEqual(checkout_result["inventory_stock_after"], 8)
        self.assertEqual(
            self.stateful.get_resource(
                self.engagement.engagement_id, "inventory-widget"
            )["data"]["stock"],
            8,
        )
        cancelled = self.stateful.apply_workflow(
            self._intent(
                "POST",
                f"/api/orders/{checkout_result['order_id']}/cancel",
                operation_class=OperationClass.STATE_CHANGING,
            ),
            secure=True,
        )
        self.assertTrue(cancelled["transition_applied"])
        self.assertTrue(cancelled["inventory_released"])
        self.assertEqual(cancelled["inventory_stock_after"], 10)
        self.assertEqual(
            self.stateful.get_resource(
                self.engagement.engagement_id, "inventory-widget"
            )["data"]["stock"],
            10,
        )

        self.stateful.reset_engagement(self.engagement.engagement_id)
        self.stateful.apply_workflow(
            self._intent(
                "POST",
                "/api/cart",
                headers=(
                    ("X-Mock-Action", "add-item"),
                    ("X-Mock-Sku", "widget"),
                    ("X-Mock-Quantity", "20"),
                ),
            ),
            secure=False,
        )
        over = self.stateful.apply_workflow(
            self._intent(
                "POST",
                "/api/cart",
                headers=(("X-Mock-Action", "checkout"),),
            ),
            secure=False,
        )
        self.assertTrue(over["inventory_over_reserved"])
        self.assertLess(over["inventory_stock_after"], 0)

    def test_stale_version_and_idempotent_replay(self) -> None:
        add = self._intent(
            "POST",
            "/api/cart",
            headers=(
                ("X-Mock-Action", "add-item"),
                ("X-Mock-Sku", "widget"),
                ("X-Mock-Quantity", "1"),
                ("X-Mock-Expected-Version", "1"),
            ),
        )
        applied = self.stateful.apply_workflow(add, secure=True)
        self.assertTrue(applied["transition_applied"])
        stale = self.stateful.apply_workflow(add, secure=True)
        self.assertEqual(stale["status"], 409)
        self.assertTrue(stale["race_detected"])
        self.assertFalse(stale["transition_applied"])
        replay = self._intent(
            "POST",
            "/api/cart",
            headers=(
                ("X-Mock-Action", "add-item"),
                ("X-Mock-Sku", "widget"),
                ("X-Mock-Quantity", "1"),
                ("X-Mock-Idempotency-Key", "phase1-replay"),
            ),
        )
        first = self.stateful.apply_workflow(replay, secure=True)
        second = self.stateful.apply_workflow(replay, secure=True)
        self.assertTrue(first["transition_applied"])
        self.assertFalse(second["transition_applied"])
        self.assertTrue(second["idempotent_replay"])
        cart = self.stateful.get_resource(
            self.engagement.engagement_id, "cart-account-a"
        )
        self.assertEqual(len(cart["data"]["items"]), 2)

    def test_file_upload_validation_and_inert_metadata(self) -> None:
        valid = self._intent(
            "POST",
            "/api/files",
            operation_class=OperationClass.STATE_CHANGING,
            headers=(
                ("X-Mock-Filename", "report.pdf"),
                ("X-Mock-Content-Type", "application/pdf"),
                ("X-Mock-Signature", "PDF"),
                ("X-Mock-Size", "1024"),
            ),
        )
        secure_valid = self.stateful.upload_file(valid, secure=True)
        self.assertEqual(secure_valid["status"], 200)
        self.assertTrue(secure_valid["upload_authorized"])
        self.assertEqual(secure_valid["validation_decision"], "ACCEPTED_VALID")
        self.assertTrue(secure_valid["inert_content"])
        self.assertNotIn("content", secure_valid)
        mismatch = self._intent(
            "POST",
            "/api/files",
            operation_class=OperationClass.STATE_CHANGING,
            headers=(
                ("X-Mock-Filename", "report.pdf"),
                ("X-Mock-Content-Type", "image/png"),
                ("X-Mock-Signature", "ZIP"),
                ("X-Mock-Size", "1024"),
            ),
        )
        rejected = self.stateful.upload_file(mismatch, secure=True)
        self.assertIn(rejected["status"], {400, 415})
        self.assertFalse(rejected["upload_authorized"])
        self.assertFalse(rejected["validation_bypassed"])
        self.assertTrue(rejected["validation_reasons"])
        accepted = self.stateful.upload_file(mismatch, secure=False)
        self.assertEqual(accepted["status"], 200)
        self.assertTrue(accepted["upload_authorized"])
        self.assertTrue(accepted["validation_bypassed"])
        self.assertEqual(accepted["validation_decision"], "ACCEPTED_INSECURE")
        unsafe = self._intent(
            "POST",
            "/api/files",
            operation_class=OperationClass.STATE_CHANGING,
            headers=(
                ("X-Mock-Filename", "../secret.pdf"),
                ("X-Mock-Content-Type", "application/pdf"),
                ("X-Mock-Signature", "PDF"),
                ("X-Mock-Size", "1024"),
            ),
        )
        unsafe_secure = self.stateful.upload_file(unsafe, secure=True)
        self.assertFalse(unsafe_secure["upload_authorized"])
        self.assertFalse(unsafe_secure["filename_safe"])
        unsafe_vulnerable = self.stateful.upload_file(unsafe, secure=False)
        self.assertTrue(unsafe_vulnerable["upload_authorized"])
        self.assertFalse(unsafe_vulnerable["filename_safe"])
        self.assertEqual(unsafe_vulnerable["filename"], "secret.pdf")

    def test_file_retrieval_tenant_and_download_token_boundaries(self) -> None:
        upload = self._intent(
            "POST",
            "/api/files",
            operation_class=OperationClass.STATE_CHANGING,
            headers=(
                ("X-Mock-Filename", "report.pdf"),
                ("X-Mock-Content-Type", "application/pdf"),
                ("X-Mock-Signature", "PDF"),
                ("X-Mock-Size", "1024"),
            ),
        )
        uploaded = self.stateful.upload_file(upload, secure=True)
        file_id = uploaded["file_id"]
        cross = self._intent(
            "GET",
            f"/api/files/{file_id}",
            account="account-b",
            session=self.session_b,
            headers=(("X-Mock-Stateful", "1"),),
        )
        denied = self.stateful.retrieve_file(cross, secure=True)
        self.assertEqual(denied["status"], 403)
        self.assertFalse(denied["access_allowed"])
        allowed = self.stateful.retrieve_file(cross, secure=False)
        self.assertEqual(allowed["status"], 200)
        self.assertTrue(allowed["access_allowed"])
        self.assertTrue(allowed["cross_user_access"])
        self.assertTrue(allowed["cross_tenant_access"])
        public_upload = self.stateful.upload_file(
            self._intent(
                "POST",
                "/api/files",
                operation_class=OperationClass.STATE_CHANGING,
                headers=(
                    ("X-Mock-Filename", "public.pdf"),
                    ("X-Mock-Content-Type", "application/pdf"),
                    ("X-Mock-Signature", "PDF"),
                    ("X-Mock-Size", "1024"),
                    ("X-Mock-Visibility", "public"),
                ),
            ),
            secure=True,
        )
        public_retrieval = self.stateful.retrieve_file(
            self._intent(
                "GET",
                f"/api/files/{public_upload['file_id']}",
                account="account-b",
                session=self.session_b,
                headers=(("X-Mock-Stateful", "1"),),
            ),
            secure=True,
        )
        self.assertEqual(public_retrieval["status"], 200)
        self.assertTrue(public_retrieval["access_allowed"])
        self.assertTrue(public_retrieval["public_access"])
        self.assertEqual(public_retrieval["visibility"], "public")
        token = self.stateful.issue_download_token(
            self.engagement.engagement_id,
            file_id,
            actor_context="account-a",
            actor_tenant="tenant-a",
        )
        owner_headers = (
            ("X-Mock-Stateful", "1"),
            ("X-Mock-Download-Token", str(token["token"])),
        )
        denied_token_use = self.stateful.retrieve_file(
            self._intent(
                "GET",
                f"/api/files/{file_id}",
                account="account-b",
                session=self.session_b,
                headers=(
                    ("X-Mock-Stateful", "1"),
                    ("X-Mock-Download-Token", str(token["token"])),
                ),
            ),
            secure=True,
        )
        self.assertEqual(denied_token_use["status"], 403)
        self.assertEqual(
            denied_token_use["download_token_reason"], "ownership_denied"
        )
        first = self.stateful.retrieve_file(
            self._intent(
                "GET", f"/api/files/{file_id}", headers=owner_headers
            ),
            secure=True,
        )
        self.assertEqual(first["status"], 200)
        self.assertTrue(first["download_token_valid"])
        reused = self.stateful.retrieve_file(
            self._intent(
                "GET", f"/api/files/{file_id}", headers=owner_headers
            ),
            secure=True,
        )
        self.assertEqual(reused["status"], 403)
        self.assertEqual(reused["download_token_reason"], "reused_token")
        expired = self.stateful.issue_download_token(
            self.engagement.engagement_id,
            file_id,
            actor_context="account-a",
            actor_tenant="tenant-a",
        )
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE synthetic_download_tokens SET expires_at = ? "
                "WHERE token_id = ?",
                ("2000-01-01T00:00:00+00:00", expired["token_id"]),
            )
        expired_result = self.stateful.retrieve_file(
            self._intent(
                "GET",
                f"/api/files/{file_id}",
                headers=(
                    ("X-Mock-Stateful", "1"),
                    ("X-Mock-Download-Token", str(expired["token"])),
                ),
            ),
            secure=True,
        )
        self.assertEqual(expired_result["status"], 403)
        self.assertEqual(
            expired_result["download_token_reason"], "expired_token"
        )

    def test_processing_jobs_failure_retry_and_cross_user_processing(self) -> None:
        upload = self.stateful.upload_file(
            self._intent(
                "POST",
                "/api/files",
                operation_class=OperationClass.STATE_CHANGING,
                headers=(
                    ("X-Mock-Filename", "report.pdf"),
                    ("X-Mock-Content-Type", "application/pdf"),
                    ("X-Mock-Signature", "PDF"),
                    ("X-Mock-Size", "1024"),
                ),
            ),
            secure=True,
        )
        file_id = upload["file_id"]
        process = self._intent(
            "POST",
            f"/api/files/{file_id}/process",
            operation_class=OperationClass.STATE_CHANGING,
            headers=(("X-Mock-Processor", "metadata"),),
        )
        secure = self.stateful.process_file(process, secure=True)
        self.assertEqual(secure["status"], 200)
        self.assertTrue(secure["processing_authorized"])
        self.assertEqual(secure["processing_state"], "COMPLETED")
        self.assertTrue(secure["result_metadata"]["output"])
        cross = self._intent(
            "POST",
            f"/api/files/{file_id}/process",
            account="account-b",
            session=self.session_b,
            operation_class=OperationClass.STATE_CHANGING,
            headers=(("X-Mock-Processor", "thumbnail"),),
        )
        denied = self.stateful.process_file(cross, secure=True)
        self.assertEqual(denied["status"], 403)
        self.assertFalse(denied["processing_authorized"])
        allowed = self.stateful.process_file(cross, secure=False)
        self.assertEqual(allowed["status"], 200)
        self.assertTrue(allowed["processing_authorized"])
        self.assertTrue(allowed["cross_user_access"])
        fail = self._intent(
            "POST",
            f"/api/files/{file_id}/process",
            operation_class=OperationClass.STATE_CHANGING,
            headers=(
                ("X-Mock-Processor", "convert"),
                ("X-Mock-Processing-Fail", "1"),
            ),
        )
        failed = self.stateful.process_file(fail, secure=True)
        self.assertEqual(failed["status"], 503)
        self.assertEqual(failed["processing_state"], "FAILED")
        self.assertTrue(failed["retryable"])
        retry = self.stateful.process_file(
            self._intent(
                "POST",
                f"/api/files/{file_id}/process",
                operation_class=OperationClass.STATE_CHANGING,
                headers=(("X-Mock-Processor", "convert"),),
            ),
            secure=True,
        )
        self.assertEqual(retry["processing_state"], "COMPLETED")
        self.assertGreaterEqual(retry["attempt"], 2)
        self.assertFalse(retry["retryable"])

    def test_stateful_positive_conclusion_and_exact_subclass_coverage(self) -> None:
        feature, _ = self._prepare_feature()
        scope = business_logic_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/cart",
            method="POST",
            workflow_name="checkout",
            transition_name="add-item",
            owner_tenant="tenant-a",
            principal_tenant="tenant-b",
            stateful=True,
            operation_class="STATE_CHANGING",
            initial_state="open",
            expected_baseline_state="open",
            expected_insecure_state="open",
            expected_secure_state="open",
            security_invariant="Cart mutation is bound to the cart owner and tenant.",
            expected_unauthorized_capability="An alternate account mutates the owner cart.",
            subclass_ids=["BL-06"],
        )
        hypothesis = self._hypothesis(feature, scope, "Stateful cart positive")
        attempt, plan = self._attempt(hypothesis)
        coverage = json.loads(str(plan["coverage_json"]))
        self.assertTrue(coverage["stateful"])
        self.assertEqual(coverage["operation_class"], "STATE_CHANGING")
        self.assertEqual(coverage["subclass_ids"], ["BL-06"])
        self.assertIn("establish the open state", plan["baseline"].lower())
        self.assertIn(
            "approval",
            (plan["coverage_json"] + plan["evidence_requirements"]).lower(),
        )
        headers = (
            ("X-Mock-Action", "add-item"),
            ("X-Mock-Sku", "widget"),
            ("X-Mock-Quantity", "1"),
            ("X-Mock-Resource-Owner", "account-a"),
        )
        baseline = self._execute_approved(
            self._intent(
                "POST",
                "/api/cart",
                operation_class=OperationClass.STATE_CHANGING,
                headers=headers,
            ),
            runtime_key="business_logic",
        )
        alternate = self._execute_approved(
            self._intent(
                "POST",
                "/api/cart",
                account="account-b",
                session=self.session_b,
                operation_class=OperationClass.STATE_CHANGING,
                variation="alternate-account",
                headers=headers,
            ),
            runtime_key="business_logic",
        )
        self._positive_conclusion(
            hypothesis,
            attempt,
            [str(baseline.evidence_id), str(alternate.evidence_id)],
        )
        before_bl01 = self.system["coverage"].get_vector("BL-01")["vector"][
            "positive_verification_supported"
        ]
        result = self.system["coverage_evidence"].record_conclusion(
            str(hypothesis["hypothesis_id"]),
            actor="phase1-researcher",
            integration_tested=False,
        )
        self.assertTrue(result["recorded"])
        self.assertEqual(result["capability"], "positive_verification_supported")
        bl06_vector = self.system["coverage"].get_vector("BL-06")["vector"]
        self.assertEqual(
            bl06_vector["positive_verification_supported"],
            "MOCK_TESTED",
        )
        self.assertEqual(
            bl06_vector["live_runtime_status"], "BLOCKED_BY_ENVIRONMENT"
        )
        self.assertEqual(
            self.system["coverage"].get_vector("BL-01")["vector"][
                "positive_verification_supported"
            ],
            before_bl01,
        )
        links = self.system["coverage"].evidence_links(
            "BL-06", engagement_id=self.engagement.engagement_id
        )
        self.assertTrue(links)
        self.assertTrue(
            all(link["hypothesis_id"] == hypothesis["hypothesis_id"] for link in links)
        )
        self.assertEqual(
            self.system["coverage"].evidence_links("BL-01", engagement_id=self.engagement.engagement_id),
            [],
        )
        family = self.system["coverage"].family_summary("BL")
        self.assertTrue(
            any(
                child["subclass_id"] == "BL-06" and child["present"]
                for child in family["children"]
            )
        )

    def test_stateful_negative_conclusion_and_invalid_attempts(self) -> None:
        feature, _ = self._prepare_feature()
        scope = business_logic_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/cart",
            method="POST",
            workflow_name="checkout",
            transition_name="add-item",
            owner_tenant="tenant-a",
            principal_tenant="tenant-b",
            stateful=True,
            operation_class="STATE_CHANGING",
            initial_state="open",
            expected_baseline_state="open",
            expected_insecure_state="open",
            expected_secure_state="open",
            security_invariant="Cart mutation is bound to the cart owner and tenant.",
            expected_unauthorized_capability="An alternate account mutates the owner cart.",
            subclass_ids=["BL-06"],
        )
        hypothesis = self._hypothesis(feature, scope, "Stateful cart negative")
        attempt, _ = self._attempt(hypothesis)
        engine = self._secure_execution()
        headers = (
            ("X-Mock-Action", "add-item"),
            ("X-Mock-Sku", "widget"),
            ("X-Mock-Quantity", "1"),
            ("X-Mock-Resource-Owner", "account-a"),
        )
        baseline = self._execute_approved(
            self._intent(
                "POST",
                "/api/cart",
                operation_class=OperationClass.STATE_CHANGING,
                headers=headers,
            ),
            runtime_key="business_logic",
            execution=engine,
        )
        alternate = self._execute_approved(
            self._intent(
                "POST",
                "/api/cart",
                account="account-b",
                session=self.session_b,
                operation_class=OperationClass.STATE_CHANGING,
                variation="alternate-account",
                headers=headers,
            ),
            runtime_key="business_logic",
            execution=engine,
        )
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="NOT_SUPPORTED",
            evidence_ids=[str(baseline.evidence_id), str(alternate.evidence_id)],
            rationale="Secure stateful fixture rejected the cross-context mutation.",
        )
        verification = self.system["conclusion_verifier"].verify(
            str(hypothesis["hypothesis_id"])
        )
        self.assertEqual(verification["outcome"], "VERIFIED_NEGATIVE")
        conclusion = self.system["hypothesis"].evaluate_conclusion(
            str(hypothesis["hypothesis_id"])
        )
        self.assertEqual(conclusion["conclusion"], "DISPROVEN")
        coverage = self.system["coverage_evidence"].record_conclusion(
            str(hypothesis["hypothesis_id"]),
            actor="phase1-researcher",
            integration_tested=False,
        )
        self.assertTrue(coverage["recorded"])
        self.assertEqual(
            coverage["capability"], "negative_verification_supported"
        )
        self.assertEqual(
            self.system["coverage"].get_vector("BL-06")["vector"][
                "negative_verification_supported"
            ],
            "MOCK_TESTED",
        )

        invalid = self._hypothesis(feature, scope, "Stateful invalid attempt")
        invalid_attempt, _ = self._attempt(invalid)
        self.system["hypothesis"].record_attempt_result(
            str(invalid_attempt["test_attempt_id"]),
            result="INVALID_TEST",
            evidence_ids=[],
            rationale="Invalid attempt must not disprove.",
        )
        invalid_verification = self.system["conclusion_verifier"].verify(
            str(invalid["hypothesis_id"])
        )
        self.assertEqual(invalid_verification["outcome"], "INADEQUATE")
        self.assertEqual(
            self.system["hypothesis"].evaluate_conclusion(
                str(invalid["hypothesis_id"])
            )["conclusion"],
            "UNRESOLVED",
        )

    def test_stateful_file_claim_and_unsupported_subclass_guard(self) -> None:
        feature, _ = self._prepare_feature("File attachments")
        scope = file_handling_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/files",
            method="POST",
            file_resource="new upload",
            processing_stage="upload",
            owner_tenant="tenant-a",
            principal_tenant="tenant-b",
            stateful=True,
            operation_class="STATE_CHANGING",
            security_invariant="Upload validation rejects mismatched descriptors.",
            subclass_ids=["SRF-04"],
        )
        hypothesis = self._hypothesis(feature, scope, "File upload positive")
        attempt, plan = self._attempt(hypothesis)
        coverage = json.loads(str(plan["coverage_json"]))
        self.assertTrue(coverage["stateful"])
        self.assertEqual(coverage["subclass_ids"], ["SRF-04"])
        self.assertIn("inert synthetic descriptor", plan["baseline"].lower())
        baseline = self._execute_approved(
            self._intent(
                "POST",
                "/api/files",
                operation_class=OperationClass.STATE_CHANGING,
                headers=(
                    ("X-Mock-Filename", "report.pdf"),
                    ("X-Mock-Content-Type", "application/pdf"),
                    ("X-Mock-Signature", "PDF"),
                    ("X-Mock-Size", "1024"),
                ),
            ),
            runtime_key="file_handling",
        )
        alternate = self._execute_approved(
            self._intent(
                "POST",
                "/api/files",
                account="account-b",
                session=self.session_b,
                operation_class=OperationClass.STATE_CHANGING,
                variation="alternate-account",
                headers=(
                    ("X-Mock-Filename", "report.pdf"),
                    ("X-Mock-Content-Type", "image/png"),
                    ("X-Mock-Signature", "ZIP"),
                    ("X-Mock-Size", "1024"),
                ),
            ),
            runtime_key="file_handling",
        )
        self._positive_conclusion(
            hypothesis,
            attempt,
            [str(baseline.evidence_id), str(alternate.evidence_id)],
        )
        coverage_result = self.system["coverage_evidence"].record_conclusion(
            str(hypothesis["hypothesis_id"]),
            actor="phase1-researcher",
            integration_tested=False,
        )
        self.assertTrue(coverage_result["recorded"])
        self.assertEqual(
            self.system["coverage"].get_vector("SRF-04")["vector"][
                "positive_verification_supported"
            ],
            "MOCK_TESTED",
        )
        self.assertEqual(
            self.system["coverage"].get_vector("SRF-06")["vector"][
                "mock_runtime_defined"
            ],
            "INTEGRATION_TESTED",
        )
        with self.assertRaises(ValueError):
            self.system["coverage"].subclasses_for_claim_scope(
                {
                    "vulnerability_class": "INJECTION",
                    "dimensions": {"subclass_ids": ["FAKE-99"]},
                }
            )
        with self.assertRaises(ValueError):
            self.system["coverage"].subclasses_for_claim_scope(
                {
                    "vulnerability_class": "BROWSER_SECURITY",
                    "dimensions": {"subclass_ids": ["FAKE-99"]},
                }
            )
        with self.assertRaises(ValueError):
            self.system["coverage"].subclasses_for_claim_scope(
                {
                    "vulnerability_class": "BUSINESS_LOGIC",
                    "dimensions": {"subclass_ids": ["SRF-04"]},
                }
            )

    def test_stateful_file_retrieval_claim_and_cross_engagement_evidence(self) -> None:
        feature, _ = self._prepare_feature("File attachments")
        upload = self._execute_approved(
            self._intent(
                "POST",
                "/api/files",
                operation_class=OperationClass.STATE_CHANGING,
                headers=(
                    ("X-Mock-Filename", "claim.pdf"),
                    ("X-Mock-Content-Type", "application/pdf"),
                    ("X-Mock-Signature", "PDF"),
                    ("X-Mock-Size", "2048"),
                ),
            ),
            runtime_key="file_handling",
        )
        file_id = str(self._evidence_body(upload)["file_id"])
        scope = file_handling_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/files/{file_id}",
            method="GET",
            file_resource=file_id,
            processing_stage="retrieval",
            resource_id=file_id,
            owner_tenant="tenant-a",
            principal_tenant="tenant-b",
            stateful=True,
            operation_class="READ_ONLY",
            subclass_ids=["SRF-05"],
        )
        hypothesis = self._hypothesis(feature, scope, "File retrieval positive")
        attempt, plan = self._attempt(hypothesis)
        coverage = json.loads(str(plan["coverage_json"]))
        self.assertEqual(coverage["subclass_ids"], ["SRF-05"])
        self.assertIn("token", plan["evidence_requirements"].lower())
        baseline = self.system["execution"].execute(
            self._intent(
                "GET",
                f"/api/files/{file_id}",
                headers=(("X-Mock-Stateful", "1"),),
            ),
            runtime_key="file_handling",
        )
        alternate = self.system["execution"].execute(
            self._intent(
                "GET",
                f"/api/files/{file_id}",
                account="account-b",
                session=self.session_b,
                variation="alternate-account",
                headers=(("X-Mock-Stateful", "1"),),
            ),
            runtime_key="file_handling",
        )
        self.assertEqual(baseline.status.value, "COMPLETED")
        self.assertEqual(alternate.status.value, "COMPLETED")
        token = self.stateful.issue_download_token(
            self.engagement.engagement_id,
            file_id,
            actor_context="account-a",
            actor_tenant="tenant-a",
        )
        token_result = self.system["execution"].execute(
            self._intent(
                "GET",
                f"/api/files/{file_id}",
                headers=(
                    ("X-Mock-Stateful", "1"),
                    ("X-Mock-Download-Token", str(token["token"])),
                ),
            ),
            runtime_key="file_handling",
        )
        token_payload = json.loads(
            self.system["evidence"].read_verified(str(token_result.evidence_id))
        )
        self.assertTrue(token_payload["request"]["download_token_supplied"])
        self.assertNotIn(str(token["token"]), json.dumps(token_payload["request"]))
        self._positive_conclusion(
            hypothesis,
            attempt,
            [str(baseline.evidence_id), str(alternate.evidence_id)],
        )
        coverage_result = self.system["coverage_evidence"].record_conclusion(
            str(hypothesis["hypothesis_id"]),
            actor="phase1-researcher",
            integration_tested=False,
        )
        self.assertTrue(coverage_result["recorded"])
        self.assertEqual(
            self.system["coverage"].get_vector("SRF-05")["vector"][
                "positive_verification_supported"
            ],
            "MOCK_TESTED",
        )
        self.assertTrue(
            self.system["coverage"].evidence_links(
                "SRF-05", engagement_id=self.engagement.engagement_id
            )
        )

        wrong_scope = dict(scope)
        wrong_coverage = dict(scope["coverage"])
        wrong_coverage["resource_ids"] = ["wrong-file"]
        wrong_scope["coverage"] = wrong_coverage
        wrong_hypothesis = self._hypothesis(
            feature, wrong_scope, "File retrieval wrong resource"
        )
        wrong_attempt, _ = self._attempt(wrong_hypothesis)
        self.system["hypothesis"].record_attempt_result(
            str(wrong_attempt["test_attempt_id"]),
            result="SUPPORTED",
            evidence_ids=[str(baseline.evidence_id), str(alternate.evidence_id)],
            rationale="Wrong-resource claim fixture.",
        )
        wrong_verification = self.system["conclusion_verifier"].verify(
            str(wrong_hypothesis["hypothesis_id"])
        )
        self.assertEqual(wrong_verification["outcome"], "INADEQUATE")
        self.assertEqual(
            self.system["hypothesis"].evaluate_conclusion(
                str(wrong_hypothesis["hypothesis_id"])
            )["conclusion"],
            "UNRESOLVED",
        )

        other = self.store.create_engagement(
            "phase1-evidence-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="other fixture"
                )
            ],
        )
        other_evidence, _ = self.system["evidence"].save(
            engagement_id=other.engagement_id,
            evidence_type="MOCK_HTTP_EXCHANGE",
            raw_bytes=b"{\"fixture\":\"other\"}",
            metadata={"fixture": "foreign"},
        )
        foreign_attempt, _ = self._attempt(
            self._hypothesis(feature, scope, "Foreign evidence guard")
        )
        with self.assertRaises(ValueError):
            self.system["hypothesis"].record_attempt_result(
                str(foreign_attempt["test_attempt_id"]),
                result="SUPPORTED",
                evidence_ids=[other_evidence],
                rationale="Foreign Engagement Evidence must be rejected.",
            )

    def test_stateful_dashboard_cli_and_cross_engagement_isolation(self) -> None:
        other = self.store.create_engagement(
            "phase1-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="other fixture"
                )
            ],
        )
        self.stateful.seed_engagement(other.engagement_id)
        self.stateful.upload_file(
            OperationIntent(
                other.engagement_id,
                "POST",
                "https://other.example.test/api/files",
                OperationClass.STATE_CHANGING,
                "other engagement upload",
                account_context="account-a",
                request_headers=(
                    ("X-Mock-Filename", "other.pdf"),
                    ("X-Mock-Content-Type", "application/pdf"),
                    ("X-Mock-Signature", "PDF"),
                    ("X-Mock-Size", "512"),
                ),
            ),
            secure=True,
        )
        summary = self.system["dashboard"].summary(self.engagement.engagement_id)
        self.assertTrue(summary["workflow_resources"])
        self.assertTrue(summary["synthetic_files"])
        self.assertNotIn(
            "other.pdf",
            json.dumps(summary["synthetic_files"]),
        )
        self.assertNotIn("content_bytes", json.dumps(summary))
        from research_core.web_ui import WebControlCenter

        page = WebControlCenter(self.system, self.store)._render(
            summary, "phase1-session", "csrf"
        )
        self.assertIn("Stateful workflow fixtures", page)
        self.assertIn("Synthetic file lifecycle", page)
        from research_core.cli import main
        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "stateful",
                    "resources",
                    self.engagement.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("cart-account-a", output.getvalue())
        with self.assertRaises(PermissionError):
            self.stateful.apply_workflow(
                OperationIntent(
                    other.engagement_id,
                    "GET",
                    "https://other.example.test/api/cart",
                    OperationClass.READ_ONLY,
                    "foreign session",
                    account_context="account-a",
                    session_id=str(self.session_a["session_id"]),
                ),
                secure=True,
            )

    def test_stateful_state_persists_and_reset_is_engagement_scoped(self) -> None:
        self.stateful.apply_workflow(
            self._intent(
                "POST",
                "/api/cart",
                headers=(
                    ("X-Mock-Action", "add-item"),
                    ("X-Mock-Sku", "widget"),
                    ("X-Mock-Quantity", "1"),
                ),
            ),
            secure=True,
        )
        reopened = Store(self.store.database_path)
        rebuilt = build_mock_system(reopened, self.root)
        resource = rebuilt["stateful"].get_resource(
            self.engagement.engagement_id, "cart-account-a"
        )
        self.assertEqual(len(resource["data"]["items"]), 1)
        reset = rebuilt["stateful"].reset_engagement(self.engagement.engagement_id)
        self.assertGreaterEqual(reset["resources"], 6)
        reset_resource = rebuilt["stateful"].get_resource(
            self.engagement.engagement_id, "cart-account-a"
        )
        self.assertEqual(reset_resource["data"]["items"], [])
        self.assertEqual(reset_resource["version"], 1)

    def test_read_only_stateful_view_does_not_require_approval(self) -> None:
        intent = self._intent(
            "GET",
            "/api/cart",
            headers=(("X-Mock-Stateful", "1"),),
        )
        result = self.system["execution"].execute(
            intent, runtime_key="business_logic"
        )
        self.assertEqual(result.status.value, "COMPLETED")
        body = self._evidence_body(result)
        self.assertEqual(body["action"], "view")
        self.assertEqual(body["resource_id"], "cart-account-a")
        self.assertTrue(body["access_allowed"])


if __name__ == "__main__":
    unittest.main()
