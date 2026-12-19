"""RA17 specialist roster assignment lifecycle.

Assignments are durable metadata. They never grant execution authority; all
testing still flows through the Orchestrator, Policy Engine, and Execution
Engine.
"""
from __future__ import annotations

import json
import uuid

from research_core.store import Store


SPECIALISTS = {
    "RECON_SURFACE": ("Recon & Surface Mapping", {"RECON", "DISCOVERY", "CRAWL"}),
    "APP_UNDERSTANDING": ("Application Understanding", {"ACCOUNT_MANAGEMENT", "WORKFLOW", "SEARCH", "REALTIME", "GENERIC"}),
    "AUTH_SESSION": ("Authentication & Session", {"AUTHENTICATION"}),
    "AUTHZ_IDOR": ("Authorization & IDOR", {"REST_API", "ACCOUNT_MANAGEMENT", "ORGANIZATIONS", "API_KEYS", "BILLING"}),
    "API_SECURITY": ("API Security (REST/GraphQL)", {"REST_API", "GRAPHQL", "API_KEYS"}),
    "BUSINESS_LOGIC": ("Business Logic & Workflow", {"BUSINESS_LOGIC", "WORKFLOW"}),
    "FILE_HANDLING": ("File Handling", {"FILE_HANDLING", "DATA_EXPORT"}),
    "INJECTION_CLIENT": ("Injection & Client-side", {"CLASS_FIXTURE", "SEARCH"}),
    "MISCONFIGURATION": ("Misconfiguration", {"CLASS_FIXTURE", "REALTIME"}),
    "VERIFICATION_SUPPORT": ("Verification Support", {"*"}),
}


class SpecialistDenied(PermissionError):
    pass


class SpecialistOrchestrationService:
    def __init__(self, store: Store, evidence_store: object | None = None):
        self.store = store
        self.evidence_store = evidence_store

    def definitions(self) -> list[dict[str, object]]:
        return [
            {
                "specialist_id": specialist_id,
                "name": name,
                "function_classes": sorted(classes),
                "execution_authority": False,
                "allowed_actions": ["ANALYZE", "PROPOSE", "REVIEW"],
            }
            for specialist_id, (name, classes) in SPECIALISTS.items()
        ]

    def select(self, function_classes: list[str]) -> list[str]:
        normalized = {str(item).upper() for item in function_classes}
        # RECON_SURFACE maps the observed endpoint/assumption surface for every
        # feature; its vocabulary is stage-based rather than an endpoint
        # function_class, so relying on the class intersection meant it was never
        # assigned in the product pipeline. VERIFICATION_SUPPORT is the same
        # always-on baseline. All other roles remain evidence-driven.
        baseline = {"RECON_SURFACE", "VERIFICATION_SUPPORT"}
        selected = []
        for specialist_id, (_, classes) in SPECIALISTS.items():
            if (
                specialist_id in baseline
                or "*" in classes
                or classes & normalized
            ):
                selected.append(specialist_id)
        return selected

    def assign_for_feature(
        self,
        engagement_id: str,
        *,
        feature_id: str,
        function_classes: list[str],
        objective: str,
    ) -> list[dict[str, object]]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        selected = self.select(function_classes)
        created = []
        with self.store._connect(immediate=True) as connection:
            feature = connection.execute(
                "SELECT engagement_id FROM features WHERE feature_id = ?",
                (feature_id,),
            ).fetchone()
            if feature is None or str(feature["engagement_id"]) != engagement_id:
                raise ValueError("Feature is not in this Engagement")
            for specialist_id in selected:
                existing = connection.execute(
                    "SELECT * FROM specialist_assignments WHERE engagement_id = ? "
                    "AND feature_id = ? AND specialist_id = ? AND state = 'ACTIVE'",
                    (engagement_id, feature_id, specialist_id),
                ).fetchone()
                if existing is not None:
                    created.append(dict(existing))
                    continue
                assignment_id = str(uuid.uuid4())
                connection.execute(
                    """
                    INSERT INTO specialist_assignments
                        (assignment_id, engagement_id, feature_id, specialist_id,
                         state, objective, created_at, updated_at)
                    VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?, ?)
                    """,
                    (assignment_id, engagement_id, feature_id, specialist_id,
                     objective.strip(), _now(), _now()),
                )
                created.append(
                    {
                        "assignment_id": assignment_id,
                        "engagement_id": engagement_id,
                        "feature_id": feature_id,
                        "specialist_id": specialist_id,
                        "state": "ACTIVE",
                        "objective": objective.strip(),
                    }
                )
            self.store._insert_event(
                connection,
                engagement_id,
                "SPECIALIST_ASSIGNMENTS_CREATED",
                {"feature_id": feature_id, "specialists": selected},
            )
        return created

    def set_state(
        self, assignment_id: str, *, state: str
    ) -> dict[str, object]:
        if state not in {"ACTIVE", "PAUSED", "RETIRED"}:
            raise ValueError("Unsupported specialist assignment state")
        with self.store._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM specialist_assignments WHERE assignment_id = ?",
                (assignment_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Specialist assignment does not exist")
            connection.execute(
                "UPDATE specialist_assignments SET state = ?, updated_at = ? "
                "WHERE assignment_id = ?",
                (state, _now(), assignment_id),
            )
            self.store._insert_event(
                connection,
                row["engagement_id"],
                "SPECIALIST_ASSIGNMENT_STATE_CHANGED",
                {"assignment_id": assignment_id, "state": state},
            )
            updated = connection.execute(
                "SELECT * FROM specialist_assignments WHERE assignment_id = ?",
                (assignment_id,),
            ).fetchone()
        return dict(updated)

    def list_assignments(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM specialist_assignments WHERE engagement_id = ? "
                "ORDER BY created_at, assignment_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def assert_no_execution_authority(self) -> None:
        if any(
            item["execution_authority"]
            for item in self.definitions()
        ):
            raise SpecialistDenied("Specialist role cannot hold execution authority")


    # Role-specific work products
    # Role-specific work products -------------------------------------------------
    def produce_for_assignment(self, assignment_id: str) -> dict[str, object]:
        assignment = self.store.get_specialist_assignment(assignment_id)
        if assignment is None:
            raise KeyError("Specialist assignment does not exist")
        if assignment["state"] != "ACTIVE":
            raise SpecialistDenied("Only an ACTIVE assignment can produce work")
        feature = self.store.get_feature(str(assignment["feature_id"]))
        if feature is None or feature["engagement_id"] != assignment["engagement_id"]:
            raise SpecialistDenied("Assignment feature is missing or foreign")
        payload = self._work_payload(assignment, feature)
        product_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO specialist_work_products
                    (product_id, assignment_id, engagement_id, feature_id,
                     specialist_id, product_type, payload_json, provenance,
                     state, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PRODUCED', ?)
                """,
                (
                    product_id,
                    assignment_id,
                    assignment["engagement_id"],
                    assignment["feature_id"],
                    assignment["specialist_id"],
                    str(payload["product_type"]),
                    json.dumps(payload, sort_keys=True),
                    "deterministic-local-specialist",
                    _now(),
                ),
            )
            self.store._insert_event(
                connection,
                str(assignment["engagement_id"]),
                "SPECIALIST_WORK_PRODUCED",
                {
                    "assignment_id": assignment_id,
                    "specialist_id": assignment["specialist_id"],
                    "product_type": payload["product_type"],
                    "execution_authorized": False,
                },
            )
            row = connection.execute(
                "SELECT * FROM specialist_work_products WHERE product_id = ?",
                (product_id,),
            ).fetchone()
        return dict(row) if row is not None else {}

    def _work_payload(self, assignment, feature) -> dict[str, object]:
        specialist_id = str(assignment["specialist_id"])
        evidence = {}
        evidence_ref = None
        evidence_id = str(feature.get("evidence_id") or "")
        record = self.store.get_evidence(evidence_id) if evidence_id else None
        if record is not None and str(record["engagement_id"]) != str(assignment["engagement_id"]):
            raise SpecialistDenied("Feature Evidence belongs to another Engagement")
        if self.evidence_store is not None and record is not None:
            try:
                evidence = json.loads(
                    self.evidence_store.read_verified(
                        evidence_id,
                        accessor=f"specialist:{specialist_id}",
                        purpose="specialist-feature-context",
                    )
                )
                if not isinstance(evidence, dict):
                    raise ValueError("Feature Evidence must be an object")
                evidence_ref = {"evidence_id": evidence_id, "sha256": record["sha256"]}
            except (KeyError, ValueError, OSError):
                evidence = {}
        endpoints = [
            item for item in evidence.get("endpoints", [])
            if isinstance(item, dict)
        ]
        function_classes = sorted(
            {
                str(item.get("function_class", ""))
                for item in endpoints
                if item.get("function_class")
            }
        )
        assumptions = [
            str(item) for item in evidence.get("security_assumptions", [])
        ]
        base = {
            "specialist_id": specialist_id,
            "feature": feature["name"],
            "evidence_reference": evidence_ref,
            "observed_endpoints": [
                {
                    "path": item.get("path_template"),
                    "methods": item.get("methods", []),
                    "function_class": item.get("function_class"),
                }
                for item in endpoints
            ],
            "function_classes": function_classes,
            "observations": assumptions,
            "unknowns": [],
            "hypothesis_proposals": [],
            "evidence_requirements": [],
            "insufficient_context": not bool(endpoints),
            "execution_authorized": False,
            "synthetic_deterministic": True,
        }
        if specialist_id == "RECON_SURFACE":
            base["product_type"] = "SURFACE_OBSERVATIONS"
            base["unknowns"] = ["unclassified endpoint"] if any(
                item.get("function_class") not in {
                    "AUTHENTICATION", "REST_API", "GRAPHQL", "BUSINESS_LOGIC",
                    "FILE_HANDLING", "CLASS_FIXTURE", "SEARCH", "REALTIME",
                }
                for item in endpoints
            ) else []
        elif specialist_id == "APP_UNDERSTANDING":
            base["product_type"] = "FEATURE_MODEL_OBSERVATIONS"
            # This role reconstructs the observed feature model. A generic
            # "validate tenant/owner boundary" proposal had no endpoint and could
            # never become a contextual candidate; record the unresolved model
            # question instead of emitting a non-actionable proposal.
            base["unknowns"] = (
                ["tenant/owner boundary validation requires endpoint-specific context"]
                if endpoints
                else ["no endpoint model observed"]
            )
        elif specialist_id == "AUTH_SESSION":
            base["product_type"] = "AUTH_FLOW_OBSERVATIONS"
            auth_endpoints = [
                item for item in endpoints
                if item.get("function_class") == "AUTHENTICATION"
            ]
            base["observations"] = [str(item.get("path_template")) for item in auth_endpoints]
            base["unknowns"] = ["MFA/session lifecycle not exercised"] if auth_endpoints else ["no authentication endpoint observed"]
        elif specialist_id == "AUTHZ_IDOR":
            base["product_type"] = "AUTHORIZATION_HYPOTHESES"
            base["hypothesis_proposals"] = [
                {
                    "basis": "object/function boundary in observed endpoint",
                    "endpoint": str(item.get("path_template")),
                    "proposal": f"Compare owner and alternate contexts for {item.get('path_template')}.",
                    "claim_scope_required": True,
                }
                for item in endpoints
                if "{" in str(item.get("path_template", ""))
            ]
            base["evidence_requirements"] = ["baseline", "alternate account", "resource owner"]
        elif specialist_id == "API_SECURITY":
            base["product_type"] = "API_SURFACE_OBSERVATIONS"
            base["observations"] = [
                str(item.get("path_template")) for item in endpoints
                if item.get("function_class") in {"REST_API", "GRAPHQL", "API_KEYS"}
            ]
        elif specialist_id == "BUSINESS_LOGIC":
            base["product_type"] = "WORKFLOW_OBSERVATIONS"
            base["observations"] = [
                str(item.get("path_template")) for item in endpoints
                if item.get("function_class") in {"BUSINESS_LOGIC", "WORKFLOW"}
            ]
            base["unknowns"] = ["workflow state invariants require Test Plan"]
        elif specialist_id == "FILE_HANDLING":
            base["product_type"] = "FILE_LIFECYCLE_OBSERVATIONS"
            base["observations"] = [
                str(item.get("path_template")) for item in endpoints
                if item.get("function_class") in {"FILE_HANDLING", "DATA_EXPORT"}
            ]
        elif specialist_id == "INJECTION_CLIENT":
            base["product_type"] = "INJECTION_SURFACE_OBSERVATIONS"
            fixtures = [
                str(item.get("class_key"))
                for item in endpoints
                if item.get("function_class") == "CLASS_FIXTURE"
                and item.get("class_key")
            ]
            base["observations"] = assumptions + [
                f"observed class fixture {class_key}" for class_key in fixtures
            ]
            # Class fixtures are already mapped by the Hypothesis Engine's
            # class-specific generators. The generic specialist follow-up
            # candidate is an authorization comparison, so emitting a fixture
            # proposal here created an unactionable/misclassified action.
            base["unknowns"] = (
                ["class-specific validation requires a precise generated claim scope"]
                if fixtures
                else ["no injection/client fixture observed"]
            )
        elif specialist_id == "MISCONFIGURATION":
            base["product_type"] = "MISCONFIGURATION_OBSERVATIONS"
            base["observations"] = [
                str(item.get("path_template")) for item in endpoints
                if "header" in str(item.get("class_key", "")) or item.get("function_class") == "REALTIME"
            ]
        else:
            base["product_type"] = "VERIFICATION_REQUIREMENTS"
            base["evidence_requirements"] = [
                "claim scope", "baseline/alternate Evidence", "ownership and integrity check",
                "independent verification", "critic review",
            ]
        return base

    def run_feature_assignments(
        self, engagement_id: str, feature_id: str
    ) -> list[dict[str, object]]:
        assignments = [
            item for item in self.list_assignments(engagement_id)
            if str(item["feature_id"]) == feature_id and item["state"] == "ACTIVE"
        ]
        return [self.produce_for_assignment(str(item["assignment_id"])) for item in assignments]

    def list_work_products(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM specialist_work_products WHERE engagement_id = ? "
                "ORDER BY created_at, product_id",
                (engagement_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["payload"] = json.loads(str(item.pop("payload_json")))
            result.append(item)
        return result

    def apply_follow_up_actions(
        self, engagement_id: str, hypothesis_engine: object
    ) -> list[dict[str, object]]:
        """Consume specialist follow-up actions into real hypothesis work."""
        applied = []
        for action in self.store.list_adaptive_actions(engagement_id):
            if (
                action["action_type"] != "SPECIALIST_FOLLOW_UP"
                or action["status"] != "PROPOSED"
            ):
                continue
            payload = json.loads(str(action.get("payload_json") or "{}"))
            product = self.store.get_specialist_work_product(
                str(payload.get("product_id", ""))
            )
            if product is None or product["engagement_id"] != engagement_id:
                self.store.set_adaptive_action_status(
                    action["action_id"], status="BLOCKED"
                )
                continue
            assignment = self.store.get_specialist_assignment(
                str(product["assignment_id"])
            )
            if assignment is None or assignment["state"] != "ACTIVE":
                self.store.set_adaptive_action_status(
                    action["action_id"], status="BLOCKED"
                )
                continue
            feature = self.store.get_feature(str(product["feature_id"]))
            investigation = self.store.get_feature_investigation_by_feature(
                str(product["feature_id"])
            )
            if feature is None or investigation is None:
                self.store.set_adaptive_action_status(
                    action["action_id"], status="BLOCKED"
                )
                continue
            product_payload = product.get("payload")
            if not isinstance(product_payload, dict):
                self.store.set_adaptive_action_status(action["action_id"], status="BLOCKED")
                continue
            evidence_ref = product_payload.get("evidence_reference") or {}
            if (
                not isinstance(evidence_ref, dict)
                or str(evidence_ref.get("evidence_id", "")) != str(feature.get("evidence_id", ""))
            ):
                self.store.set_adaptive_action_status(action["action_id"], status="BLOCKED")
                continue
            record = self.store.get_evidence(str(evidence_ref["evidence_id"]))
            if (
                record is None
                or str(record["engagement_id"]) != engagement_id
                or str(record["sha256"]) != str(evidence_ref.get("sha256", ""))
                or self.evidence_store is None
            ):
                self.store.set_adaptive_action_status(action["action_id"], status="BLOCKED")
                continue
            try:
                self.evidence_store.read_verified(
                    str(evidence_ref["evidence_id"]), accessor="specialist-follow-up",
                    purpose="validate-specialist-provenance",
                )
            except (KeyError, ValueError, OSError):
                self.store.set_adaptive_action_status(action["action_id"], status="BLOCKED")
                continue
            proposals = payload.get("proposals", [])
            expected_proposals = [
                item
                for item in product_payload.get("hypothesis_proposals", [])
                if isinstance(item, dict)
                and str(item.get("endpoint") or "").strip()
            ]
            if proposals != expected_proposals:
                self.store.set_adaptive_action_status(action["action_id"], status="BLOCKED")
                continue
            created = []
            for proposal in proposals:
                if not isinstance(proposal, dict):
                    continue
                endpoint = str(proposal.get("endpoint", "")).strip()
                if not endpoint:
                    continue
                claim = (
                    "Specialist-proposed authorization comparison: "
                    + str(proposal.get("proposal", ""))
                )
                existing = [
                    item
                    for item in self.store.list_hypotheses(engagement_id)
                    if str(item.get("claim")) == claim
                ]
                if existing:
                    continue
                try:
                    hypothesis = hypothesis_engine.create_specialist_candidate(
                        engagement_id,
                        investigation_id=str(investigation["investigation_id"]),
                        endpoint=endpoint,
                        proposal=str(proposal.get("proposal", "")),
                        evidence_id=str(evidence_ref["evidence_id"]),
                        product_id=str(product["product_id"]),
                    )
                    created.append(hypothesis)
                except (KeyError, ValueError):
                    continue
            if created:
                self.store.set_adaptive_action_status(
                    action["action_id"], status="APPLIED"
                )
                applied.append(
                    {
                        "action_id": action["action_id"],
                        "hypothesis_ids": [
                            str(item["hypothesis_id"]) for item in created
                        ],
                    }
                )
            else:
                self.store.set_adaptive_action_status(
                    action["action_id"], status="BLOCKED"
                )
        return applied

    def review_and_consume(
        self, engagement_id: str, product_ids: list[str]
    ) -> list[dict[str, object]]:
        """Orchestrator-controlled consumption of specialist work products."""
        products = self.list_work_products(engagement_id)
        by_id = {str(item["product_id"]): item for item in products}
        consumed = []
        for product_id in product_ids:
            product = by_id.get(product_id)
            if product is None:
                raise KeyError("Specialist work product does not exist")
            if product["engagement_id"] != engagement_id:
                raise SpecialistDenied("Work product belongs to another Engagement")
            if product["state"] == "CONSUMED":
                raise SpecialistDenied("Work product has already been consumed")
            assignment = self.store.get_specialist_assignment(
                str(product["assignment_id"])
            )
            if assignment is None or assignment["state"] != "ACTIVE":
                raise SpecialistDenied("Work product assignment is not ACTIVE")
            payload = product["payload"]
            if not isinstance(payload, dict) or "product_type" not in payload:
                raise SpecialistDenied("Malformed specialist work product")
            raw_proposals = payload.get("hypothesis_proposals", [])
            proposals = [
                item
                for item in raw_proposals
                if isinstance(item, dict)
                and str(item.get("endpoint") or "").strip()
                and str(item.get("proposal") or "").strip()
            ] if isinstance(raw_proposals, list) else []
            unknowns = list(payload.get("unknowns", []))
            if raw_proposals and not proposals and not unknowns:
                unknowns = [
                    "specialist proposal lacked a concrete endpoint or claim context"
                ]
            if proposals:
                # Reference each adaptive action by product_id. Referencing the
                # feature_id collided under the unique (engagement, action_type,
                # reference_id) index: a second specialist product for the same
                # feature was attached to the first product's action and its
                # proposals were lost.
                action = self.store.create_adaptive_action(
                    engagement_id,
                    action_type="SPECIALIST_FOLLOW_UP",
                    reference_id=product_id,
                    hypothesis_id=None,
                    rationale=(
                        "Specialist work product proposed a bounded follow-up "
                        "investigation action."
                    ),
                    payload={
                        "product_id": product_id,
                        "specialist_id": product["specialist_id"],
                        "product_type": payload["product_type"],
                        "proposals": proposals,
                        "advisory_only": True,
                    },
                )
                decision = "CONVERTED_TO_ADVISORY_FOLLOW_UP"
                action_id = str(action["action_id"])
            elif unknowns:
                action = self.store.create_adaptive_action(
                    engagement_id,
                    action_type="SPECIALIST_UNKNOWN",
                    reference_id=product_id,
                    hypothesis_id=None,
                    rationale=(
                        "Specialist work product identified unresolved context; "
                        "no vulnerability conclusion was created."
                    ),
                    payload={
                        "product_id": product_id,
                        "specialist_id": product["specialist_id"],
                        "product_type": payload["product_type"],
                        "unknowns": unknowns,
                    },
                )
                decision = "RECORDED_UNRESOLVED_CONTEXT"
                action_id = str(action["action_id"])
            else:
                action_id = None
                decision = "NO_FOLLOW_UP_REQUIRED"
            consumed.append(
                self.store.consume_specialist_work_product(
                    product_id,
                    decision=decision,
                    follow_up_action_id=action_id,
                )
            )
        return consumed


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()
