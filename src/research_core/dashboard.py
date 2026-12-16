"""Local researcher dashboard/command service. It is not an HTTP server."""
from __future__ import annotations

import html
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from research_core.domain import EngagementState
from research_core.feature_review import compare_feature_reviews
from research_core.risk import finding_subclass, risk_band_for_finding
from research_core.store import Store


def _payload_hypothesis_ids(action: dict[str, object]) -> set[str]:
    """The hypothesis ids an adaptive action refers to.

    Parsed once per action, not once per comparison. The previous expression called
    `json.loads` inside a triple-nested loop -- per hypothesis, per action, per
    investigation -- which came to roughly 142,000 parses for a graph with 167
    hypotheses and 51 actions. That is what made the Overview take ten seconds.
    """
    ids: set[str] = set()
    primary = str(action.get("hypothesis_id") or "").strip()
    if primary:
        ids.add(primary)
    raw = action.get("payload_json")
    if isinstance(raw, str) and raw.strip():
        try:
            payload = json.loads(raw)
        except (TypeError, ValueError):
            # A malformed payload must not hide the action: its primary id still
            # counts, and a broken payload is a data defect, not a page failure.
            return ids
        if isinstance(payload, dict):
            extra = payload.get("hypothesis_ids")
            if isinstance(extra, list):
                ids.update(str(item) for item in extra if str(item).strip())
    return ids


def _open_proposals_for(
    investigation_id: object,
    adaptive_actions: list[dict[str, object]],
    hypotheses: list[dict[str, object]],
) -> int:
    """How many open split/merge proposals belong to one investigation.

    Computed from pre-indexed sets rather than by scanning every hypothesis for every
    action. The answer is identical; the cost is linear in the records instead of
    cubic.
    """
    by_investigation: dict[str, set[str]] = {}
    for hypothesis in hypotheses:
        key = str(hypothesis.get("investigation_id") or "")
        by_investigation.setdefault(key, set()).add(
            str(hypothesis.get("hypothesis_id") or "")
        )
    own = by_investigation.get(str(investigation_id), set())
    if not own:
        return 0
    count = 0
    for action in adaptive_actions:
        if action.get("action_type") not in {"SPLIT_PROPOSAL", "MERGE_PROPOSAL"}:
            continue
        if _payload_hypothesis_ids(action) & own:
            count += 1
    return count


class DashboardService:
    def __init__(
        self,
        store: Store,
        reporting: object | None = None,
        learning_advisor: object | None = None,
        taxonomy: object | None = None,
        coverage: object | None = None,
        playbooks: object | None = None,
        research_workflow: object | None = None,
        stateful: object | None = None,
        auth: object | None = None,
        rest_api: object | None = None,
        graphql: object | None = None,
        sensitive_data: object | None = None,
        campaign: object | None = None,
        handoff: object | None = None,
        campaign_loop: object | None = None,
        mailbox: object | None = None,
        test_accounts: object | None = None,
        adapters: object | None = None,
        class_readiness: object | None = None,
        provider_readiness: object | None = None,
        notifications: object | None = None,
        scheduler: object | None = None,
        specialists: object | None = None,
        lead_intelligence: object | None = None,
        researcher_handoff: object | None = None,
        capability_matrix: object | None = None,
    ):
        self.store = store
        self.reporting = reporting
        self.learning_advisor = learning_advisor
        self.taxonomy = taxonomy
        self.coverage = coverage
        self.playbooks = playbooks
        self.research_workflow = research_workflow
        self.stateful = stateful
        self.auth = auth
        self.rest_api = rest_api
        self.graphql = graphql
        self.sensitive_data = sensitive_data
        self.campaign = campaign
        self.handoff = handoff
        self.campaign_loop = campaign_loop
        self.mailbox = mailbox
        self.test_accounts = test_accounts
        self.adapters = adapters
        self.class_readiness = class_readiness
        self.provider_readiness = provider_readiness
        self.notifications = notifications
        self.scheduler = scheduler
        self.specialists = specialists
        self.lead_intelligence = lead_intelligence
        self.researcher_handoff = researcher_handoff
        self.capability_matrix = capability_matrix
        # Optional: the host session bridge. Present when the Dashboard is served in a
        # process that can identify its host session; absent otherwise, in which case
        # the page says no session is bound rather than guessing at one.
        self.session_binder: object | None = None

    def summary(self, engagement_id: str) -> dict[str, object]:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")
        program = self.store.get_program_for_engagement(engagement_id)
        assets = self.store.list_assets(engagement_id)
        applications = self.store.list_applications(engagement_id)
        features = self.store.list_features(engagement_id)
        investigations = self.store.list_feature_investigations(engagement_id)
        hypotheses = self.store.list_hypotheses(engagement_id)
        attempts = self.store.list_test_attempts(engagement_id)
        findings = self.store.list_findings(engagement_id)
        reports = self.store.list_reports(engagement_id)
        approvals = self.pending_approvals(engagement_id)
        evidence = self.store.list_evidence(engagement_id)
        knowledge = self.store.list_knowledge_items(engagement_id)
        sessions = self.store.list_browser_sessions(engagement_id)
        events = self.store.list_system_events(engagement_id)
        test_plans = self.store.list_test_plans(engagement_id)
        tasks = self.store.list_agent_tasks(engagement_id)
        task_counts: dict[str, int] = {}
        for task in tasks:
            task_counts[str(task["state"])] = task_counts.get(str(task["state"]), 0) + 1
        adaptive_actions = [
            item
            for item in self.store.list_adaptive_actions(engagement_id)
            if item["status"] == "PROPOSED"
        ]
        open_objections = [
            item
            for finding in findings
            for item in self.store.list_critic_objections(
                str(finding["finding_id"])
            )
            if item["status"] == "OPEN"
        ]
        learning_feedback = self.store.list_engagement_knowledge_feedback(
            engagement_id
        )[:20]
        recovery_tasks = [
            item
            for item in tasks
            if item["state"] in {"BLOCKED", "FAILED", "RUNNING"}
        ]
        if self.stateful is not None:
            self.stateful.ensure_seeded(engagement_id)
        if self.auth is not None:
            self.auth.ensure_seeded(engagement_id)
        host_activity: dict[str, object] = {}
        if self.session_binder is not None:
            try:
                host_activity = self.session_binder.activity(engagement_id)
            except Exception as exc:  # noqa: BLE001 - a host probe must not break the page
                # The Dashboard must render even when the host integration fails: the
                # persisted research state is the product, and a broken probe is a
                # broken probe, not a reason to show nothing.
                host_activity = {
                    "bindings": [],
                    "confirmed": 0,
                    "stale": 0,
                    "active_work": [],
                    "working_directory": "",
                    "host_reachable": False,
                    "error": type(exc).__name__,
                }
        hypotheses_by_id = {
            str(item["hypothesis_id"]): item for item in hypotheses
        }
        return {
            "host_activity": host_activity,
            "engagement": {
                "engagement_id": engagement.engagement_id,
                "name": engagement.name,
                "state": engagement.state.value,
                "policy_version": engagement.policy_version,
                "policy_approved": engagement.policy_approved,
                "evidence_freshness_days": self.store.get_evidence_freshness_days(
                    engagement_id
                ),
            },
            "program": program,
            "counts": {
                "assets": len(assets),
                "applications": len(applications),
                "features": len(features),
                "investigations": len(investigations),
                "hypotheses": len(hypotheses),
                "test_attempts": len(attempts),
                "findings": len(findings),
                "reports": len(reports),
                "evidence": len(evidence),
                "knowledge": len(knowledge),
                "browser_sessions": len(sessions),
                "system_events": len(events),
                "pending_approvals": len(approvals),
            },
            "readiness": self._readiness(engagement_id),
            "recent_system_events": [
                {
                    "event_type": item["event_type"],
                    "aggregate": f"{item['aggregate_type']}:{item['aggregate_id']}",
                    "occurred_at": item["occurred_at"],
                }
                for item in events[-10:]
            ],
            "kill_switch": self.store.control_state(),
            "pending_approvals": approvals,
            "research_in_progress": [
                {
                    "investigation_id": item["investigation_id"],
                    "feature_id": item["feature_id"],
                    "state": item["state"],
                }
                for item in investigations
                if item["state"] not in {"CLOSED", "COMPLETED"}
            ],
            "investigation_details": [
                {
                    "investigation_id": item["investigation_id"],
                    "feature_id": item["feature_id"],
                    "feature_name": (
                        self.store.get_feature(str(item["feature_id"])) or {}
                    ).get("name", ""),
                    "state": item["state"],
                    "review_outcome": item.get("review_outcome"),
                    "review_rationale": item.get("review_rationale"),
                    "review_history": [
                        {
                            "review_id": review["review_id"],
                            "version": review["version"],
                            "outcome": review["outcome"],
                            "gaps": json.loads(str(review["gaps_json"])),
                            "created_at": review["created_at"],
                        }
                        for review in self.store.list_feature_review_records(
                            str(item["investigation_id"])
                        )
                    ],
                    "latest_review": (
                        {
                            "review_id": latest["review_id"],
                            "version": latest["version"],
                            "outcome": latest["outcome"],
                            "checks": json.loads(str(latest["checks_json"])),
                            "gaps": json.loads(str(latest["gaps_json"])),
                            "evolution_proposals": json.loads(
                                str(latest["evolution_proposals_json"])
                            ),
                            "created_at": latest["created_at"],
                        }
                        if (
                            latest := self.store.latest_feature_review_record(
                                str(item["investigation_id"])
                            )
                        )
                        is not None
                        else None
                    ),
                    "review_comparison": compare_feature_reviews(
                        self.store.list_feature_review_records(
                            str(item["investigation_id"])
                        )
                    ),
                    "methodology_findings": [
                        {
                            "finding_id": finding["finding_id"],
                            "methodology": finding["methodology"],
                            "source_quality": finding["source_quality"],
                            "external_access": bool(finding["external_access"]),
                        }
                        for finding in self.store.list_methodology_research_findings(
                            engagement_id,
                            investigation_id=str(item["investigation_id"]),
                        )
                    ],
                    "hypothesis_count": sum(
                        1
                        for hypothesis in hypotheses
                        if hypothesis["investigation_id"] == item["investigation_id"]
                    ),
                    "open_proposals": _open_proposals_for(
                        item["investigation_id"], adaptive_actions, hypotheses
                    ),
                }
                for item in investigations
            ],
            "hypothesis_lineage": [
                {
                    "source": item["source_hypothesis_id"],
                    "target": item["target_hypothesis_id"],
                    "relationship": item["relationship"],
                    "rationale": item["rationale"],
                }
                for item in self.store.list_hypothesis_lineage(engagement_id)
            ],
            "applications": [
                {
                    "application_id": item["application_id"],
                    "name": item["name"],
                    "technology": item["technology"],
                    "feature_count": sum(
                        1 for feature in features
                        if feature["application_id"] == item["application_id"]
                    ),
                }
                for item in applications
            ],
            "hypothesis_details": [
                {
                    "hypothesis_id": item["hypothesis_id"],
                    "title": item["title"],
                    "claim": item["claim"],
                    "mode": item["mode"],
                    "confidence": item["confidence"],
                    "lifecycle": item["lifecycle"],
                    "conclusion": item["conclusion"],
                    "version": item["version"],
                    "feature_id": item["feature_id"],
                    "investigation_id": item["investigation_id"],
                    "evidence_ids": json.loads(str(item["evidence_ids_json"])),
                    "claim_scope": json.loads(
                        str(item.get("claim_scope_json") or "{}")
                    ),
                    "conclusion_verifications": [
                        {
                            "verification_id": verification["verification_id"],
                            "outcome": verification["outcome"],
                            "rationale": verification["rationale"],
                            "verifier_kind": verification["verifier_kind"],
                            "provider": verification["provider"],
                            "created_at": verification["created_at"],
                        }
                        for verification in self.store.list_conclusion_verifications(
                            str(item["hypothesis_id"])
                        )
                    ],
                }
                for item in hypotheses
            ],
            "hypothesis_versions": [
                {
                    "hypothesis_id": item["hypothesis_id"],
                    "version": item["version"],
                    "claim": item["claim"],
                    "lifecycle": item["lifecycle"],
                    "conclusion": item["conclusion"],
                    "rationale": item["rationale"],
                    "recorded_at": item["recorded_at"],
                }
                for hypothesis in hypotheses
                for item in self.store.list_hypothesis_versions(
                    str(hypothesis["hypothesis_id"])
                )
            ],
            "test_plan_details": [
                {
                    "test_plan_id": item["test_plan_id"],
                    "hypothesis_id": item["hypothesis_id"],
                    "objective": item["objective"],
                }
                for item in test_plans
            ],
            "attempt_details": [
                {
                    "test_attempt_id": item["test_attempt_id"],
                    "hypothesis_id": item["hypothesis_id"],
                    "result": item.get("result") or item.get("classification") or "",
                }
                for item in attempts
            ],
            "task_counts": task_counts,
            "task_details": [
                {
                    "task_id": item["task_id"],
                    "task_type": item["task_type"],
                    "role": item["role"],
                    "state": item["state"],
                }
                for item in tasks[-30:]
            ],
            "evidence_details": [
                {
                    "evidence_id": item["evidence_id"],
                    "evidence_type": item["evidence_type"],
                    "sha256": item["sha256"],
                    "byte_length": item["byte_length"],
                    "captured_at": item["captured_at"],
                }
                for item in evidence
            ],
            "finding_details": [
                {
                    "finding_id": item["finding_id"],
                    "hypothesis_id": item["hypothesis_id"],
                    "title": item["title"],
                    "vulnerability_class": item["vulnerability_class"],
                    "qualification": item["qualification"],
                    "subclass_id": finding_subclass(
                        item, hypotheses_by_id.get(str(item.get("hypothesis_id") or ""))
                    ),
                    "risk": risk_band_for_finding(
                        item, hypotheses_by_id.get(str(item.get("hypothesis_id") or ""))
                    ),
                }
                for item in findings
            ],
            "report_details": [
                {
                    **{
                        "report_id": item["report_id"],
                        "finding_id": item["finding_id"],
                        "title": item["title"],
                        "lifecycle": item["lifecycle"],
                        "profile": item.get("profile", "default"),
                        "revision_count": len(
                            self.store.list_report_revisions(
                                str(item["report_id"])
                            )
                        ),
                        "immutable": item["lifecycle"] == "SUBMITTED",
                    },
                    **(
                        {
                            "readiness": self.reporting.status(
                                str(item["report_id"])
                            )["readiness"],
                            "profile_validation": self.reporting.status(
                                str(item["report_id"])
                            )["profile_validation"],
                        }
                        if self.reporting is not None
                        else {}
                    ),
                }
                for item in reports
            ],
            "knowledge_details": [
                {
                    "knowledge_id": item["knowledge_id"],
                    "layer": item["layer"],
                    "title": item["title"],
                    "confidence": item["confidence"],
                    **(
                        self.learning_advisor.explain(str(item["knowledge_id"]))
                        if self.learning_advisor is not None
                        else {}
                    ),
                }
                for item in knowledge[-20:]
            ],
            "adaptive_actions": [
                {
                    "action_id": item["action_id"],
                    "action_type": item["action_type"],
                    "reference_id": item["reference_id"],
                    "hypothesis_id": item["hypothesis_id"],
                    "status": item["status"],
                    "rationale": item["rationale"],
                    "payload": json.loads(str(item.get("payload_json") or "{}")),
                }
                for item in adaptive_actions
            ],
            "open_objections": [
                {
                    "objection_id": item["objection_id"],
                    "finding_id": item["finding_id"],
                    "category": item["category"],
                    "claim": item["claim"],
                    "reason": item["reason"],
                    "recommended_resolution": item["recommended_resolution"],
                }
                for item in open_objections
            ],
            "blind_spot_findings": [
                {
                    "finding_id": item["finding_id"],
                    "feature_id": item["feature_id"],
                    "opportunity": item["opportunity"],
                    "source_quality": item["source_quality"],
                    "external_access": bool(item["external_access"]),
                }
                for item in self.store.list_blind_spot_findings(engagement_id)
            ],
            "synthesis_reports": [
                {
                    "report_id": item["report_id"],
                    "created_at": item["created_at"],
                }
                for item in self.store.list_synthesis_reports(engagement_id)
            ],
            "test_plan_refinements": [
                {
                    "refinement_id": refinement["refinement_id"],
                    "test_plan_id": refinement["test_plan_id"],
                    "hypothesis_id": refinement["hypothesis_id"],
                    "research_finding_ids": json.loads(
                        str(refinement["research_finding_ids_json"])
                    ),
                    "rationale": refinement["rationale"],
                }
                for plan in test_plans
                for refinement in self.store.list_test_plan_refinements(
                    str(plan["test_plan_id"])
                )
            ],
            "taxonomy_summary": (
                {
                    dimension: len(
                        self.taxonomy.list_entries(dimension=dimension)
                    )
                    for dimension in (
                        "VULNERABILITY_CLASS",
                        "ATTACK_SURFACE",
                        "ROOT_CAUSE",
                        "IMPACT",
                    )
                }
                if self.taxonomy is not None
                else {}
            ),
            "coverage_vectors": (
                self.coverage.list_vectors() if self.coverage is not None else []
            ),
            "coverage_evidence_links": (
                self.coverage.list_evidence_links(engagement_id=engagement_id)
                if self.coverage is not None
                else []
            ),
            "playbooks": (
                self.playbooks.list_playbooks() if self.playbooks is not None else []
            ),
            "playbook_selections": (
                self.playbooks.list_selection_events(engagement_id)
                if self.playbooks is not None
                else []
            ),
            "research_needs": (
                self.research_workflow.list_needs(engagement_id)
                if self.research_workflow is not None
                else []
            ),
            "research_proposals": (
                self.research_workflow.list_proposals(engagement_id)
                if self.research_workflow is not None
                else []
            ),
            "workflow_resources": (
                self.stateful.list_resources(engagement_id)
                if self.stateful is not None
                else []
            ),
            "workflow_events": (
                self.stateful.list_workflow_events(engagement_id)[-20:]
                if self.stateful is not None
                else []
            ),
            "synthetic_files": (
                self.stateful.list_files(engagement_id)
                if self.stateful is not None
                else []
            ),
            "synthetic_file_events": (
                self.stateful.list_file_events(engagement_id)[-20:]
                if self.stateful is not None
                else []
            ),
            "processing_jobs": (
                self.stateful.list_processing_jobs(engagement_id)
                if self.stateful is not None
                else []
            ),
            "auth_accounts": (
                self.auth.list_accounts(engagement_id)
                if self.auth is not None
                else []
            ),
            "auth_sessions": (
                self.auth.list_sessions(engagement_id)
                if self.auth is not None
                else []
            ),
            "auth_attempts": (
                self.auth.list_attempts(engagement_id)[-20:]
                if self.auth is not None
                else []
            ),
            "rest_authorization_matrix": (
                self.rest_api.authorization_matrix(engagement_id)
                if self.rest_api is not None
                else []
            ),
            "graphql_schema": (
                self.graphql.schema_summary()
                if self.graphql is not None
                else {}
            ),
            "sensitive_data_observations": (
                self.sensitive_data.list_observations(engagement_id)
                if self.sensitive_data is not None
                else []
            ),
            "campaigns": (
                self.campaign.list_campaigns(engagement_id)
                if self.campaign is not None
                else []
            ),
            "recon_handoff": (
                self.handoff.latest(engagement_id)
                if self.handoff is not None
                else None
            ),
            "recon_handoffs": (
                self.handoff.list_handoffs(engagement_id)
                if self.handoff is not None
                else []
            ),
            "researcher_handoff": (
                self.researcher_handoff.build(engagement_id)
                if self.researcher_handoff is not None
                else None
            ),
            "campaign_decisions": (
                self.campaign.decisions(
                    str(
                        self.campaign.list_campaigns(engagement_id)[-1][
                            "campaign_id"
                        ]
                    )
                )
                if self.campaign is not None
                and self.campaign.list_campaigns(engagement_id)
                else []
            ),
            "campaign_loop": (
                self.store.latest_campaign_loop(engagement_id)
                if self.campaign_loop is not None
                else None
            ),
            "in_flight_operations": self.store.list_in_flight_operations(
                engagement_id
            ),
            "mailbox_aliases": (
                self.mailbox.identities.list_aliases(engagement_id)
                if self.mailbox is not None
                else []
            ),
            "mailbox_messages": (
                self.mailbox.list_messages(engagement_id)
                if self.mailbox is not None
                else []
            ),
            "test_accounts": (
                self.test_accounts.list_accounts(engagement_id)
                if self.test_accounts is not None
                else []
            ),
            "adapter_health": (
                self.adapters.health() if self.adapters is not None else []
            ),
            "mock_exit_boundary": (
                self.adapters.assert_mock_only()
                if self.adapters is not None
                else {}
            ),
            "class_readiness": (
                self.class_readiness.summary()
                if self.class_readiness is not None
                else {}
            ),
            "capability_matrix": (
                self.capability_matrix.build()
                if self.capability_matrix is not None
                else {}
            ),
            "provider_readiness": (
                self.provider_readiness.status()
                if self.provider_readiness is not None
                else {}
            ),
            "notifications": (
                self.notifications.summary(engagement_id)
                if self.notifications is not None
                else {}
            ),
            "scheduler": (
                self.scheduler.status(engagement_id)
                if self.scheduler is not None
                else {}
            ),
            "lead_lifecycle": [
                {
                    "lead_id": item["lead_id"],
                    "title": item["title"],
                    "lifecycle": item["lead_lifecycle"],
                    "hypothesis_id": item["hypothesis_id"],
                    "finding_id": item["finding_id"],
                    "report_id": item["report_id"],
                    "hypotheses": [
                        link["hypothesis_id"]
                        for link in self.store.list_lead_hypotheses(
                            str(item["lead_id"])
                        )
                    ],
                }
                for item in self.store.list_leads(engagement_id)
            ],
            "specialists": (
                {
                    "definitions": self.specialists.definitions(),
                    "assignments": self.specialists.list_assignments(
                        engagement_id
                    ),
                    "work_products": self.specialists.list_work_products(
                        engagement_id
                    ),
                }
                if self.specialists is not None
                else {}
            ),
            "learning_feedback": [
                {
                    "feedback_id": item["feedback_id"],
                    "knowledge_id": item["knowledge_id"],
                    "decision": item["decision"],
                    "reason": item["reason"],
                    "created_at": item["created_at"],
                }
                for item in learning_feedback
            ],
            "recovery_tasks": [
                {
                    "task_id": item["task_id"],
                    "task_type": item["task_type"],
                    "state": item["state"],
                }
                for item in recovery_tasks
            ],
            "approval_details": [
                {
                    "approval_id": item["approval_id"],
                    "operation_id": item["operation_id"],
                    "policy_version": item["policy_version"],
                    "operation_fingerprint": item["operation_fingerprint"],
                    "request": item["request_json"],
                    "requested_at": item["requested_at"],
                    "expires_at": item["expires_at"],
                }
                for item in approvals
            ],
        }

    def _readiness(self, engagement_id: str) -> dict[str, object]:
        from research_core.readiness import ReconReadiness

        return ReconReadiness(self.store).evaluate(engagement_id)

    def export_json(self, engagement_id: str, output_path: Path) -> Path:
        import json

        summary = self.summary(engagement_id)
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(summary, indent=2, sort_keys=True, default=str),
            encoding="utf-8",
        )
        os.chmod(output, 0o600)
        return output

    def export_html(self, engagement_id: str, output_path: Path) -> Path:
        summary = self.summary(engagement_id)
        counts = summary["counts"]
        engagement = summary["engagement"]
        program = summary["program"]
        program_name = program["name"] if program else "Not onboarded"
        rows = "\n".join(
            f"<tr><th>{html.escape(str(key))}</th><td>{html.escape(str(value))}</td></tr>"
            for key, value in counts.items()
        )
        readiness = summary["readiness"]
        readiness_reasons = readiness["reasons"] or ["Coverage checks passed."]
        readiness_rows = "\n".join(
            f"<li>{html.escape(str(reason))}</li>" for reason in readiness_reasons
        )
        event_rows = "\n".join(
            "<tr><td>{type}</td><td>{aggregate}</td><td>{when}</td></tr>".format(
                type=html.escape(str(item["event_type"])),
                aggregate=html.escape(str(item["aggregate"])),
                when=html.escape(str(item["occurred_at"])),
            )
            for item in reversed(summary["recent_system_events"])
        ) or '<tr><td colspan="3">No system events recorded.</td></tr>'
        investigation_rows = "\n".join(
            "<tr><td>{feature}</td><td>{state}</td></tr>".format(
                feature=html.escape(str(item["feature_id"])),
                state=html.escape(str(item["state"])),
            )
            for item in summary["research_in_progress"]
        ) or '<tr><td colspan="2">No open investigations.</td></tr>'
        hypothesis_rows = "\n".join(
            "<tr><td>{title}</td><td>{mode}</td><td>{confidence}</td>"
            "<td>{lifecycle}</td><td>{conclusion}</td></tr>".format(
                title=html.escape(str(item["title"])),
                mode=html.escape(str(item["mode"])),
                confidence=html.escape(str(item["confidence"])),
                lifecycle=html.escape(str(item["lifecycle"])),
                conclusion=html.escape(str(item["conclusion"])),
            )
            for item in summary["hypothesis_details"]
        ) or '<tr><td colspan="5">No hypotheses.</td></tr>'
        task_rows = "\n".join(
            "<tr><td>{task_type}</td><td>{role}</td><td>{state}</td></tr>".format(
                task_type=html.escape(str(item["task_type"])),
                role=html.escape(str(item["role"])),
                state=html.escape(str(item["state"])),
            )
            for item in summary["task_details"]
        ) or '<tr><td colspan="3">No Agent tasks.</td></tr>'
        finding_rows = "\n".join(
            "<tr><td>{title}</td><td>{vulnerability_class}</td>"
            "<td>{qualification}</td></tr>".format(
                title=html.escape(str(item["title"])),
                vulnerability_class=html.escape(str(item["vulnerability_class"])),
                qualification=html.escape(str(item["qualification"])),
            )
            for item in summary["finding_details"]
        ) or '<tr><td colspan="3">No findings.</td></tr>'
        report_rows = "\n".join(
            "<tr><td>{title}</td><td>{lifecycle}</td></tr>".format(
                title=html.escape(str(item["title"])),
                lifecycle=html.escape(str(item["lifecycle"])),
            )
            for item in summary["report_details"]
        ) or '<tr><td colspan="2">No reports.</td></tr>'
        application_rows = "\n".join(
            "<tr><td>{name}</td><td>{technology}</td><td>{feature_count}</td></tr>".format(
                name=html.escape(str(item["name"])),
                technology=html.escape(str(item["technology"])),
                feature_count=html.escape(str(item["feature_count"])),
            )
            for item in summary["applications"]
        ) or '<tr><td colspan="3">No applications.</td></tr>'
        approval_rows = "\n".join(
            "<tr><td>{op}</td><td>{version}</td><td>{expires}</td></tr>".format(
                op=html.escape(str(item["operation_id"])),
                version=html.escape(str(item["policy_version"])),
                expires=html.escape(str(item["expires_at"])),
            )
            for item in summary["approval_details"]
        ) or '<tr><td colspan="3">No pending approvals.</td></tr>'
        objection_rows = "\n".join(
            "<tr><td>{category}</td><td>{claim}</td><td>{reason}</td></tr>".format(
                category=html.escape(str(item["category"])),
                claim=html.escape(str(item["claim"])),
                reason=html.escape(str(item["reason"])),
            )
            for item in summary["open_objections"]
        ) or '<tr><td colspan="3">No open Critic objections.</td></tr>'
        adaptive_rows = "\n".join(
            "<tr><td>{action_type}</td><td>{reference_id}</td><td>{rationale}</td></tr>".format(
                action_type=html.escape(str(item["action_type"])),
                reference_id=html.escape(str(item["reference_id"])),
                rationale=html.escape(str(item["rationale"])),
            )
            for item in summary["adaptive_actions"]
        ) or '<tr><td colspan="3">No proposed adaptive actions.</td></tr>'
        feedback_rows = "\n".join(
            "<tr><td>{decision}</td><td>{knowledge_id}</td><td>{reason}</td></tr>".format(
                decision=html.escape(str(item["decision"])),
                knowledge_id=html.escape(str(item["knowledge_id"])),
                reason=html.escape(str(item["reason"])),
            )
            for item in summary["learning_feedback"]
        ) or '<tr><td colspan="3">No learning feedback.</td></tr>'
        recovery_rows = "\n".join(
            "<tr><td>{task_type}</td><td>{state}</td></tr>".format(
                task_type=html.escape(str(item["task_type"])),
                state=html.escape(str(item["state"])),
            )
            for item in summary["recovery_tasks"]
        ) or '<tr><td colspan="2">No failed or blocked tasks.</td></tr>'
        document = f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Zetsu mock dashboard</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #111; }}
table {{ border-collapse: collapse; min-width: 24rem; }}
th, td {{ border: 1px solid #bbb; padding: .35rem .6rem; text-align: left; }}
.banner {{ background: #fff3cd; padding: .75rem; border: 1px solid #d4a72c; }}
</style></head>
<body>
<h1>Zetsu — local mock dashboard</h1>
<p class="banner">Mock-only view. No live target is contacted. Raw Evidence and
credentials are not included in this export.</p>
<h2>{html.escape(str(engagement['name']))}</h2>
<table>
<tr><th>Engagement state</th><td>{html.escape(str(engagement['state']))}</td></tr>
<tr><th>Program</th><td>{html.escape(str(program_name))}</td></tr>
<tr><th>Policy version</th><td>{html.escape(str(engagement['policy_version']))}</td></tr>
<tr><th>Kill switch</th><td>{html.escape(str(summary['kill_switch']['kill_switch_active']))}</td></tr>
{rows}
</table>
<h2>Recon readiness</h2>
<p><strong>{html.escape(str(readiness['state']))}</strong> — ready: {html.escape(str(readiness['ready']))}</p>
<ul>{readiness_rows}</ul>
<h2>Applications</h2>
<table><tr><th>Name</th><th>Technology</th><th>Features</th></tr>{application_rows}</table>
<h2>Open investigations</h2>
<table><tr><th>Feature</th><th>State</th></tr>{investigation_rows}</table>
<h2>Hypotheses</h2>
<table><tr><th>Title</th><th>Mode</th><th>Confidence</th><th>Lifecycle</th><th>Conclusion</th></tr>{hypothesis_rows}</table>
<h2>Agent tasks</h2>
<table><tr><th>Task type</th><th>Role</th><th>State</th></tr>{task_rows}</table>
<h2>Findings</h2>
<table><tr><th>Title</th><th>Class</th><th>Qualification</th></tr>{finding_rows}</table>
<h2>Reports</h2>
<table><tr><th>Title</th><th>Lifecycle</th></tr>{report_rows}</table>
<h2>Approval Center</h2>
<table><tr><th>Operation</th><th>Policy version</th><th>Expires</th></tr>{approval_rows}</table>
<h2>Open Critic objections</h2>
<table><tr><th>Category</th><th>Claim</th><th>Reason</th></tr>{objection_rows}</table>
<h2>Proposed adaptive actions</h2>
<table><tr><th>Action</th><th>Reference</th><th>Rationale</th></tr>{adaptive_rows}</table>
<h2>Learning feedback</h2>
<table><tr><th>Decision</th><th>Knowledge</th><th>Reason</th></tr>{feedback_rows}</table>
<h2>Failed, blocked, or running tasks</h2>
<table><tr><th>Task type</th><th>State</th></tr>{recovery_rows}</table>
<h2>Recent system events</h2>
<table><tr><th>Event</th><th>Aggregate</th><th>Occurred at</th></tr>{event_rows}</table>
<p>Generated at {html.escape(datetime.now(timezone.utc).isoformat())}.</p>
</body></html>
"""
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(document, encoding="utf-8")
        os.chmod(output, 0o600)
        return output

    def pending_approvals(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM approvals
                WHERE engagement_id = ? AND state = 'PENDING'
                ORDER BY requested_at
                """,
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def command(self, engagement_id: str, command: str) -> dict[str, object]:
        normalized = command.strip().lower()
        self.store.record_event(
            engagement_id,
            "RESEARCHER_COMMAND_RECORDED",
            {"command": command, "normalized": normalized},
        )
        if normalized == "status":
            return {"accepted": True, "result": self.summary(engagement_id)}
        if normalized in {"campaign", "campaign status"}:
            return {
                "accepted": True,
                "result": {
                    "loop": self.store.latest_campaign_loop(engagement_id),
                    "campaigns": [
                        {
                            "campaign_id": item["campaign_id"],
                            "round_number": item["round_number"],
                            "status": item["status"],
                            "stop_reason": item.get("stop_reason"),
                        }
                        for item in self.store.list_campaigns(engagement_id)
                    ],
                    "in_flight_operations": self.store.list_in_flight_operations(
                        engagement_id
                    ),
                },
            }
        if normalized in {"scheduler", "scheduler status"}:
            return {
                "accepted": True,
                "result": (
                    self.scheduler.status(engagement_id)
                    if self.scheduler is not None
                    else {"jobs": []}
                ),
            }
        if normalized in {"notifications", "notification status"}:
            return {
                "accepted": True,
                "result": (
                    self.notifications.summary(engagement_id)
                    if self.notifications is not None
                    else {}
                ),
            }
        if normalized.startswith("acknowledge-notification "):
            notification_id = command.split(" ", 1)[1].strip()
            if self.notifications is None:
                return {"accepted": False, "reason": "Notifications unavailable"}
            try:
                result = self.notifications.acknowledge(
                    notification_id, acknowledged_by="local-researcher"
                )
            except (KeyError, ValueError) as exc:
                return {"accepted": False, "reason": str(exc)}
            return {"accepted": True, "result": result}
        if normalized in {"handoff", "handoff build", "prepare handoff"}:
            handoff = getattr(self, "handoff", None)
            if handoff is None:
                return {"accepted": False, "reason": "Recon handoff is unavailable"}
            return {"accepted": True, "result": handoff.build(engagement_id)}
        if normalized in {"campaign run", "run campaign"}:
            if self.campaign_loop is None:
                return {"accepted": False, "reason": "Campaign loop is unavailable"}
            orchestrator = getattr(self, "orchestrator", None)
            if orchestrator is None:
                return {
                    "accepted": False,
                    "reason": "The bounded campaign loop needs the Orchestrator; "
                    "no plan executor is wired",
                }
            return {
                "accepted": True,
                "result": self.campaign_loop.run(
                    engagement_id,
                    execute_read_only_plan=orchestrator._execute_campaign_plan,
                    max_rounds=1,
                    max_actions=3,
                ),
            }
        if normalized in {"campaign pause", "pause campaign"}:
            if self.campaign_loop is None:
                return {"accepted": False, "reason": "Campaign loop is unavailable"}
            return {
                "accepted": True,
                "result": self.campaign_loop.pause(
                    engagement_id, reason="Researcher dashboard campaign pause command."
                ),
            }
        if normalized in {"campaign resume", "resume campaign"}:
            if self.campaign_loop is None:
                return {"accepted": False, "reason": "Campaign loop is unavailable"}
            return {
                "accepted": True,
                "result": self.campaign_loop.resume(
                    engagement_id, reason="Researcher dashboard campaign resume command."
                ),
            }
        if normalized in {"campaign stop", "stop campaign"}:
            if self.campaign_loop is None:
                return {"accepted": False, "reason": "Campaign loop is unavailable"}
            return {
                "accepted": True,
                "result": self.campaign_loop.stop(
                    engagement_id, reason="Researcher dashboard campaign stop command."
                ),
            }
        if normalized.startswith("reprioritize "):
            hypothesis_id = normalized.split(" ", 1)[1].strip()
            hypothesis = self.store.get_hypothesis(hypothesis_id)
            if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
                return {
                    "accepted": False,
                    "reason": "Hypothesis is not in this Engagement",
                }
            action = self.store.create_adaptive_action(
                engagement_id,
                action_type="REPRIORITIZE",
                reference_id=hypothesis_id,
                hypothesis_id=hypothesis_id,
                rationale="Researcher-directed reprioritization.",
                payload={"source": "researcher_command"},
            )
            return {"accepted": True, "result": action}
        if normalized == "pause":
            engagement = self.store.pause_engagement(
                engagement_id, reason="Researcher dashboard pause command."
            )
            return {"accepted": True, "state": engagement.state.value}
        if normalized == "resume":
            engagement = self.store.resume_engagement(
                engagement_id, reason="Researcher dashboard resume command."
            )
            return {"accepted": True, "state": engagement.state.value}
        if normalized == "await-researcher":
            engagement = self.store.await_researcher(
                engagement_id,
                reason="Researcher requested awaiting state.",
                stop_basis="RESEARCHER_REQUEST",
            )
            return {"accepted": True, "state": engagement.state.value}
        if normalized == "complete":
            engagement = self.store.complete_engagement(
                engagement_id, reason="Researcher completed the Engagement."
            )
            return {"accepted": True, "state": engagement.state.value}
        if normalized == "approvals":
            return {
                "accepted": True,
                "result": self.summary(engagement_id)["approval_details"],
            }
        if normalized in {"objections", "critic"}:
            return {
                "accepted": True,
                "result": self.summary(engagement_id)["open_objections"],
            }
        if normalized in {"adaptive", "actions"}:
            return {
                "accepted": True,
                "result": self.summary(engagement_id)["adaptive_actions"],
            }
        if normalized in {"feedback", "learning"}:
            return {
                "accepted": True,
                "result": self.summary(engagement_id)["learning_feedback"],
            }
        if normalized in {"recovery", "tasks"}:
            return {
                "accepted": True,
                "result": self.summary(engagement_id)["recovery_tasks"],
            }
        return {
            "accepted": False,
            "reason": "Command requires structured researcher review; no operation was executed.",
        }
