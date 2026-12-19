"""Canonical architecture requirement registry builder and validator.

The registry is generated from the approved v0.7/v0.8 sources, the existing
feature matrix, the implementation ADRs, and an explicit supplemental list of
atomic subrequirements that do not have standalone requirement IDs in the
architecture prose. Compound requirements are decomposed into stable child IDs.

The three status dimensions are intentionally separate:
  implementation_completeness: COMPLETE | PARTIAL | MISSING | SUPERSEDED
  runtime_status: LOCAL_REAL_IMPLEMENTATION | SYNTHETIC_OR_MOCK |
                  LIVE_INTEGRATION | DISABLED | UNVERIFIED | BLOCKED
  governance_status: APPROVED | DEFERRED_BY_RESEARCHER |
                     REQUIRES_RESEARCHER_DECISION | NOT_APPLICABLE_TO_V1
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

REGISTRY_SCHEMA_VERSION = 1
REGISTRY_FILE = "docs/architecture/architecture-requirement-registry.json"

V07 = "docs/architecture/v0.7_architecture.md"
V08 = "docs/architecture/v0.8_architecture_addendum.md"
MATRIX = "docs/architecture/feature-implementation-matrix.md"
TECH_ADR = "docs/development/technology-decisions.md"
ADR_DIR = "docs/architecture/adr"

IMPLEMENTATION_VALUES = {
    "COMPLETE",
    "PARTIAL",
    "MISSING",
    "SUPERSEDED",
}

# Implementation completeness and operational availability are separate questions
# and were previously conflated: every live-gated capability read as PARTIAL, which
# made "nobody built it" indistinguishable from "built and deliberately dormant".
# This dimension answers only *may it run today, and why not*.
#
#   ACTIVE              the capability runs in the shipped configuration
#   INACTIVE_BY_APPROVED_DESIGN
#                       the implementation is complete and verified, but an
#                       approval decision keeps it switched off; the reason, the
#                       decision, and the enforced restriction are recorded
#   DEFERRED_BY_APPROVED_DESIGN
#                       the implementation itself was deferred by an approval; it
#                       is not merely switched off
#   NOT_OPERATIONAL     the implementation is absent or incomplete, so there is
#                       nothing to activate
UNAVAILABILITY_VALUES = {
    "ACTIVE",
    "INACTIVE_BY_APPROVED_DESIGN",
    "DEFERRED_BY_APPROVED_DESIGN",
    "NOT_OPERATIONAL",
}
RUNTIME_VALUES = {
    "LOCAL_REAL_IMPLEMENTATION",
    "SYNTHETIC_OR_MOCK",
    "LIVE_INTEGRATION",
    "DISABLED",
    "UNVERIFIED",
    "BLOCKED",
}
GOVERNANCE_VALUES = {
    "APPROVED",
    "DEFERRED_BY_RESEARCHER",
    "REQUIRES_RESEARCHER_DECISION",
    "NOT_APPLICABLE_TO_V1",
}

_HEADING = re.compile(r"^### ([A-Z]{2,5}\d{2}) — (.*)$")
_ADR_HEADING = re.compile(r"^## (ADR-\d{3}): (.*)$")
_SECTION = re.compile(r"^## (.+)$")
_MATRIX_ID = re.compile(r"[A-Z][A-Z0-9-]*\d{2}\Z")

_MATRIX_STATUS_MAP = {
    "IMPLEMENTED": "COMPLETE",
    "PARTIALLY_IMPLEMENTED": "PARTIAL",
    "DEFERRED_BY_APPROVED_DECISION": "PARTIAL",
    "BLOCKED_BY_ENVIRONMENT": "MISSING",
    "BLOCKED_BY_MOCK_ONLY": "MISSING",
    "SUPERSEDED": "SUPERSEDED",
}

# Requirements whose runtime is exercised only against synthetic fixtures.
_SYNTHETIC_RUNTIME_PREFIXES = ("RE", "RW")
_SYNTHETIC_RUNTIME_IDS = {
    "RA01",
    "RA04",
    "RA07",
    "AUTH_SURFACE",
    "API_SURFACE",
    "FILE_SURFACE",
}
_BLOCKED_IDS = {"D06"}
_DEFERRED_IDS = {"RWA09"}

# An atomic child can have a narrower runtime than its parent. RA21.03 is the
# "MCP stays disabled" requirement: the parent catalog is real local code, but
# that specific behaviour is a deliberate, enforced disablement.
_ATOMIC_RUNTIME_OVERRIDES: dict[str, str] = {
    "RA21.03": "DISABLED",
}

# Per-requirement prose that must stay truthful even though the matrix row is the
# historical base view. Only used where the generic text would misrepresent the
# actual state.
_ENTRY_TEXT_OVERRIDES: dict[str, dict[str, object]] = {
    "D06": {
        "behavior": (
            "External black-box, authenticated, source-assisted and external "
            "intelligence collection is unavailable: no approved external source "
            "exists, and the external-research adapter refuses instead of "
            "fabricating a result."
        ),
        "remaining_work": (
            "Requires researcher-approved external intelligence sources and an "
            "authorized live collection adapter. Local methodology research is a "
            "synthetic advisory fixture and is explicitly not external research or "
            "application Evidence."
        ),
    },
    # D07/D11/D12 carry specific remaining work because this session worked on
    # them. They override `tests` and `evidence` as well as the prose, so the
    # committed registry stays a pure product of this generator (asserted by
    # tests/test_phase5_registry.py::test_committed_registry_matches_generator).
    "D07": {
        "tests": [
            "test_unreproducible_verification_is_unresolved_not_not_exploitable",
            "test_refuted_finding_cannot_be_upgraded_in_one_step",
            "test_stale_verification_cannot_reconfirm_after_downgrade",
            "test_stale_verification_cannot_be_laundered_through_other_states",
            "test_fresh_verification_allows_recovery",
            "test_unknown_conclusion_is_refused",
            "test_confirmed_hypothesis_requires_a_verification",
            "test_disproven_needs_no_verification",
        ],
        "evidence": [
            "src/research_core/verification.py",
            "src/research_core/research_store.py",
            "docs/testing/defect-registry.md",
        ],
        "remaining_work": (
            "Confirmed/disproven/unresolved are distinct end to end: a failed "
            "verification writes UNRESOLVED (DEF-051); finding qualification is a "
            "guarded lifecycle whose CONFIRMED needs a fresh, evidence-backed, "
            "deterministic verification, with a laundering-proof freshness rule "
            "(DEF-053); hypothesis conclusions require a VERIFIED_POSITIVE "
            "verification for CONFIRMED while DISPROVEN stays cheap (DEF-059); and "
            "the remaining status vocabularies are closed or enumerated (DEF-054, "
            "DEF-055, DEF-060). Remaining: the investigation state machine does not "
            "consume the finding qualification to choose its next step, and roughly "
            "a dozen audit-level status columns are still free text (DEF-060)."
        ),
    },
    "DDR-02": {
        "implementation_completeness": "COMPLETE",
        "runtime_status": "LOCAL_REAL_IMPLEMENTATION",
        "governance_status": "APPROVED",
        "tests": [
            "test_only_an_approver_may_decide",
            "test_unapproved_proposal_cannot_be_applied",
            "test_a_retired_id_still_resolves_for_history",
            "test_a_retired_id_cannot_receive_new_classifications",
            "test_unmapped_observation_becomes_a_proposal",
            "test_overlapping_classification_is_detected",
            "test_alias_pressure_is_detected",
            "test_impact_assessment_reports_blast_radius",
            "test_drafting_does_not_change_the_taxonomy",
            "test_the_full_governance_cycle_runs_from_the_cli",
        ],
        "evidence": [
            "src/research_core/taxonomy_intelligence.py",
            "src/research_core/taxonomy.py",
            "src/research_core/cli.py",
            "tests/test_taxonomy_intelligence.py",
        ],
        "remaining_work": (
            "Decided: subclass IDs are a permanent public identity; change is "
            "versioned, append-only and APPROVER-gated; a deprecated ID still "
            "resolves for history but cannot receive new classifications; an "
            "alias must resolve to a canonical ID and is only applied by "
            "retiring the entry, never by a migration row alone. "
            "`TaxonomyIntelligence` implements the adaptive half: it records "
            "observations, detects unmapped observations, overlapping "
            "classifications and alias pressure, and drafts proposals with "
            "reasoning and a computed blast-radius assessment. Proposals never "
            "mutate the taxonomy; approval and application are separate "
            "authorised acts, and application writes a migration plus retires "
            "the aliased entry. Remaining: multi-user ownership (which role owns "
            "the taxonomy in a deployed team) is still a single-APPROVER model, "
            "and the review panel that would rank competing proposals does not "
            "exist."
        ),
    },
    "DDR-05": {
        "implementation_completeness": "COMPLETE",
        "runtime_status": "LOCAL_REAL_IMPLEMENTATION",
        "governance_status": "APPROVED",
        "tests": [
            "test_all_supported_steps_confirm_the_chain",
            "test_one_negated_step_disproves_the_whole_chain",
            "test_untested_step_leaves_the_chain_unresolved",
            "test_negated_step_outranks_an_untested_step",
            "test_tested_negative_differs_from_never_tested",
            "test_declared_support_without_readable_evidence_becomes_untested",
            "test_unknown_step_result_is_refused",
            "test_per_step_results_are_persisted",
        ],
        "evidence": [
            "src/research_core/verification.py",
            "src/research_core/entities.py",
            "tests/test_chain_aggregation.py",
        ],
        "remaining_work": (
            "Decided: a chain step reports SUPPORTED, NEGATED or UNTESTED from "
            "its own Evidence, and the chain aggregates by weakest link -- all "
            "supported confirms, any negated disproves, otherwise unresolved. "
            "Previously a tested-negative step and a never-tested step both "
            "produced INVALID_VERIFICATION, so a broken chain and an incomplete "
            "one were indistinguishable and no chain could be meaningfully "
            "partial. Only a fully supported chain is recorded as a VERIFIED "
            "finding verification. Remaining: confidence weighting across steps "
            "is deliberately not implemented -- a partially-supported chain is "
            "UNRESOLVED rather than scored, because no threshold has been "
            "calibrated."
        ),
    },
    "DDR-07": {
        "implementation_completeness": "PARTIAL",
        "runtime_status": "LOCAL_REAL_IMPLEMENTATION",
        "governance_status": "APPROVED",
        "tests": [
            "test_a_plain_read_is_read_only",
            "test_a_plain_write_is_state_changing",
            "test_deleting_an_account_is_destructive",
            "test_a_delete_of_a_low_impact_resource_is_only_state_changing",
            "test_a_read_verb_on_a_mutating_action_is_not_read_only",
            "test_a_declared_read_only_that_names_a_mutation_is_not_believed",
            "test_an_unknown_method_is_not_assumed_safe",
            "test_a_read_only_operation_needs_no_approval",
            "test_policy_refusal_outranks_any_approval",
            "test_a_destructive_operation_needs_explicit_approval",
            "test_the_requester_may_approve_their_own_operation",
            "test_approval_for_one_request_does_not_authorise_another",
            "test_a_state_change_without_a_rollback_plan_is_refused",
            "test_a_refusal_is_recorded_not_only_returned",
            "test_safer_strategies_are_ranked_first",
            "test_a_state_changing_strategy_is_not_recommended_without_authority",
            "test_state_changing_request_creates_pending_approval_and_sends_nothing",
            "test_approved_post_delivers_exact_body_and_consumes_approval",
            "test_body_substitution_after_approval_is_refused",
            "test_state_change_without_recovery_plan_is_refused_before_send",
            "test_transport_refuses_state_change_permit_without_bound_approval",
        ],
        "evidence": [
            "src/research_core/effect_authorisation.py",
            "src/research_core/live_recovery.py",
            "src/research_core/live_transport.py",
            "src/research_core/live_stack.py",
            "src/research_core/egress.py",
            "src/research_core/cli.py",
            "docs/architecture/live-capability-design-and-review.md",
            "tests/test_effect_authorisation.py",
            "tests/test_live_recovery.py",
            "tests/test_live_state_changing.py",
        ],
        "remaining_work": (
            "Decided: every operation is classified by its actual expected effect "
            "before authorisation -- READ_ONLY, STATE_CHANGING or DESTRUCTIVE -- "
            "deny-by-default and based on semantics, resource and context rather "
            "than HTTP method. READ_ONLY proceeds under the existing single-use "
            "permit; STATE_CHANGING requires a stated recovery plan and researcher "
            "approval only when the risk assessment escalates it; DESTRUCTIVE "
            "requires explicit researcher approval bound to the exact request "
            "fingerprint. The researcher is the sole human approval authority: "
            "there is no second approver, and a researcher may approve an "
            "operation they initiated, because excluding the requester deadlocked "
            "every operation the researcher raises. READ_ONLY runs autonomously. "
            "Policy, scope and "
            "eligibility are checked before approvals are counted, so consent "
            "cannot override a prohibition. An operation whose effect cannot be "
            "established is refused rather than assumed safe, and every "
            "authorisation -- permitted or refused -- is recorded with its tier, "
            "confidence, reasoning and approvers. The egress broker classifies "
            "before issuing a permit, and `zetsu effect classify|authorise|history` "
            "exposes the model to an operator. The same policy is enforced at "
            "the live permit boundary: `LivePermitIssuer` accepts an effect "
            "authoriser and refuses a permit when the tier or the approval state "
            "forbids it. Live transport is now enabled after the researcher-approved "
            "safety review: `zetsu live request` requires explicit researcher "
            "approval bound to the exact operation fingerprint (including body "
            "SHA-256) for every live state-changing operation, and the transport "
            "consumes that approval at the effect boundary. Remaining: the ownership and "
            "authorization-boundary intelligence the decision also calls for "
            "(distinguishing researcher-controlled from third-party resources, and "
            "evidence-backed ownership graphs) is NOT implemented beyond the "
            "existing account-session records; and minimum-harm verification is "
            "currently a ranking helper rather than an autonomous planner that "
            "acts on it."
        ),
    },
    "DDR-03": {
        "implementation_completeness": "PARTIAL",
        "runtime_status": "DISABLED",
        "governance_status": "APPROVED",
        "tests": [
            "test_external_research_is_disabled",
            "test_an_engagement_specific_request_is_refused_while_disabled",
            "test_a_generic_request_is_sanitised_before_it_exists",
            "test_an_unsanitisable_request_never_reaches_the_approval_branch",
            "test_an_engagement_identifier_is_a_refusal",
            "test_a_recognised_credential_is_redacted_not_passed",
            "test_a_high_entropy_looking_secret_without_a_label_is_a_refusal",
            "test_a_query_string_is_stripped_but_the_host_kept",
            "test_sources_are_filterable_by_trust",
            "test_a_summary_without_a_mechanism_is_refused",
            "test_knowledge_without_preconditions_is_refused",
            "test_knowledge_starts_untrusted_and_at_insight",
            "test_research_knowledge_is_never_evidence",
            "test_only_an_approver_may_approve_knowledge",
            "test_approval_changes_trust_and_bumps_the_version",
            "test_the_promotion_history_is_preserved",
            "test_novelty_identifies_an_equivalent_technique",
            "test_novelty_recognises_a_genuinely_different_technique",
        ],
        "evidence": [
            "src/research_core/research_governance.py",
            "src/research_core/cli.py",
            "tests/test_research_governance.py",
        ],
        "remaining_work": (
            "Decided: build the governed research machinery now while external "
            "egress stays disabled. Implemented: a sanitisation gate that fails "
            "closed (engagement identifiers, emails, IPs, JWTs, credentials and "
            "query strings are refused or redacted before any provider could see "
            "them, and an unclassifiable credential-shaped assignment is a "
            "refusal); a governed source registry with identity, provenance, "
            "source type, trust classification, freshness and usage restrictions; "
            "a knowledge lifecycle of INSIGHT -> CANDIDATE -> APPROVED -> "
            "REJECTED/SUPERSEDED with versioning and an append-only history; a "
            "record shape that requires the problem, root cause, mechanism, "
            "preconditions, evidence expectations and limitations, so a summary "
            "cannot be recorded as understanding; deterministic novelty comparison "
            "against existing knowledge; and the invariant that research knowledge "
            "is never engagement Evidence at any stage. Promotion to APPROVED "
            "requires an APPROVER and reclassifies trust to REVIEWED_METHODOLOGY. "
            "EXTERNAL_RESEARCH_ENABLED is False and an engagement-specific request "
            "is refused while it is. Remaining: NO external provider is "
            "implemented and no network call exists; the provider abstraction is a "
            "Protocol with only the pre-existing local fixture provider; the "
            "controlled-practice capability (reproducing a technique against local "
            "labs and recording practice results separately from source claims) is "
            "NOT built; hunt-specific applicability scoring against live "
            "investigation state is not built; and RA18/RA19 still consume the "
            "pre-existing local fixture path rather than this governance layer. "
            "Activating external access requires the separate safety review "
            "AGENTS.md mandates."
        ),
    },
    "D07": {
        "tests": [
            "test_no_findings_means_continue",
            "test_an_unqualified_finding_means_continue",
            "test_a_confirmed_but_unreported_finding_means_report",
            "test_all_reportable_findings_mean_close",
            "test_a_refuted_finding_means_reinvestigate",
            "test_nothing_can_close_without_a_confirmed_finding",
            "test_an_unqualified_finding_never_yields_close",
            "test_findings_from_another_investigation_are_ignored",
        ],
        "evidence": [
            "src/research_core/investigation_planner.py",
            "src/research_core/research_store.py",
            "tests/test_investigation_planner.py",
        ],
        "remaining_work": (
            "Closed: the investigation state machine now consumes finding "
            "qualification. `InvestigationPlanner` derives the next step from the "
            "findings that trace to the investigation's hypotheses: a confirmed "
            "but unreported finding yields REPORT with state INVESTIGATING, a "
            "refuted finding with no confirmation yields REINVESTIGATE with state "
            "REOPENED, unqualified findings yield CONTINUE, and only a fully "
            "reportable set yields CLOSE with READY_TO_CLOSE. It is a planner, not "
            "an actuator: the decision is returned with its reasoning and the "
            "caller applies it, because the investigation state is a control state "
            "other workflows branch on. Nothing here can make an investigation look "
            "more complete than its evidence allows. The free-text audit columns "
            "that used to be listed here are closed (DEF-060). Remaining: the "
            "planner was previously reachable only through the service "
            "API. It is now consulted by the ordinary task pipeline: the learn "
            "stage derives the investigation's next step and publishes an "
            "INVESTIGATION_NEXT_STEP event, verified against a real full-demo run "
            "(10 investigations, 10 events). The recommendation is recorded rather "
            "than applied, because the investigation state is a control state "
            "other workflows branch on."
        ),
    },
    "ADP-01": {
        "implementation_completeness": "PARTIAL",
        "tests": [
            "test_a_successful_read_returns_status_headers_and_body",
            "test_the_request_target_keeps_its_query_string",
            "test_the_sender_dials_the_pin_and_never_resolves",
            "test_the_module_performs_no_name_resolution",
            "test_the_default_context_verifies_certificates_and_hostnames",
            "test_caller_framing_headers_are_not_forwarded",
            "test_a_caller_cannot_override_the_host_header",
            "test_a_repeated_framing_header_is_refused",
            "test_repeated_benign_headers_are_accepted",
            "test_no_pinned_addresses_is_refused",
            "test_redirect_following_is_refused",
            "test_a_silent_server_times_out_at_the_configured_budget",
            "test_a_response_with_no_content_length_is_capped",
            "test_the_sender_is_not_wired_into_the_factory",
        ],
        "evidence": [
            "src/research_core/live_sender.py",
            "src/research_core/live_transport.py",
            "tests/test_live_sender.py",
            "docs/architecture/live-capability-design-and-review.md",
        ],
        "remaining_work": (
            "The live path is enabled in source after the reviewed safety design: "
            "`live_stack` composes the pinned resolver, `SocketSender`, policy "
            "gateway, permit issuer and `LiveTransport`, and `zetsu live request` / "
            "the dashboard `/live` page share `live_request.execute_live_request`. "
            "Every request still requires the exact activation token, an ACTIVE "
            "engagement, reviewed program policy, explicit destination allowlist, "
            "scope validation and a single-use permit; state-changing methods "
            "additionally require a stated recovery plan and exact researcher "
            "approval bound to the request fingerprint and consumed at the effect "
            "boundary. Remaining: this entry stays PARTIAL because live operation "
            "requires per-engagement authorization rather than being an unconditional "
            "background capability; no read-only transport code is missing."
        ),
    },
    "D11": {
        "implementation_completeness": "COMPLETE",
        "tests": [
            "test_no_evidence_ids_yields_material_objection",
            "test_missing_verification_yields_material_objection",
            "test_orchestrator_critic_call_sites_are_not_hardcoded",
            "test_factory_critic_handler_cannot_be_silenced_by_caller",
            "test_unreviewed_finding_is_not_ready",
            "test_unknown_critic_outcome_blocks_readiness",
            "test_lead_cannot_reach_a_record_state_without_the_record",
            "test_critic_evidence_must_be_part_of_the_verification",
            "test_critic_accepts_a_subset_of_the_verified_evidence",
            "test_empty_citation_cannot_bind_to_a_verification",
            "test_all_four_roles_are_reported",
            "test_a_fully_valid_finding_passes_the_panel",
            "test_one_insufficient_check_blocks_the_panel",
            "test_missing_criteria_are_not_met_criteria",
            "test_a_purely_hypothetical_impact_is_insufficient",
            "test_answering_does_not_by_itself_demonstrate_impact",
            "test_recording_persists_every_role",
        ],
        "evidence": [
            "src/research_core/critic_evidence.py",
            "src/research_core/orchestrator.py",
            "src/research_core/factory.py",
            "src/research_core/review_panel.py",
            "tests/test_review_panel.py",
            "docs/testing/defect-registry.md",
        ],
        "remaining_work": (
            "The Critic verdict is derived from stored state at both orchestrator "
            "call sites and at the task handler, where the derived verdict is a "
            "floor a payload cannot clear (DEF-052); report readiness requires an "
            "actual review with a known non-blocking outcome (DEF-056, DEF-057); "
            "finding qualification cannot be bypassed by a bare status write "
            "(DEF-053); a Lead cannot reach a record-bearing state without its "
            "record (DEF-058); the critic binds its cited Evidence to the Evidence "
            "the latest verification actually reviewed, so the two judgements "
            "cannot argue from different observations; and verification provenance "
            "is no longer caller-assertable, because only a verification engine "
            "holding a writer capability may record a verification or a conclusion "
            "verification (DEF-063). The role-separated review panel now exists: "
            "REPRODUCE, NOVELTY, CRITERION and IMPACT are four independent "
            "deterministic components reading stored state only, all four are "
            "required before a finding is ready to report, INSUFFICIENT is a "
            "distinct blocking outcome rather than a pass, missing class criteria "
            "are not treated as met, and a researcher can be asked to clarify an "
            "undemonstrated impact without the answer itself establishing it. "
            "Remaining: CriticEngine.review still accepts a caller-supplied boolean "
            "in its signature (the stored-state derivation is a floor above it, but "
            "the signature still invites the mistake)."
        ),
    },
    "D12": {
        "tests": [
            "test_lead_lifecycle_and_integrity",
            "test_lead_cannot_reach_a_record_state_without_the_record",
            "test_confirm_requires_hypothesis_link",
            "test_lead_is_demoted_when_its_finding_loses_confidence",
            "test_confirmed_lead_cannot_be_repointed_at_an_unconfirmed_finding",
            "test_late_attached_lead_promotes_when_the_finding_is_already_confirmed",
            "test_restore_cannot_promote_a_hypothesis_to_confirmed",
        ],
        "evidence": [
            "src/research_core/lead_intelligence.py",
            "src/research_core/research_store.py",
            "docs/testing/defect-registry.md",
        ],
        "remaining_work": (
            "Lead transitions are guarded by an explicit table; a record-bearing "
            "state requires its related record (DEF-058); CONFIRMED_VULNERABILITY "
            "requires the related finding to hold a CONFIRMED qualification, and "
            "the promotion is deferred to the moment the finding is confirmed "
            "rather than performed when the finding is created, is anchored on "
            "the finding's own hypothesis, is idempotent for a late attach, and "
            "is reversed when the finding loses confidence; and checkpoint "
            "restore validates every applied value, signs checkpoints with "
            "HMAC-SHA256 under a dedicated local key, refuses a signature-stripped "
            "downgrade, and will not promote a hypothesis to CONFIRMED without a "
            "deterministic verification for its current claim (DEF-062). Remaining: "
            "the checkpoint key authenticates the holder of the local key file "
            "rather than a remote identity, and Lead lifecycle history is still "
            "single-writer with no role-separated review."
        ),
    },
    "RWA03": {
        "runtime_status": "LOCAL_REAL_IMPLEMENTATION",
        "tests": [
            "test_report_library_ranks_and_feeds_draft_reference_research",
            "test_report_revision_history_preserves_versions",
            "test_local_report_profiles_validate_and_persist",
            "test_browser_report_readiness_comparison_and_learning_explanation",
            "test_report_public_reference_research_is_advisory_and_escaped",
            "test_report_public_reference_research_failure_is_visible",
        ],
        "evidence": [
            "src/research_core/report_library.py",
            "src/research_core/reporting.py",
            "src/research_core/external_research.py",
            "src/research_core/opencode_workflow.py",
            "opencode-plugin/src/index.js",
            "tests/test_operations.py",
            "tests/test_external_research.py",
        ],
        "remaining_work": (
            "Implemented: explicit RWA03 public report-writing reference research "
            "through a governed, DDR-03-sanitised public-web provider or the local "
            "Report Intelligence Library. References carry source URL, trust and "
            "quality metadata, are persisted only as advisory library entries, are "
            "HTML-escaped in the draft, and are explicitly never Evidence, facts, "
            "severity or authorization for the finding. Failures are surfaced "
            "without inventing references. Exposed as the optional "
            "`reference_research` draft parameter through ReportWriter, CLI/"
            "workflow and the OpenCode `report_manage` tool. Remaining: the "
            "detailed autonomous Report Writing Agent design is deferred under "
            "RWA09; the shipped report path remains deterministic and draft-only."
        ),
    },
    "RWA04": {
        "runtime_status": "LOCAL_REAL_IMPLEMENTATION",
        "tests": [
            "test_report_library_ranks_and_feeds_draft_reference_research",
            "test_report_revision_history_preserves_versions",
            "test_local_report_profiles_validate_and_persist",
            "test_browser_report_readiness_comparison_and_learning_explanation",
            "test_report_public_reference_research_is_advisory_and_escaped",
            "test_report_public_reference_research_failure_is_visible",
        ],
        "evidence": [
            "src/research_core/report_library.py",
            "src/research_core/reporting.py",
            "src/research_core/research_store.py",
            "tests/test_operations.py",
        ],
        "remaining_work": (
            "Local Report Intelligence Library storage, deterministic ranking, "
            "quality weights and reference-to-draft citation remain operational. "
            "Governed public references can now be persisted with source URL, "
            "trust/quality and advisory-only provenance; external/engagement-"
            "specific sources remain gated by DDR-03. Remaining: no semantic "
            "quality assessment of arbitrary public report prose is performed; "
            "trust maps to a coarse deterministic quality weight for human review."
        ),
    },
    "HE04": {
        "tests": [
            "test_feature_review_and_composite_hypotheses",
            "test_feature_review_records_independent_review_provenance",
            "test_feature_review_requires_role_context_and_reports_checks",
            "test_feature_review_detects_model_evidence_contradiction",
            "test_feature_review_gap_history_is_persisted_and_exposed",
            "test_feature_review_comparison_tracks_gap_resolution",
            "test_stateful_negative_conclusion_and_invalid_attempts",
            "test_structured_independent_review_is_contract_validated_and_advisory",
            "test_unsafe_structured_review_is_rejected_without_changing_outcome",
        ],
        "evidence": [
            "src/research_core/feature_review.py",
            "src/research_core/review_agent.py",
            "src/research_core/reasoning_contract.py",
            "src/research_core/research_store.py",
            "src/research_core/hunting.py",
            "tests/test_phase8_feature_review.py",
        ],
        "remaining_work": (
            "Implemented: deterministic separate-code-path Evidence reconstruction "
            "and adversarial comparison remain the authoritative HE04 checkpoint "
            "outcome. The IndependentReviewAgent now also runs a contract-validated "
            "structured advisory review whose grounded claims, unknowns, "
            "limitations, proposals and injection flags are persisted in the "
            "Feature Review context and emitted as completion/rejection events; "
            "unsafe output (invented Evidence, authority fields, malformed JSON) is "
            "rejected without changing the deterministic outcome, and the reviewer "
            "cannot vote, overwrite conclusions or grant authority. Remaining: the "
            "shipped structured provider is a local deterministic fixture that "
            "performs no semantic model reasoning; a genuinely independent external "
            "model-backed adversarial reviewer requires the separate model-provider "
            "governance/credential approval (ADP-06/A12)."
        ),
    },
    "RA20": {
        "tests": [
            "test_program_onboarding_and_recon_build_asset_and_application_map",
            "test_asset_prioritization_is_explainable_and_scope_aware",
            "test_blind_spot_and_cross_agent_synthesis_are_advisory",
            "test_complete_lifecycle_produces_integrated_artifacts",
            "test_taxonomy_is_multidimensional_and_api_is_a_surface",
            "test_research_need_detection_requires_concrete_state",
            "test_control_center_exposes_phase0_human_workflows",
        ],
        "evidence": [
            "src/research_core/research_synthesis.py",
            "src/research_core/orchestrator.py",
            "src/research_core/hunting.py",
            "src/research_core/feature_review.py",
            "tests/test_full_mock_integration.py",
        ],
        "remaining_work": (
            "Advisory cross-agent correlation is persisted and consumed by the "
            "campaign planner without overwriting conclusions or voting. Synthesis "
            "is now triggered both at finalize and event-driven during adaptive "
            "reassessment on significant discoveries/conflicts, and replay of the "
            "same correlation state is deduplicated by a canonical content "
            "fingerprint (no duplicate report/event; explicit force remains "
            "available). Remaining: correlation is deterministic persisted-state "
            "logic rather than an autonomous model-backed synthesizer; external "
            "model-backed semantic synthesis remains gated by provider governance."
        ),
    },
    "ADP-09": {
        "behavior": (
            "A public-research adapter contract requires authorization and "
            "sanitization; the reviewed generic public-web provider implements "
            "bounded public-HTTPS advisory retrieval under DDR-03, while "
            "engagement-specific external research remains disabled."
        ),
        "runtime_status": "LOCAL_REAL_IMPLEMENTATION",
        "tests": [
            "test_every_category_has_mock_and_disabled_production_contract",
            "test_provider_search_sanitises_and_returns_advisory_sources",
            "test_non_public_and_non_https_urls_are_refused",
            "test_deny_terms_refuse_engagement_specific_query",
            "test_report_public_reference_research_is_advisory_and_escaped",
        ],
        "evidence": [
            "src/research_core/adapters.py",
            "src/research_core/external_research.py",
            "src/research_core/report_library.py",
            "tests/test_external_research.py",
            "tests/test_operations.py",
        ],
        "remaining_work": (
            "Implemented: DDR-03 generic-query sanitisation, deny terms, public "
            "HTTPS/public-address validation, bounded retrieval and advisory-only "
            "provenance are operational through PublicWebResearchProvider for "
            "methodology/blind-spot and RWA03 report-reference workflows. Remaining: "
            "engagement-specific external research activation requires an explicit "
            "provider/privacy/source-licensing decision; no scraping of "
            "authenticated or engagement-specific pages is enabled."
        ),
    },
    "ADP-12": {
        "runtime_status": "LOCAL_REAL_IMPLEMENTATION",
        "tests": [
            "test_a_well_formed_policy_is_read_as_written",
            "test_a_bullet_under_in_scope_is_inclusion_not_exclusion",
            "test_multiple_permitted_methods_are_all_extracted",
            "test_vague_scope_is_recorded_as_ambiguous",
            "test_a_contradiction_is_detected",
            "test_an_unreviewed_policy_authorises_nothing",
            "test_activation_is_refused_while_an_ambiguity_is_unresolved",
            "test_a_policy_with_no_in_scope_asset_authorises_nothing",
            "test_a_missing_required_header_is_refused_before_dispatch",
            "test_the_rate_limit_stops_at_the_stated_count",
            "test_the_rate_window_survives_a_restart",
            "test_without_a_reviewed_policy_no_permit_is_issued",
            "test_the_rate_limit_is_enforced_through_the_issuer",
            "test_stated_methods_headers_and_prohibitions_flow_into_reviewable_policy",
            "test_program_discover_creates_only_draft_engagement_and_policy",
        ],
        "evidence": [
            "src/research_core/program_policy.py",
            "src/research_core/program_discovery.py",
            "src/research_core/opencode_expanded.py",
            "src/research_core/policy_enforcement.py",
            "src/research_core/live_transport.py",
            "tests/test_program_policy.py",
            "tests/test_program_discovery.py",
            "tests/test_policy_enforcement.py",
        ],
        "remaining_work": (
            "Implemented: local structured policy ingestion/review plus treated "
            "rendered public program-page extraction (browser MCP with explicit "
            "static fallback) into DRAFT engagement/policy. Page extraction records "
            "stated in/out-of-scope tokens, rate limit, safe-harbour, permitted "
            "methods, required headers, prohibitions and bounded rule lines with "
            "source provenance; unclassified tokens are reported, not promoted. "
            "Enforcement remains structural and fail-closed at the permit boundary. "
            "Remaining: the parser is structural, not semantic; required headers "
            "are enforced as preconditions rather than injected; external bounty-"
            "platform API onboarding and credential automation remain deferred "
            "(ADP-12 external platform dependency)."
        ),
    },
}

_OWNER_BY_PREFIX = {
    "D": "main-orchestrator",
    "AM": "agent-model-management",
    "CE": "critic-engine",
    "DA": "data-architecture",
    "EA": "evidence-and-authorization",
    "EE": "execution-engine",
    "EL": "lifecycle",
    "GI": "global-invariants",
    "HE": "hunting-engine",
    "HP": "hunting-principles",
    "LS": "learning-system",
    "OR": "orchestrator",
    "RE": "recon-engine",
    "ROI": "report-outcome-intelligence",
    "RR": "reliability-recovery",
    "RWA": "report-writing",
    "RA": "research-agent-roster",
    "RW": "recon-workflow",
    "SHE": "security-hypothesis-engine",
    "STF": "target-focus",
    "TF": "target-focus",
    "UI": "researcher-interface",
    "VE": "verification-engine",
}

_ATOMIC_SPLITS: dict[str, list[tuple[str, str, str]]] = {
    "D02": [
        ("01", "Bounded autonomous rounds execute without a manual per-round command.", "main-orchestrator"),
        ("02", "Investigation continues automatically when valid work and budget remain.", "main-orchestrator"),
        ("03", "Budget, policy, approval, error, and termination stop conditions are enforced.", "main-orchestrator"),
        ("04", "Campaign, handoff, attempt, and Evidence state is durable across restart.", "reliability-recovery"),
        ("05", "Researcher pause, resume, stop, and reprioritization remain authoritative.", "researcher-interface"),
    ],
    "RA11": [
        ("01", "Platform-specific researcher identity records are supported.", "identity"),
        ("02", "Program-specific researcher identifiers are recorded separately.", "identity"),
        ("03", "Researcher-provided alias rules are explicit and validated.", "mailbox"),
        ("04", "Aliases are associated with the owning researcher and Engagement.", "mailbox"),
        ("05", "A dedicated mailbox service contract supports authorized verification workflows.", "mailbox"),
        ("06", "A synthetic mailbox adapter exercises the full workflow with no external access.", "mailbox"),
        ("07", "The IMAP adapter contract and configuration exist but remain disabled and fail closed.", "mailbox"),
        ("08", "Message provenance and timestamps are retained.", "mailbox"),
        ("09", "Expired and already-used verification tokens are handled explicitly.", "mailbox"),
        ("10", "Mailbox operations are limited to the authorized testing workflow.", "mailbox"),
        ("11", "Mailbox credentials, OTPs, links, and cookies use secret references and audit.", "evidence-and-authorization"),
    ],
    "RA12": [
        ("01", "Controlled account registration is supported through the local contract.", "test-accounts"),
        ("02", "Verification messages are generated by the synthetic mailbox.", "mailbox"),
        ("03", "Verification links and OTPs are processed without exposing secrets to agents.", "mailbox"),
        ("04", "Account activation is recorded through the lifecycle contract.", "test-accounts"),
        ("05", "Profile and state changes are recorded for controlled accounts.", "test-accounts"),
        ("06", "Role changes are explicit and audited.", "test-accounts"),
        ("07", "Session issuance and rotation use the authorized session service.", "test-accounts"),
        ("08", "Account disablement and cleanup are recorded.", "test-accounts"),
        ("09", "Multi-account and multi-role contexts are supported.", "test-accounts"),
        ("10", "Only system-created or researcher-designated controlled accounts may be managed.", "test-accounts"),
    ],
    "RA15": [
        ("01", "Program rules, scope, volume limits, and approvals remain authoritative over accounts.", "execution-engine"),
        ("02", "Account operations are bound to the Engagement and authorized context.", "execution-engine"),
        ("03", "Account cleanup is explicit and auditable.", "test-accounts"),
    ],
    "RA21": [
        ("01", "A shared tool/MCP adapter contract exists.", "adapters"),
        ("02", "MCP calls require central authorization and audit.", "adapters"),
        ("03", "MCP remains disabled by default and cannot execute externally in this phase.", "adapters"),
    ],
    "RE07": [
        ("01", "A live browser adapter contract exists behind the Request Gateway.", "adapters"),
        ("02", "Authenticated browser contexts are isolated per account and role.", "browser"),
        ("03", "JavaScript-rendered and SPA navigation is observable.", "browser"),
        ("04", "No browser request can bypass the gateway or egress controls.", "execution-engine"),
    ],
    "RE08": [
        ("01", "Request and response bodies are captured as Evidence.", "browser"),
        ("02", "WebSocket messages are captured.", "browser"),
        ("03", "Initiator and causal context is retained.", "browser"),
        ("04", "Out-of-scope browser requests are recorded and denied by policy.", "browser"),
    ],
    "EE01": [
        ("01", "Every operation is policy-checked at execution time.", "execution-engine"),
        ("02", "One-use, operation-bound capabilities gate runtime dispatch.", "execution-engine"),
        ("03", "A signed broker permit binds operation identity and classification.", "execution-engine"),
        ("04", "Runtime classification is derived from the actual operation, not labels.", "execution-engine"),
        ("05", "Cooperative cancellation and in-flight operation tracking are explicit.", "reliability-recovery"),
    ],
    "EE11": [
        ("01", "Approvals are one-use.", "execution-engine"),
        ("02", "Approvals are bound to the operation fingerprint and policy version.", "execution-engine"),
        ("03", "No campaign or agent can self-approve a prohibited operation.", "execution-engine"),
    ],
    "EE13": [
        ("01", "Raw Evidence is captured for every executed operation.", "evidence-and-authorization"),
        ("02", "Evidence integrity hashes are recorded.", "evidence-and-authorization"),
        ("03", "Partial or failed execution Evidence is preserved.", "evidence-and-authorization"),
        ("04", "Evidence encryption and key boundaries are enforced locally.", "evidence-and-authorization"),
    ],
    "SHE08": [
        ("01", "Composite hypotheses retain parent and child claim scopes.", "security-hypothesis-engine"),
        ("02", "Aggregate chain conclusion semantics remain explicitly deferred under DDR-05.", "security-hypothesis-engine"),
    ],
    "RWA09": [
        ("01", "Detailed report-writing design remains deferred by researcher decision.", "report-writing"),
    ],
}

# Atomic requirements that have no standalone ID in the approved prose.
_SUPPLEMENTAL_TESTS: dict[str, list[str]] = {
    "ADP-01": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-02": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-03": [
        "test_every_category_has_mock_and_disabled_production_contract",
        "test_a_dom_canary_execution_is_confirmed_from_encrypted_evidence",
        "test_real_browser_innerhtml_sink_is_vulnerable",
    ],
    "ADP-04": ["test_mock_mailbox_adapter_uses_explicit_secret_handles"],
    "ADP-05": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-06": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-07": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-08": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-09": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-10": ["test_mcp_adapter_category_cannot_fabricate_success"],
    "ADP-11": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-12": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-13": ["test_every_category_has_mock_and_disabled_production_contract"],
    "CLS-INJ": [
        "test_each_approved_class_fixture_executes_and_verifies",
        "test_a_dom_canary_execution_is_confirmed_from_encrypted_evidence",
        "test_loopback_requires_explicit_local_lab",
    ],
    "CLS-XSS": [
        "test_each_approved_class_fixture_executes_and_verifies",
        "test_a_dom_canary_execution_is_confirmed_from_encrypted_evidence",
        "test_real_browser_innerhtml_sink_is_vulnerable",
        "test_real_browser_textcontent_sink_is_safe",
    ],
    "CLS-SSRF": [
        "test_each_approved_class_fixture_executes_and_verifies",
        "test_ssrf_seed_receives_a_correlated_callback_and_confirms",
        "test_without_an_oast_receiver_the_ssrf_probe_sends_nothing",
        "test_callback_evidence_must_correlate_to_the_probe_request_token",
    ],
    "CLS-XXE": [
        "test_each_approved_class_fixture_executes_and_verifies",
        "test_approved_xxe_post_with_correlated_callback_is_vulnerable",
        "test_safe_xml_endpoint_without_callback_is_not_vulnerable",
    ],
    "CLS-TRAV": [
        "test_each_approved_class_fixture_executes_and_verifies",
        "test_each_approved_class_fixture_executes_and_verifies",
    ],
    "CLS-DESER": ["test_each_approved_class_fixture_executes_and_verifies"],
    "CLS-MIS": [
        "test_each_approved_class_fixture_executes_and_verifies",
        "test_each_approved_class_fixture_executes_and_verifies",
    ],
    "CLS-BRW": [
        "test_each_approved_class_fixture_executes_and_verifies",
        "test_a_dom_canary_execution_is_confirmed_from_encrypted_evidence",
    ],
    "CLS-CACHE": [
        "test_each_approved_class_fixture_executes_and_verifies",
        "test_concurrent_double_redemption_is_confirmed_from_live_evidence",
        "test_workflow_step_bypass_uses_approved_state_change",
    ],
    "CLS-AUTH-SESSION": [
        "test_rotated_and_revoked_session_is_not_vulnerable",
        "test_fixation_is_confirmed_when_preauth_token_is_reused",
        "test_unrevoked_logout_is_confirmed",
    ],
    "CLS-BUSINESS": [
        "test_concurrent_double_redemption_is_confirmed_from_live_evidence",
        "test_serialized_one_time_redemption_is_not_vulnerable",
        "test_workflow_step_bypass_uses_approved_state_change",
        "test_missing_approval_refuses_before_any_request",
    ],
    "CLS-CLOUD": ["test_observation_is_deterministic"],
    "MOCK-01": [
        "test_mock_only_assertion_and_default_selection",
        "test_adapter_source_has_no_network_client",
    ],
    "MOCK-02": ["test_real_adapter_configuration_cannot_enable_execution"],
    "MOCK-03": [
        "test_egress_permit_expiry_reuse_and_mismatch",
        "test_real_target_host_is_refused",
        "test_policy_deny_is_refused_even_for_an_in_scope_host",
        "test_direct_class_runtime_is_refused_without_a_dispatch_grant",
    ],
}

SUPPLEMENTAL_REQUIREMENTS = [
    {
        "id": "ADP-01",
        "title": "Target HTTP transport adapter",
        "parent": "EE02",
        "source": V08,
        "section": "37. Investigation & Testing Execution Engine",
        "anchor": "Specialized execution runtimes",
        "behavior": "A real target HTTP transport adapter can be configured behind the central gateway, disabled by default and fail-closed.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/adapters.py",
            "src/research_core/live_transport.py",
            "src/research_core/live_stack.py",
            "tests/test_phase5_adapters.py",
            "tests/test_live_state_changing.py",
        ],
        "dependencies": ["EE01", "EE10", "EA05"],
        "remaining": "Enabled after the reviewed safety design; every request remains gated by token, active Engagement, reviewed program policy, allowlist, scope and permit, with explicit approval for state-changing operations.",
    },
    {
        "id": "ADP-02",
        "title": "DNS and infrastructure intelligence adapter",
        "parent": "RA07",
        "source": V07,
        "section": "1. Reconnaissance, Scope Validation, and Asset Strategy",
        "anchor": "DNS and IP Resolution",
        "behavior": "A DNS/infrastructure adapter contract exists but no DNS query is performed in this phase.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "tests/test_phase5_adapters.py"],
        "dependencies": ["RA02", "RA18"],
        "remaining": "Resolver/egress review and live authorization.",
    },
    {
        "id": "ADP-03",
        "title": "Browser automation and network-event capture adapter",
        "parent": "RE07",
        "source": V07,
        "section": "15. Browser Crawling and Full Traffic Capture",
        "anchor": "Browser-Driven Application Crawling",
        "behavior": "A real read-only browser adapter exists over a host-discovered MCP browser server; it is opt-in for live recon capture and a bounded two-navigation DOM XSS probe, and refuses unsafe code execution and form submission. Active browser DAST remains disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/adapters.py",
            "src/research_core/mcp_client.py",
            "src/research_core/dom_xss_verification.py",
            "src/research_core/browser_dom_attempt.py",
            "tests/test_mcp_browser.py",
            "tests/test_browser_dom_attempt.py",
        ],
        "dependencies": ["RE07", "RE09", "EE01"],
        "remaining": "Active browser DAST, browser process isolation and full authenticated network interception remain gated; the read-only MCP adapter and bounded DOM probe are opt-in only.",
    },
    {
        "id": "ADP-04",
        "title": "Researcher mailbox and IMAP adapter",
        "parent": "RA11",
        "source": V07,
        "section": "2. Program Onboarding and Researcher Identity",
        "anchor": "Researcher Identity, Aliases, and Test-Account Mailbox Integration",
        "behavior": "An IMAP adapter contract exists, requires explicit secret references, and is disabled and fail-closed.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/mailbox.py", "tests/test_phase5_mailbox.py"],
        "dependencies": ["RA11", "RA12"],
        "remaining": "IMAP connectivity and credential custody approval.",
    },
    {
        "id": "ADP-05",
        "title": "Test-account and authentication provider adapter",
        "parent": "RA12",
        "source": V07,
        "section": "2. Program Onboarding and Researcher Identity",
        "anchor": "Test Accounts Created/Controlled by the System",
        "behavior": "The synthetic account lifecycle uses the same contract intended for future external providers; external providers remain disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": ["src/research_core/test_accounts.py", "src/research_core/mailbox.py", "tests/test_phase5_mailbox.py"],
        "dependencies": ["RA12", "RA15"],
        "remaining": "External provisioner integration.",
    },
    {
        "id": "ADP-06",
        "title": "LLM/model provider adapter",
        "parent": "AM01",
        "source": V08,
        "section": "45. Agent and Model Management",
        "anchor": "Model Registry",
        "behavior": "A provider adapter contract records provenance, enforces context minimization, and has no execution authority; external providers are disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/providers.py", "tests/test_phase5_adapters.py"],
        "dependencies": ["AM01", "AM03", "AM05"],
        "remaining": "Provider selection, secret custody, and external-call approval.",
    },
    {
        "id": "ADP-07",
        "title": "Methodology research adapter",
        "parent": "RA18",
        "source": V07,
        "section": "4. Multi-Agent Architecture and Intelligence Roles",
        "anchor": "Methodology Research Agent",
        "behavior": "A methodology research adapter contract remains advisory, sanitizes Engagement context, and is disabled for external sources.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/methodology_research.py"],
        "dependencies": ["RA18", "RA20"],
        "remaining": "External research privacy review.",
    },
    {
        "id": "ADP-08",
        "title": "Blind-spot research adapter",
        "parent": "RA19",
        "source": V07,
        "section": "4. Multi-Agent Architecture and Intelligence Roles",
        "anchor": "Overlooked-Opportunity / Blind-Spot Research Agent",
        "behavior": "A blind-spot research adapter contract remains advisory and is disabled for external sources.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/research_synthesis.py"],
        "dependencies": ["RA19", "RA20"],
        "remaining": "External research privacy review.",
    },
    {
        "id": "ADP-09",
        "title": "External research source and public report intelligence adapter",
        "parent": "RWA03",
        "source": V08,
        "section": "49. Report Writing Engine",
        "anchor": "Public Report Reference Research",
        "behavior": "A public-research adapter contract requires authorization and sanitization; no scraping or external retrieval is enabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/report_library.py"],
        "dependencies": ["RWA03", "RWA04"],
        "remaining": "Source licensing and privacy approval.",
    },
    {
        "id": "ADP-10",
        "title": "MCP and shared-tool adapter",
        "parent": "RA21",
        "source": V07,
        "section": "4. Multi-Agent Architecture and Intelligence Roles",
        "anchor": "Shared Tool/MCP Availability",
        "behavior": "A shared internal tool/MCP catalog enforces central authorization and audit for every tool call; the external MCP tool has no executor and remains disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/adapters.py",
            "src/research_core/tool_catalog.py",
            "tests/test_phase5_adapters.py",
            "tests/test_ra21_tool_catalog.py",
        ],
        "dependencies": ["RA21"],
        "remaining": "Researcher approval for external MCP acquisition and execution; no external executor exists in this phase.",
    },
    {
        "id": "ADP-11",
        "title": "External Evidence and artifact storage adapter",
        "parent": "EA02",
        "source": V08,
        "section": "43. Unified Data Architecture",
        "anchor": "Evidence Storage and Provenance",
        "behavior": "An external evidence-storage adapter contract preserves local ownership/integrity semantics and is disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/evidence_backup.py"],
        "dependencies": ["EA01", "EA02"],
        "remaining": "Storage provider selection and key custody.",
    },
    {
        "id": "ADP-12",
        "title": "Program onboarding and Rules of Engagement ingestion adapter",
        "parent": "EA04",
        "source": V07,
        "section": "2. Program Onboarding and Researcher Identity",
        "anchor": "Program Onboarding",
        "behavior": "A program onboarding adapter contract validates RoE input and cannot override local scope/policy; external platform ingestion is disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/policy.py"],
        "dependencies": ["EA04", "EA06"],
        "remaining": "Platform API and approval workflow.",
    },
    {
        "id": "ADP-13",
        "title": "Report export and submission adapter",
        "parent": "RWA01",
        "source": V07,
        "section": "8. Reporting and Researcher Interaction",
        "anchor": "impact-first bug bounty report",
        "behavior": "A report export/submission adapter contract requires explicit researcher approval and remains disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/reporting.py"],
        "dependencies": ["RWA01", "RWA07"],
        "remaining": "Submission authorization and platform credentials.",
    },
    {
        "id": "CLS-INJ",
        "title": "Injection class runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": (
            "Every approved taxonomy subclass now has a class-specific verifier: the "
            "verdict is derived from recorded evidence, not from a fixture. Read-only live "
            "class probes cover 23 injection/access-control/misconfiguration/SSRF classes, "
            "a governed browser DOM probe covers INJ-03, and governed loopback workflows "
            "cover AUTH-05 and XXE body testing. Injection is "
            "decided by `injection_verification` (reflected, stored), "
            "`dom_xss_verification` (browser-rendered), `sql_verification` (boolean "
            "differential) and `class_verifiers` (NoSQL, SSTI, HTML, command, "
            "LDAP/XPath). Authorization, authentication and business logic are decided by "
            "`access_verifiers` as differentials between two recorded authorization or "
            "state conditions. A verifier can withhold a positive but cannot grant one "
            "the generic evidence path refused."
        ),
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/taxonomy.py",
            "src/research_core/coverage.py",
            "src/research_core/class_verifiers.py",
            "src/research_core/access_verifiers.py",
            "src/research_core/verification.py",
        ],
        "dependencies": ["SHE01", "EE02"],
        "remaining": (
            "Claim generation is still PARTIAL for a few classes whose scope cannot be "
            "generated automatically (AZ-04, AZ-05, AZ-06, BL-03, BL-05, BL-06), and "
            "three classes are declared not representable (BRW-03 clickjacking needs a "
            "framing browser, BRW-05 request smuggling needs a parser pair, INJ-10 needs "
            "a source-to-sink model). No class is mock-backed."
        ),
    },
    {
        "id": "CLS-XSS",
        "title": "XSS and DOM/client-side runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "XSS subclasses have deterministic verifiers: reflected/stored use response-context evidence, and DOM XSS uses a governed read-only browser probe with encrypted rendered-page Evidence, stored canary/marker binding and three-valued verification.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/taxonomy.py",
            "src/research_core/dom_xss_verification.py",
            "src/research_core/browser_dom_attempt.py",
            "src/research_core/adapters.py",
            "src/research_core/verification.py",
            "tests/test_dom_xss_verification.py",
            "tests/test_browser_dom_attempt.py",
        ],
        "dependencies": ["RE07", "EE02"],
        "remaining": "The DOM probe requires an explicitly configured host browser MCP server, is read-only/navigation-only, and does not perform active browser DAST or form submission.",
    },
    {
        "id": "CLS-SSRF",
        "title": "SSRF runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "SSRF has a deterministic class verifier and a live read-only GET probe path: when an explicit controlled OAST receiver is configured, the probe supplies a per-attempt callback URL, waits for and stores encrypted callback Evidence, correlates the callback token to the probe request, and confirms only on a received callback.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/oast.py",
            "src/research_core/live_class_attempt.py",
            "src/research_core/claim_integrity.py",
            "src/research_core/class_verifiers.py",
            "tests/test_live_oast.py",
            "tests/test_precision_matrix.py",
        ],
        "dependencies": ["EE01", "EE02"],
        "remaining": "Live SSRF requires an explicitly started and configured OAST receiver; live XXE/deserialization probes that need request bodies remain approval-gated. Callback receipt proves a callback arrived and correlates to this probe, not that the server-side cause was independently attributed beyond that scope.",
    },
    {
        "id": "CLS-XXE",
        "title": "XXE and parser runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "XXE has a deterministic verifier and an approval-bound OAST-assisted XML request-body workflow: the exact XML POST produces a pending approval and sends nothing until approved, then one governed dispatch is correlated to callback Evidence and verified.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/class_verifiers.py",
            "src/research_core/oast.py",
            "src/research_core/oast_body_probe.py",
            "tests/test_class_verifiers.py",
            "tests/test_oast_body_probe.py",
        ],
        "dependencies": ["SRF-06"],
        "remaining": "The body workflow is loopback-lab only in this release and requires an explicit OAST receiver plus exact researcher approval for every XML POST; the read-only sweep still sends no XML body.",
    },
    {
        "id": "CLS-TRAV",
        "title": "Path traversal runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "Path traversal has a deterministic file-signature verifier and a read-only GET live probe with bounded traversal parameters and projected Evidence.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/taxonomy.py",
            "src/research_core/class_verifiers.py",
            "src/research_core/live_class_attempt.py",
            "tests/test_live_orchestration.py",
        ],
        "dependencies": ["SHE01"],
        "remaining": "Only the read-only GET traversal probe is live-enabled; encoded/path-normalization matrix variants and traversal via state-changing operations remain outside the enabled sweep.",
    },
    {
        "id": "CLS-DESER",
        "title": "Deserialization runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "Deserialization remains taxonomy-only and never executes untrusted payloads.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": ["src/research_core/taxonomy.py"],
        "dependencies": ["SRF-06"],
        "remaining": "Safe inert gadget simulation only.",
    },
    {
        "id": "CLS-MIS",
        "title": "Security misconfiguration runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "Security header, debug-exposure and backup-exposure subclasses have deterministic verifiers and read-only live probes; sensitive data observation remains local, and cloud/storage remains observation-only.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/sensitive_data.py",
            "src/research_core/taxonomy.py",
            "src/research_core/class_verifiers.py",
            "src/research_core/live_class_attempt.py",
            "tests/test_live_orchestration.py",
        ],
        "dependencies": ["EA07"],
        "remaining": "Live probes are bounded to read-only GET checks for headers, debug paths and backup paths; cloud provider inventory and a distinct secret-exposure verifier remain unimplemented.",
    },
    {
        "id": "CLS-BRW",
        "title": "Browser and protocol runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "CORS, open-redirect, host-header, cache-poisoning and cache-deception subclasses have deterministic verifiers and governed read-only live probes; DOM XSS uses the browser probe; clickjacking and request smuggling remain unrepresentable without framing/parser primitives.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/taxonomy.py",
            "src/research_core/class_verifiers.py",
            "src/research_core/dom_xss_verification.py",
            "tests/test_live_orchestration.py",
            "tests/test_dom_xss_verification.py",
        ],
        "dependencies": ["RE07", "ADP-03"],
        "remaining": "Clickjacking (BRW-03) and HTTP request smuggling (BRW-05) remain declared unrepresentable; no active browser DAST or parser-pair transport is enabled.",
    },
    {
        "id": "CLS-CACHE",
        "title": "Cache and request-smuggling runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "Cache-poisoning (loopback-only probe) and cache-deception have deterministic verifiers and governed live probes; request smuggling remains unrepresentable without a front-end/back-end parser pair.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/taxonomy.py",
            "src/research_core/class_verifiers.py",
            "tests/test_live_orchestration.py",
        ],
        "dependencies": ["EE01", "ODD-02"],
        "remaining": "Request smuggling remains declared unrepresentable; a parser-pair differential design and egress mediation are not implemented.",
    },
    {
        "id": "CLS-CLOUD",
        "title": "Cloud and infrastructure web-security runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "Cloud/storage permission observation is available over synthetic local policy documents and stored as Evidence; live provider inventory remains disabled and fails closed.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/cloud_observation.py",
            "src/research_core/class_readiness.py",
            "tests/test_cls_cloud.py",
        ],
        "dependencies": ["RA07", "ADP-02"],
        "remaining": "Live cloud inventory and provider metadata Evidence require an authorized provider adapter that does not exist in this phase.",
    },
    {
        "id": "CLS-AUTH-SESSION",
        "title": "Authentication session lifecycle governed workflow",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "AUTH-05 session lifecycle is available as a governed loopback workflow over execute_live_request: pre-auth probe, approval-bound login, authenticated probe, approval-bound logout and revocation probe, with only hashed session references in Evidence.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/session_lifecycle.py",
            "src/research_core/access_verifiers.py",
            "src/research_core/execution.py",
            "tests/test_session_lifecycle.py",
        ],
        "dependencies": ["EE01", "EE10", "ADP-01"],
        "remaining": "The workflow is cookie-based and loopback-lab only in this release; raw cookies stay in process memory across the approved sequence, and MFA/SSO/browser session capture is not automated.",
    },
    {
        "id": "CLS-BUSINESS",
        "title": "Stateful and concurrent business-logic scenario runner",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "A governed loopback scenario runner executes ordered or bounded-concurrent state-changing steps only with an exact researcher approval per step; BL-01/BL-03/BL-06 Evidence is read by deterministic verifiers after execution.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/scenario_runner.py",
            "src/research_core/access_verifiers.py",
            "src/research_core/stateful_mock.py",
            "src/research_core/lab_effect_execution.py",
            "tests/test_scenario_runner.py",
            "tests/test_stateful_phase1.py",
        ],
        "dependencies": ["EE01", "EE10", "ADP-01"],
        "remaining": "The live runner is loopback-lab only, bounded to 20 steps and concurrency groups of 2-4 identical operations; broader business-logic scenario planning and non-loopback release require separate review.",
    },
    {
        "id": "MOCK-01",
        "title": "Default configuration cannot perform outbound external operations",
        "parent": "D04",
        "source": V07,
        "section": "4. Execution Policy & Safety Boundaries",
        "anchor": "Mock-Only",
        "behavior": "Adapter selection defaults to mock; no live HTTP, DNS, browser, mailbox, model, MCP, research, or submission call is reachable.",
        "owner": "adapters",
        "implementation": "COMPLETE",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "tests/test_phase5_adapters.py"],
        "dependencies": ["EE01"],
        "remaining": "Maintain as a release invariant.",
    },
    {
        "id": "MOCK-02",
        "title": "Disabled adapters fail closed and never silently fall back",
        "parent": "D04",
        "source": V07,
        "section": "4. Execution Policy & Safety Boundaries",
        "anchor": "Mock-Only",
        "behavior": "Unavailable/disabled adapters raise a typed failure; they do not downgrade to a permissive transport.",
        "owner": "adapters",
        "implementation": "COMPLETE",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "tests/test_phase5_adapters.py"],
        "dependencies": ["ADP-01", "ADP-04", "ADP-06", "ADP-10"],
        "remaining": "Re-validate per adapter before live enablement.",
    },
    {
        "id": "MOCK-03",
        "title": "No component has a direct unauthorized target egress path",
        "parent": "EE01",
        "source": V08,
        "section": "37. Investigation & Testing Execution Engine",
        "anchor": "Mandatory Per-Operation Policy Check",
        "behavior": "Agent, planner, browser, dashboard, and specialized services can only request target traffic through the Execution Engine and Request Gateway.",
        "owner": "execution-engine",
        "implementation": "COMPLETE",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/execution.py", "src/research_core/dispatch.py"],
        "dependencies": ["EE01", "EE10"],
        "remaining": "Live adapters must be integrated through the same gateway.",
    },
]

_DEFERRED_DECISIONS = {
    "DDR-02": "Taxonomy ownership in a future multi-user deployment.",
    "DDR-03": "Activation of external research sources.",
    "DDR-05": "Composite-chain aggregate conclusion semantics.",
    "DDR-07": "Live state-changing execution approval model.",
    "RWA09": "Detailed report-writing design remains deferred.",
}

PHASE7_WORK_PACKAGES = {
    "WP0": {"title": "Baseline and Phase 6 verification", "status": "IMPLEMENTED", "evidence": ["docs/architecture/phase7-implementation-report.md"]},
    "WP1": {"title": "Final-vision compliance and gap elimination", "status": "PARTIAL", "evidence": ["docs/architecture/architecture-requirement-registry.json"]},
    "WP2": {"title": "Core orchestration completion", "status": "PARTIAL", "evidence": ["src/research_core/orchestrator.py", "src/research_core/campaign_loop.py"]},
    "WP3": {"title": "Recon and application understanding", "status": "PARTIAL", "evidence": ["src/research_core/recon.py", "src/research_core/handoff.py"]},
    "WP4": {"title": "Hunting engine completion", "status": "PARTIAL", "evidence": ["src/research_core/hunting.py", "src/research_core/feature_review.py"]},
    "WP5": {"title": "Security hypothesis engine completion", "status": "PARTIAL", "evidence": ["src/research_core/hypothesis_evolution.py", "src/research_core/claim_integrity.py"]},
    "WP6": {"title": "Semantic reasoning and specialist collaboration", "status": "BLOCKED_BY_ACTIVE_POLICY", "evidence": ["src/research_core/provider_readiness.py"]},
    "WP7": {"title": "Execution and adapter completion", "status": "PARTIAL", "evidence": ["src/research_core/execution.py", "src/research_core/adapters.py"]},
    "WP8": {"title": "Approved vulnerability-class coverage", "status": "PARTIAL", "evidence": ["src/research_core/class_mock.py", "tests/test_phase6_integration.py"]},
    "WP9": {"title": "Evidence, verification and finding quality", "status": "PARTIAL", "evidence": ["src/research_core/verification.py", "src/research_core/reporting.py"]},
    "WP10": {"title": "Memory, knowledge and learning", "status": "PARTIAL", "evidence": ["src/research_core/learning.py"]},
    "WP11": {"title": "Accounts, identity and mailbox", "status": "IMPLEMENTED", "evidence": ["src/research_core/mailbox.py", "src/research_core/test_accounts.py"]},
    "WP12": {"title": "Campaigns, scheduler and long-running autonomy", "status": "PARTIAL", "evidence": ["src/research_core/scheduler_service.py", "src/research_core/cancellation.py"]},
    "WP13": {"title": "Researcher application and usability", "status": "PARTIAL", "evidence": ["src/research_core/dashboard.py", "src/research_core/web_ui.py", "scripts/zetsu"]},
    "WP14": {"title": "Reporting, impact and handoff", "status": "PARTIAL", "evidence": ["src/research_core/reporting.py"]},
    "WP15": {"title": "Product security, reliability and engineering quality", "status": "PARTIAL", "evidence": ["tests/test_phase5_security.py", "tests/test_phase7_integration.py"]},
    "WP16": {"title": "Deployment and local operational readiness", "status": "PARTIAL", "evidence": ["scripts/zetsu", "src/research_core/health.py", "docs/operations/phase7-operations.md"]},
    "WP17": {"title": "Strict boundary and real integration preparation", "status": "IMPLEMENTED", "evidence": ["src/research_core/adapters.py"]},
    "WP18": {"title": "Full end-to-end product validation", "status": "PARTIAL", "evidence": ["tests/test_full_mock_integration.py", "tests/test_phase7_integration.py"]},
    "WP19": {"title": "Performance and research-quality evaluation", "status": "PARTIAL", "evidence": ["docs/testing/phase7-research-quality.md"]},
}

PHASE6_WORK_PACKAGES = {
    "WP0": {"title": "Architecture-to-code reassessment", "status": "IMPLEMENTED", "evidence": ["docs/architecture/phase6-implementation-report.md", "docs/architecture/architecture-requirement-registry.json"]},
    "WP1": {"title": "Security and authority hardening", "status": "IMPLEMENTED", "evidence": ["tests/test_phase5_security.py", "tests/test_phase6_integration.py"]},
    "WP2": {"title": "Adapter architecture integration", "status": "IMPLEMENTED", "evidence": ["src/research_core/execution.py", "src/research_core/adapters.py", "tests/test_phase6_integration.py"]},
    "WP3": {"title": "End-to-end research lifecycle", "status": "PARTIAL", "evidence": ["src/research_core/orchestrator.py", "tests/test_full_mock_integration.py"]},
    "WP4": {"title": "Hunting, hypothesis, verification and critic integration", "status": "PARTIAL", "evidence": ["src/research_core/hunting.py", "src/research_core/verification.py", "src/research_core/feature_review.py"]},
    "WP5": {"title": "Durable scheduling, notifications and cancellation", "status": "IMPLEMENTED", "evidence": ["src/research_core/scheduler_service.py", "src/research_core/cancellation.py", "tests/test_phase6_integration.py"]},
    "WP6": {"title": "Persistent state, Evidence and recovery reliability", "status": "PARTIAL", "evidence": ["src/research_core/checkpoint.py", "src/research_core/evidence_backup.py", "tests/test_phase6_integration.py"]},
    "WP7": {"title": "Approved vulnerability-class behavior", "status": "PARTIAL", "evidence": ["src/research_core/class_mock.py", "src/research_core/claim_integrity.py", "tests/test_phase6_integration.py"]},
    "WP8": {"title": "Authentication, mailbox and session lifecycle", "status": "IMPLEMENTED", "evidence": ["src/research_core/mailbox.py", "src/research_core/test_accounts.py", "tests/test_phase5_mailbox.py"]},
    "WP9": {"title": "Specialist and research integration", "status": "PARTIAL", "evidence": ["src/research_core/provider_readiness.py", "src/research_core/research_agents.py"]},
    "WP10": {"title": "Researcher control and operational transparency", "status": "IMPLEMENTED", "evidence": ["src/research_core/dashboard.py", "src/research_core/web_ui.py", "src/research_core/cli.py"]},
    "WP11": {"title": "Reporting, finding quality and handoff", "status": "PARTIAL", "evidence": ["src/research_core/reporting.py", "src/research_core/report_library.py"]},
    "WP12": {"title": "End-to-end and adversarial validation", "status": "IMPLEMENTED", "evidence": ["tests/test_phase6_integration.py", "tests/test_full_mock_integration.py"]},
}

PHASE5_WORK_PACKAGES = {
    "WP-01": {
        "title": "Critical security stabilization",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/graphql_protocol.py",
            "src/research_core/policy.py",
            "src/research_core/rest_graphql_mock.py",
            "src/research_core/claim_integrity.py",
            "src/research_core/broker_process.py",
            "tests/test_phase5_security.py",
        ],
    },
    "WP-02": {
        "title": "Canonical architecture requirement registry",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/architecture_registry.py",
            "docs/architecture/architecture-requirement-registry.json",
            "scripts/architecture_registry.py",
            "tests/test_phase5_registry.py",
        ],
    },
    "WP-03": {
        "title": "Recon-to-Hunting handoff consumption",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/campaign.py",
            "src/research_core/handoff.py",
            "tests/test_phase5_handoff.py",
        ],
    },
    "WP-04": {
        "title": "Durable bounded autonomous investigation",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/campaign_loop.py",
            "src/research_core/campaign.py",
            "src/research_core/checkpoint.py",
            "tests/test_phase5_loop.py",
        ],
    },
    "WP-05": {
        "title": "Researcher identity, mailbox, and account lifecycle",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/mailbox.py",
            "src/research_core/test_accounts.py",
            "tests/test_phase5_mailbox.py",
        ],
    },
    "WP-06": {
        "title": "Production adapter architecture",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/adapters.py",
            "docs/architecture/adapter-architecture.md",
            "tests/test_phase5_adapters.py",
        ],
    },
    "WP-07": {
        "title": "Execution and Evidence readiness",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/execution.py",
            "src/research_core/evidence_backup.py",
            "src/research_core/store.py",
            "tests/test_phase5_execution.py",
        ],
    },
    "WP-08": {
        "title": "Vulnerability-class and runtime readiness",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/class_readiness.py",
            "tests/test_phase5_classes.py",
        ],
    },
    "WP-09": {
        "title": "Specialist reasoning and provider readiness",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/provider_readiness.py",
            "tests/test_phase5_providers.py",
        ],
    },
    "WP-10": {
        "title": "Researcher interface and operational control",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/dashboard.py",
            "src/research_core/web_ui.py",
            "src/research_core/cli.py",
            "tests/test_phase5_ui.py",
        ],
    },
}


def _read(root: Path, relative: str) -> str:
    path = root / relative
    if not path.exists():
        raise FileNotFoundError(f"Architecture source is missing: {relative}")
    return path.read_text(encoding="utf-8")


def _requirement_headings(text: str) -> dict[str, dict[str, object]]:
    found: dict[str, dict[str, object]] = {}
    section = ""
    for number, line in enumerate(text.splitlines(), start=1):
        section_match = _SECTION.match(line)
        if section_match:
            section = section_match.group(1).strip()
        match = _HEADING.match(line)
        if match:
            found[match.group(1)] = {
                "title": match.group(2).strip(),
                "section": section,
                "line": number,
            }
    return found


def _table_only_ids(text: str, source: str) -> dict[str, dict[str, object]]:
    found: dict[str, dict[str, object]] = {}
    section = ""
    for number, line in enumerate(text.splitlines(), start=1):
        section_match = _SECTION.match(line)
        if section_match:
            section = section_match.group(1).strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        identifier = cells[0]
        if not re.fullmatch(r"[A-Z]{2,5}\d{2}", identifier):
            continue
        if identifier in found:
            continue
        found[identifier] = {
            "title": cells[1],
            "section": section,
            "line": number,
            "source": source,
        }
    return found


def _matrix_rows(text: str) -> dict[str, dict[str, object]]:
    rows: dict[str, dict[str, object]] = {}
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if not cells or not _MATRIX_ID.match(cells[0]):
            continue
        if cells[0].startswith("ADR-"):
            continue
        if len(cells) < 6:
            continue
        rows[cells[0]] = {
            "title": cells[1],
            "reported_status": cells[2],
            "functional": cells[3],
            "integration": cells[4],
            "tests": [item.strip() for item in cells[5].split(";") if item.strip()],
            "sources": [item.strip() for item in cells[6].split(";") if item.strip()]
            if len(cells) > 6
            else [],
        }
    return rows


def _adr_entries(root: Path) -> dict[str, dict[str, object]]:
    entries: dict[str, dict[str, object]] = {}
    tech = _read(root, TECH_ADR)
    line = 0
    for number, text_line in enumerate(tech.splitlines(), start=1):
        match = _ADR_HEADING.match(text_line)
        if match:
            line = number
            entries[match.group(1)] = {
                "title": match.group(2).strip(),
                "source": TECH_ADR,
                "line": line,
                "section": "Technology decisions",
                "governance": "APPROVED",
                "implementation": "COMPLETE",
                "runtime": "LOCAL_REAL_IMPLEMENTATION",
                "behavior": "Approved technology/implementation decision.",
            }
    adr_dir = root / ADR_DIR
    for path in sorted(adr_dir.glob("ADR-*.md")):
        identifier = path.name.split("-", 2)[0] + "-" + path.name.split("-", 2)[1]
        text = path.read_text(encoding="utf-8")
        title = next(
            (item.lstrip("# ").strip() for item in text.splitlines() if item.startswith("#")),
            path.stem,
        )
        entries[identifier] = {
            "title": title,
            "source": f"{ADR_DIR}/{path.name}",
            "line": 1,
            "section": "Implementation ADR",
            "governance": "APPROVED",
            "implementation": "COMPLETE",
            "runtime": "LOCAL_REAL_IMPLEMENTATION",
            "behavior": "Approved additive implementation decision.",
        }
    return entries


def derive_remaining_work(
    *,
    implementation: str,
    runtime_status: str,
    tests: list[str],
    evidence: list[str],
    root: Path | None = None,
) -> str:
    """Describe remaining work using only facts the registry can verify.

    The shared placeholder ("See the implementation matrix ...") is honest but
    uninformative: it reads the same for a tested local implementation and for one
    that has never been exercised. Replacing it with hand-written prose for 305
    entries would manufacture judgement nobody performed, so this composes the
    statement from what is already recorded and mechanically checkable:

    - the implementation completeness and runtime status the entry claims;
    - how many tests cite it, and whether each cited file exists;
    - whether each evidence path resolves;
    - what the runtime status implies about where the remainder lives.

    Every clause is derived, so the text cannot drift from the registry, and a
    reader can verify any claim by opening the cited path.
    """
    if implementation == "COMPLETE":
        return "None recorded for this requirement."

    clauses: list[str] = []

    if implementation == "MISSING":
        clauses.append(
            "No implementation is recorded for this requirement, so it is open "
            "in full."
        )
    else:
        clauses.append(
            "The mock-scope portion is recorded as PARTIAL: implemented and "
            "described, but not complete against the full requirement."
        )

    if runtime_status == "LOCAL_REAL_IMPLEMENTATION":
        clauses.append(
            "Runtime behavior is a real local implementation, so what remains is "
            "scope outside the mock boundary rather than missing local code."
        )
    elif runtime_status == "SYNTHETIC_OR_MOCK":
        clauses.append(
            "Runtime behavior is deterministic mock-only, so the remaining work "
            "is the live semantics the mock stands in for."
        )
    elif runtime_status == "DISABLED":
        clauses.append(
            "The capability is disabled by default and requires separate review "
            "and explicit authorisation before it can be exercised."
        )
    elif runtime_status == "BLOCKED":
        clauses.append(
            "The capability is blocked by an unresolved dependency and cannot "
            "proceed until that dependency is settled."
        )

    if tests:
        missing = [
            item
            for item in tests
            if root is not None and not _test_reference_resolves(item, root)
        ]
        if missing:
            clauses.append(
                f"{len(tests)} test reference(s) are cited, but these do not "
                "resolve and need correcting: " + ", ".join(sorted(missing))
            )
        else:
            clauses.append(
                f"{len(tests)} test(s) exercise this requirement, so its current "
                "behaviour is covered rather than assumed."
            )
    else:
        clauses.append(
            "No test is cited for this requirement, so its current behaviour is "
            "asserted rather than demonstrated."
        )

    unresolved = [
        item
        for item in evidence
        if root is not None and not _evidence_reference_resolves(item, root)
    ]
    if unresolved:
        clauses.append(
            "These evidence references do not resolve and need correcting: "
            + ", ".join(sorted(unresolved))
        )

    return " ".join(clauses)


def _test_reference_resolves(reference: str, root: Path) -> bool:
    """Resolve a test reference, which may be a method name or a path.

    Registry entries cite test *method* names (``test_model_gateway_...``) far
    more often than files, so checking ``tests/<name>.py`` reported every method
    as missing. A citation resolves if it names a file that exists, or a method
    that is defined somewhere under ``tests/``.
    """
    text = str(reference).strip()
    if not text:
        return True
    if "/" in text or text.endswith(".py"):
        if (root / text).exists():
            return True
        return (root / "tests" / text).exists()
    if (root / "tests" / f"{text}.py").exists():
        return True
    if not text.startswith("test_"):
        return True
    # A method name: look for its definition anywhere in the test tree.
    needle = f"def {text}("
    tests_dir = root / "tests"
    if not tests_dir.is_dir():
        return True
    for path in tests_dir.rglob("*.py"):
        try:
            if needle in path.read_text(encoding="utf-8", errors="replace"):
                return True
        except OSError:
            continue
    return False


def _evidence_reference_resolves(reference: str, root: Path) -> bool:
    """Resolve an evidence reference, which may be a path or a description.

    Many entries record a prose summary ("docs/architecture + implemented
    subset") rather than a single file. Only a reference that names one concrete
    existing-looking path is checked; anything else is treated as a description
    and left to the reader rather than reported as broken.
    """
    text = str(reference).strip()
    if not text:
        return True
    if " " in text or "+" in text or "," in text:
        return True
    if "/" not in text and not text.endswith((".md", ".py", ".json")):
        return True
    if (root / text).exists():
        return True
    # A bare filename names a module in the source tree; a bare basename names a
    # document. Entries cite modules this way far more often than by full path.
    for candidate in (
        root / "src" / "research_core" / text,
        root / "docs" / "architecture" / text,
        root / "tests" / text,
    ):
        if candidate.exists():
            return True
    return False


def _runtime_for(identifier: str, implementation: str) -> str:
    if identifier in _BLOCKED_IDS:
        return "BLOCKED"
    if implementation == "SUPERSEDED":
        return "DISABLED"
    if identifier.startswith("RA1") and identifier in {"RA11", "RA12", "RA15"}:
        return "SYNTHETIC_OR_MOCK"
    if identifier.startswith(_SYNTHETIC_RUNTIME_PREFIXES) or identifier in _SYNTHETIC_RUNTIME_IDS:
        return "SYNTHETIC_OR_MOCK"
    if identifier == "D01":
        return "LOCAL_REAL_IMPLEMENTATION"
    return "LOCAL_REAL_IMPLEMENTATION"


# Implementation completeness and operational availability were previously the same
# field: every live-gated capability read as PARTIAL, so "nobody built it" and
# "built, verified, and deliberately dormant" were indistinguishable. This table
# separates them. A row here must be justified by an approval decision and by code
# that actually exists; a fixture, a taxonomy entry, a gate, or an interface does
# NOT qualify as a completed capability.
#
# Deliberately absent, and therefore NOT_OPERATIONAL:
#   * a composed read-only live stack (assembler + wired factory); the sender and
#     transport are separately verified but no module builds the stack
#   * LiveReconEngine -- recon iterates the fixture registry, not a transport
#   * a real Orchestrator -- only MockOrchestrator exists
#   * every CLS-* class verification engine -- taxonomy only
_OPERATIONAL_AVAILABILITY: dict[str, dict[str, str]] = {
    # Complete and verified, switched off by the researcher-controlled activation
    # gate. `SocketSender` dials pinned addresses with no name resolution, no
    # redirect following, and no TLS downgrade; the transport refuses to construct
    # while the flag is False; the permit authority raises before minting.
    "ADP-01": {
        "status": "ACTIVE",
        "reason": (
            "The live HTTP capability is implemented, composed by `live_stack`, "
            "exposed through `LiveTargetHttpAdapter` and enabled after the "
            "researcher-approved safety review; every request still requires the "
            "activation token, active Engagement, reviewed program policy, allowlist, "
            "scope, permit and effect/approval gates."
        ),
        "decision": (
            "docs/architecture/live-capability-design-and-review.md and "
            "live_transport.LIVE_TRANSPORT_ENABLED = True"
        ),
        "restriction": (
            "LiveTransport requires the exact activation token and fails closed on "
            "missing allowlist, resolver, sender or permit; GET/HEAD are read-only, "
            "and state-changing methods require exact researcher approval consumed "
            "at the effect boundary."
        ),
        "evidence": [
            "src/research_core/live_sender.py",
            "src/research_core/live_transport.py",
            "src/research_core/live_resolver.py",
            "src/research_core/live_stack.py",
            "src/research_core/adapters.py",
            "docs/architecture/live-capability-design-and-review.md",
            "tests/test_live_sender.py",
            "tests/test_live_transport.py",
            "tests/test_live_stack.py",
            "tests/test_live_adapter.py",
            "tests/test_live_state_changing.py",
        ],
    },
    "ADP-02": {
        "status": "INACTIVE_BY_APPROVED_DESIGN",
        "reason": (
            "Resolution and validation against globally-routable addresses is "
            "implemented and tested with injected lookups."
        ),
        "decision": "docs/architecture/live-capability-design-and-review.md",
        "restriction": (
            "The resolver is injected, never constructed by a product path, and "
            "the transport defaults to no resolver and refuses."
        ),
        "evidence": [
            "src/research_core/live_resolver.py",
            "tests/test_live_resolver.py",
        ],
    },
    "RA21.03": {
        "status": "INACTIVE_BY_APPROVED_DESIGN",
        "reason": (
            "MCP stays disabled; the local tool catalog and its authorization are "
            "real, and the external executor does not exist."
        ),
        "decision": "DDR-03 / ADP-10 (external acquisition requires approval)",
        "restriction": (
            "The MCP adapter handler is a typed refusal; discovery never grants "
            "execution authority."
        ),
        "evidence": [
            "src/research_core/tool_catalog.py",
            "src/research_core/adapters.py",
        ],
    },
    "DDR-02": {
        "status": "ACTIVE",
        "reason": (
            "Runtime behaviour is implemented with versioned migrations and "
            "researcher-controlled changes; only organizational ownership is a "
            "future multi-user concern."
        ),
        "decision": "docs/architecture/decisions/phase0-ddr-review.md",
        "restriction": "None beyond the append-only taxonomy rules.",
        "evidence": [
            "src/research_core/taxonomy.py",
            "docs/architecture/decisions/phase0-ddr-review.md",
        ],
    },
    # Deferred by an approval: the thing itself was not designed, not merely
    # switched off.
    "DDR-03": {
        "status": "DEFERRED_BY_APPROVED_DESIGN",
        "reason": "External research activation has no approved provider model.",
        "decision": "DDR-03 (UNRESOLVED - BLOCKED)",
        "restriction": (
            "ADR-002 and the mock-only boundary prohibit external providers, "
            "scraping, and source fetching; the adapter refuses."
        ),
        "evidence": ["docs/architecture/decisions/phase0-ddr-review.md"],
    },
    "DDR-05": {
        "status": "DEFERRED_BY_APPROVED_DESIGN",
        "reason": (
            "Aggregate conditions for composite chains were deferred until chains "
            "exist; weakest-link aggregation is what is implemented."
        ),
        "decision": "DDR-05 (UNRESOLVED - DEFERRED)",
        "restriction": (
            "A parent cannot inherit a conclusion; components stay independent."
        ),
        "evidence": ["docs/architecture/decisions/phase0-ddr-review.md"],
    },
    "DDR-07": {
        "status": "ACTIVE",
        "reason": (
            "The state-changing approval model is implemented and enforced at the "
            "live permit and transport effect boundary after the reviewed safety "
            "design; the ownership-intelligence and autonomous planner remain partial."
        ),
        "decision": "docs/architecture/live-capability-design-and-review.md",
        "restriction": (
            "Every live POST/PUT/PATCH/DELETE requires STATE_CHANGING, a stated "
            "recovery plan, a policy-allowed method, an effect-tier-matched permit "
            "and an explicit researcher approval bound to the exact fingerprint; "
            "approval and permit are single-use and consumed at the effect boundary."
        ),
        "evidence": [
            "src/research_core/effect_authorisation.py",
            "src/research_core/live_transport.py",
            "src/research_core/research_store.py",
            "docs/architecture/live-capability-design-and-review.md",
            "tests/test_live_state_changing.py",
            "tests/test_live_transport.py",
        ],
    },
    "RWA09": {
        "status": "DEFERRED_BY_APPROVED_DESIGN",
        "reason": "The detailed Report Writing Agent design was deferred.",
        "decision": "RWA09 (DEFERRED BY RESEARCHER)",
        "restriction": "Report writing is draft-only; no submission adapter exists.",
        "evidence": ["docs/architecture/v0.8_architecture_addendum.md"],
    },
    "RWA09.01": {
        "status": "DEFERRED_BY_APPROVED_DESIGN",
        "reason": "The detailed design remains deferred by researcher decision.",
        "decision": "RWA09 (DEFERRED BY RESEARCHER)",
        "restriction": "Report writing is draft-only.",
        "evidence": ["docs/architecture/v0.8_architecture_addendum.md"],
    },
    # Adapter contracts with no implementation behind them. Each is a registered
    # `DisabledProductionAdapter` and a refusing mock handler; there is no real
    # browser, IMAP, provider, research, MCP, storage, onboarding, or submission
    # code to switch on. MARKING THESE INACTIVE WOULD BE THE MOST MISLEADING THING
    # THIS DIMENSION COULD DO, because it would imply the work is finished.
    "ADP-03": {
        "status": "INACTIVE_BY_APPROVED_DESIGN",
        "reason": (
            "A real read-only browser adapter exists: `McpBrowserAdapter` drives a "
            "browser through a Model Context Protocol server discovered from the "
            "host, not a hardcoded path. It is used only by explicit opt-in "
            "(`--browser`) when the host supplies a server; active browser DAST and "
            "unsafe script execution remain disabled."
        ),
        "decision": (
            "docs/architecture/live-capability-design-and-review.md and explicit "
            "researcher browser opt-in."
        ),
        "restriction": (
            "The adapter exposes only read-only browser capture tools and a bounded "
            "two-navigation dom_probe; `browser_run_code_unsafe` and form submission "
            "are refused except the fixed cookie-install template used by session_page. "
            "The DOM XSS attempt service requires ACTIVE Engagement, reviewed policy, "
            "scope/allowlist and explicit local-lab for loopback, and uses a stored "
            "canary/marker claim. Discovery registers nothing, and external MCP tool "
            "catalog execution remains disabled."
        ),
        "evidence": [
            "src/research_core/mcp_client.py",
            "src/research_core/adapters.py",
            "src/research_core/dom_xss_verification.py",
            "src/research_core/browser_dom_attempt.py",
            "tests/test_mcp_browser.py",
            "tests/test_dom_xss_verification.py",
            "tests/test_browser_dom_attempt.py",
        ],
    },
    "ADP-04": {
        "status": "NOT_OPERATIONAL",
        "reason": "An IMAP contract and a synthetic mailbox exist; no IMAP client is implemented.",
        "decision": "DDR-03 / Researcher activation (credentials required), but implementation is also absent.",
        "restriction": "The IMAP adapter is disabled and fails closed.",
        "evidence": ["src/research_core/adapters.py", "src/research_core/mailbox_mock.py"],
    },
    "ADP-05": {
        "status": "ACTIVE",
        "reason": "The synthetic account lifecycle runs on the same contract intended for external providers.",
        "decision": "None required for the synthetic path.",
        "restriction": "No external account provider exists.",
        "evidence": ["src/research_core/adapters.py", "src/research_core/auth_mock.py"],
    },
    "ADP-06": {
        "status": "NOT_OPERATIONAL",
        "reason": "A provider contract exists; no external model provider integration is implemented.",
        "decision": "ADP-06 is disabled by decision, and the implementation is also absent.",
        "restriction": "The provider adapter records provenance and refuses; context minimization is local only.",
        "evidence": ["src/research_core/provider_readiness.py", "src/research_core/adapters.py"],
    },
    "ADP-07": {
        "status": "ACTIVE",
        "reason": (
            "Methodology research runs as an advisory local fixture with context "
            "sanitization; the external source path does not exist."
        ),
        "decision": "DDR-03 for external sources.",
        "restriction": "Advisory only; no execution authority, no external retrieval.",
        "evidence": ["src/research_core/research_agents.py", "src/research_core/adapters.py"],
    },
    "ADP-08": {
        "status": "ACTIVE",
        "reason": "Blind-spot research runs as an advisory local fixture.",
        "decision": "DDR-03 for external sources.",
        "restriction": "Advisory only; no external retrieval.",
        "evidence": ["src/research_core/research_agents.py", "src/research_core/adapters.py"],
    },
    "ADP-09": {
        "status": "ACTIVE",
        "reason": (
            "The reviewed generic public-web adapter is implemented for "
            "sanitised advisory methodology/blind-spot and report-reference "
            "research; engagement-specific external research remains disabled."
        ),
        "decision": (
            "DDR-03 generic sanitised public-web review plus explicit researcher/"
            "OpenCode invocation."
        ),
        "restriction": (
            "Queries are sanitised generic terms only; public HTTPS public-"
            "address retrieval is bounded; sources are untrusted advisory "
            "provenance, never Evidence or authorization; engagement-specific "
            "external research remains disabled."
        ),
        "evidence": [
            "src/research_core/adapters.py",
            "src/research_core/external_research.py",
            "tests/test_external_research.py",
        ],
    },
    "ADP-10": {
        "status": "NOT_OPERATIONAL",
        "reason": (
            "The local tool catalog and its authorization are real, but the "
            "external MCP executor does not exist."
        ),
        "decision": "ADP-10 / DDR-03.",
        "restriction": "The MCP mock handler refuses; discovery grants no authority.",
        "evidence": ["src/research_core/tool_catalog.py", "tests/test_ra21_tool_catalog.py"],
    },
    "ADP-11": {
        "status": "NOT_OPERATIONAL",
        "reason": "An external evidence-storage contract exists; no external store implementation exists.",
        "decision": "ADP-11.",
        "restriction": "The adapter is disabled; local Evidence storage is unchanged.",
        "evidence": ["src/research_core/adapters.py", "src/research_core/evidence.py"],
    },
    "ADP-12": {
        "status": "ACTIVE",
        "reason": (
            "Local structured program-policy ingestion/review and rendered public "
            "program-page onboarding (draft only) are implemented; external "
            "bounty-platform API onboarding is not."
        ),
        "decision": (
            "ADP-12 external platform API automation deferred; page extraction and "
            "local policy review are active through program discovery and "
            "`zetsu program-policy`."
        ),
        "restriction": (
            "Program-page discovery creates DRAFT engagement/policy only and never "
            "activates or authorizes testing; unknown rules are not invented and "
            "required headers are enforced as preconditions, not injected."
        ),
        "evidence": [
            "src/research_core/program_policy.py",
            "src/research_core/program_discovery.py",
            "src/research_core/opencode_expanded.py",
            "src/research_core/policy_enforcement.py",
            "tests/test_program_policy.py",
            "tests/test_program_discovery.py",
        ],
    },
    "ADP-13": {
        "status": "NOT_OPERATIONAL",
        "reason": "A report submission contract exists; no exporter or submitter is implemented.",
        "decision": "ADP-13 / RWA09.",
        "restriction": "The adapter is disabled; reports remain drafts.",
        "evidence": ["src/research_core/adapters.py", "src/research_core/reporting.py"],
    },
    # Class verification engines. The taxonomy registration is real; there is no
    # engine that can execute or verify a finding for these classes. Calling them
    # "inactive" would imply a working verifier sits behind a switch, which is the
    # single most misleading thing this dimension could say.
    "CLS-BRW": {
        "status": "NOT_OPERATIONAL",
        "reason": "Browser/protocol classes are taxonomy-only; no browser verifier exists.",
        "decision": "None required: the capability was never built.",
        "restriction": "The class cannot be planned or promoted.",
        "evidence": ["docs/architecture/v0.7_architecture.md"],
    },
    "CLS-CACHE": {
        "status": "NOT_OPERATIONAL",
        "reason": "Cache/smuggling classes are taxonomy-only; no transport differential exists.",
        "decision": "None required: the capability was never built.",
        "restriction": "The class cannot be executed.",
        "evidence": ["docs/architecture/v0.7_architecture.md"],
    },
    "CLS-DESER": {
        "status": "NOT_OPERATIONAL",
        "reason": "Deserialization is taxonomy-only; no untrusted-payload runtime exists.",
        "decision": "None required: the capability was never built.",
        "restriction": "The class cannot be executed.",
        "evidence": ["docs/architecture/v0.7_architecture.md"],
    },
    "CLS-INJ": {
        "status": "ACTIVE",
        "reason": (
            "Injection subclasses are verifier-backed and the read-only live sweep "
            "covers reflected XSS, SQL, NoSQL, OS command, SSPTI, LDAP/XPath and HTML "
            "injection; DOM XSS has a governed browser probe with stored canary "
            "Evidence. Stored XSS and client-side data-flow INJ-10 remain limited."
        ),
        "decision": "Reviewed live class sweep and explicit browser DOM opt-in.",
        "restriction": (
            "Live probes are GET/HEAD query probes only; DOM requires an explicitly "
            "configured browser server; stored XSS lacks a state-changing live path; "
            "INJ-10 remains unrepresentable without a source-to-sink model."
        ),
        "evidence": [
            "docs/architecture/v0.7_architecture.md",
            "src/research_core/injection_verification.py",
            "src/research_core/class_verifiers.py",
            "src/research_core/browser_dom_attempt.py",
            "tests/test_injection_verification.py",
            "tests/test_browser_dom_attempt.py",
        ],
    },
    "CLS-SSRF": {
        "status": "ACTIVE",
        "reason": (
            "The live read-only SSRF class is implemented end to end: a per-attempt "
            "callback token is issued only when an explicit OAST receiver base URL "
            "is configured, the probe supplies that callback URL, the receiver stores "
            "redacted encrypted OAST_CALLBACK Evidence, and the mapper correlates the "
            "token to the probe request before the deterministic verifier confirms."
        ),
        "decision": "docs/architecture/live-capability-design-and-review.md and explicit `--oast-base-url` opt-in.",
        "restriction": (
            "Without an explicitly started receiver and base URL the SSRF probe fails "
            "closed and sends nothing; the automatic sweep remains GET/HEAD only, so "
            "body-based XXE probes are not executed."
        ),
        "evidence": [
            "src/research_core/oast.py",
            "src/research_core/live_class_attempt.py",
            "src/research_core/claim_integrity.py",
            "src/research_core/class_verifiers.py",
            "tests/test_live_oast.py",
            "tests/test_precision_matrix.py",
        ],
    },
    "CLS-TRAV": {
        "status": "ACTIVE",
        "reason": "Path traversal has a deterministic file-signature verifier and a governed read-only GET traversal probe with projected Evidence.",
        "decision": "Reviewed read-only live class sweep.",
        "restriction": "Only GET/HEAD traversal probes with bounded query parameters are enabled; state-changing and upload path traversal remain outside the sweep.",
        "evidence": [
            "docs/architecture/v0.7_architecture.md",
            "src/research_core/class_verifiers.py",
            "tests/test_live_orchestration.py",
        ],
    },
    "CLS-XSS": {
        "status": "ACTIVE",
        "reason": "Reflected XSS has a read-only live probe and deterministic verifier; DOM XSS has a governed browser DOM attempt service with encrypted rendered-page Evidence and stored canary/marker binding.",
        "decision": "Reviewed live class sweep and explicit browser DOM opt-in.",
        "restriction": "Stored XSS has no live state-changing path; DOM probing requires an explicitly configured host browser MCP server and is navigation-only.",
        "evidence": [
            "src/research_core/adapters.py",
            "src/research_core/browser_dom_attempt.py",
            "src/research_core/dom_xss_verification.py",
            "tests/test_browser_dom_attempt.py",
            "tests/test_dom_xss_verification.py",
        ],
    },
    "CLS-XXE": {
        "status": "ACTIVE",
        "reason": (
            "XXE has a deterministic verifier and an approval-bound OAST-assisted XML "
            "request-body workflow: the exact POST creates a pending approval and sends "
            "nothing until approved, then one governed dispatch is correlated to callback "
            "Evidence and verified."
        ),
        "decision": "docs/architecture/live-capability-design-and-review.md; body execution requires explicit per-operation approval.",
        "restriction": "The body workflow is loopback-lab only in this release and requires an explicit OAST receiver; the read-only sweep still sends no XML body.",
        "evidence": [
            "src/research_core/class_verifiers.py",
            "src/research_core/oast.py",
            "src/research_core/oast_body_probe.py",
            "tests/test_class_verifiers.py",
            "tests/test_oast_body_probe.py",
        ],
    },
    "CLS-MIS": {
        "status": "ACTIVE",
        "reason": (
            "Security-header, debug-exposure and backup-exposure subclasses have "
            "deterministic verifiers and read-only live probes; sensitive-data "
            "observation remains local and cloud/storage observation remains synthetic."
        ),
        "decision": "Reviewed live class sweep for read-only misconfiguration probes.",
        "restriction": "Live probes are GET-only with projected/scrubbed bodies; cloud provider inventory and a distinct secret-exposure verifier do not exist.",
        "evidence": [
            "docs/architecture/v0.7_architecture.md",
            "src/research_core/class_verifiers.py",
            "tests/test_live_orchestration.py",
        ],
    },
    "CLS-AUTH-SESSION": {
        "status": "ACTIVE",
        "reason": (
            "AUTH-05 session lifecycle has a governed loopback workflow with "
            "approval-bound login/logout, in-memory cookie custody and hashed "
            "session references in Evidence, plus a deterministic verifier."
        ),
        "decision": "Reviewed loopback live-request approval path; every state-changing step requires exact researcher approval.",
        "restriction": "Loopback-lab only, cookie-based login/logout sequence; MFA/SSO/browser session capture is not automated and raw cookies never enter Evidence.",
        "evidence": [
            "src/research_core/session_lifecycle.py",
            "src/research_core/access_verifiers.py",
            "tests/test_session_lifecycle.py",
        ],
    },
    "CLS-BUSINESS": {
        "status": "ACTIVE",
        "reason": (
            "A governed loopback scenario runner executes sequential stateful steps "
            "and bounded concurrent race groups only with exact per-step approvals, "
            "and deterministic BL-01/BL-03/BL-06 verifiers read encrypted Evidence."
        ),
        "decision": "Reviewed loopback live-request approval path; no autonomous race sweep.",
        "restriction": "Loopback-lab only, 20-step bound, 2-4 identical concurrent operations, explicit approval per state-changing step; no retry on uncertain outcome.",
        "evidence": [
            "src/research_core/scenario_runner.py",
            "src/research_core/access_verifiers.py",
            "tests/test_scenario_runner.py",
        ],
    },
    "CLS-BRW": {
        "status": "ACTIVE",
        "reason": (
            "CORS, open-redirect, host-header, cache-poisoning and cache-deception "
            "subclasses have deterministic verifiers and governed read-only live probes; "
            "DOM XSS has a governed browser probe; clickjacking and request smuggling "
            "remain declared unrepresentable."
        ),
        "decision": "Reviewed read-only live class sweep and explicit browser DOM opt-in.",
        "restriction": "Live probes are GET-only; DOM requires an explicitly configured host browser; BRW-03 and BRW-05 cannot be represented without framing/parser primitives.",
        "evidence": [
            "src/research_core/class_verifiers.py",
            "src/research_core/dom_xss_verification.py",
            "tests/test_live_orchestration.py",
            "tests/test_dom_xss_verification.py",
        ],
    },
    "CLS-CACHE": {
        "status": "ACTIVE",
        "reason": "Cache-poisoning (loopback-only) and cache-deception have deterministic verifiers and governed live probes; request smuggling remains unrepresentable.",
        "decision": "Reviewed read-only live class sweep with BRW-07 loopback-only.",
        "restriction": "Cache-poisoning is loopback-lab only in this release; request smuggling needs a parser pair and remains unrepresentable.",
        "evidence": [
            "src/research_core/class_verifiers.py",
            "tests/test_live_orchestration.py",
        ],
    },
    "CLS-CLOUD": {
        "status": "ACTIVE",
        "reason": (
            "Cloud/storage permission observation over synthetic local policy "
            "documents is implemented and tested; live provider inventory does not "
            "exist."
        ),
        "decision": "None required for the local observation path.",
        "restriction": "Live provider inventory is disabled and fails closed.",
        "evidence": ["src/research_core/cloud_observation.py", "tests/test_cls_cloud.py"],
    },
    "D06": {
        "status": "NOT_OPERATIONAL",
        "reason": (
            "No external intelligence capability is implemented; there is nothing "
            "to activate."
        ),
        "decision": "D06 / DDR-03",
        "restriction": "The external-research adapter refuses rather than fabricating.",
        "evidence": ["docs/architecture/decisions/phase0-ddr-review.md"],
    },
}


def _availability_fields(identifier: str, implementation: str) -> dict[str, object]:
    """Build the availability fields for one entry.

    Kept separate from `_availability_for` so the same record shape is applied at
    every construction site instead of each site inventing its own.
    """
    status, reason, decision, restriction, evidence = _availability_for(
        identifier, implementation
    )
    return {
        "operational_availability": status,
        "availability_reason": reason,
        "availability_decision": decision,
        "availability_restriction": restriction,
        "availability_evidence": evidence,
    }


def _availability_for(
    identifier: str, implementation: str
) -> tuple[str, str, str, str, list[str]]:
    """Classify operational availability separately from implementation completeness.

    Returns (status, reason, decision, restriction, evidence). An entry not named in
    the table is ACTIVE when its implementation is complete, and NOT_OPERATIONAL
    otherwise: silence must never be read as "deliberately disabled", because that
    would launder a gap into an approved restriction.
    """
    declared = _OPERATIONAL_AVAILABILITY.get(identifier)
    if declared is not None:
        return (
            declared["status"],
            declared["reason"],
            declared["decision"],
            declared["restriction"],
            list(declared["evidence"]),
        )
    if implementation == "MISSING":
        return (
            "NOT_OPERATIONAL",
            "No implementation exists, so there is nothing to activate.",
            "None.",
            "None.",
            [],
        )
    if implementation == "COMPLETE":
        return (
            "ACTIVE",
            "Implemented and available in the shipped configuration.",
            "None required.",
            "None.",
            [],
        )
    # PARTIAL, but running. The capability operates in the shipped (mock-only)
    # configuration; what is incomplete is its behaviour against the full live
    # requirement. `implementation_completeness` records that separately, so this
    # answer stays about whether it runs today rather than how far it reaches.
    return (
        "ACTIVE",
        (
            "Operational within the shipped configuration; incomplete against the "
            "full requirement, which is recorded by implementation_completeness."
        ),
        "None required for the operational portion.",
        "Behaviour against a live target is not available.",
        [],
    )


def _governance_for(identifier: str) -> str:
    return "DEFERRED_BY_RESEARCHER" if identifier in _DEFERRED_IDS else "APPROVED"


def build_registry(root: Path | None = None) -> dict[str, object]:
    root = Path(root or Path(__file__).resolve().parents[2])
    v07 = _read(root, V07)
    v08 = _read(root, V08)
    matrix_text = _read(root, MATRIX)
    headings = {}
    for document, text in ((V07, v07), (V08, v08)):
        for identifier, item in _requirement_headings(text).items():
            headings[identifier] = {**item, "source": document}
    table_only = _table_only_ids(v07, V07)
    for identifier, item in _table_only_ids(v08, V08).items():
        if identifier not in headings:
            table_only[identifier] = item
    matrix = _matrix_rows(matrix_text)
    entries: list[dict[str, object]] = []
    seen: set[str] = set()

    for identifier in sorted(matrix):
        row = matrix[identifier]
        heading = headings.get(identifier)
        table = table_only.get(identifier)
        if heading:
            source = str(heading["source"])
            section = str(heading["section"])
            line = int(heading["line"])
        elif table:
            source = str(table["source"])
            section = str(table["section"])
            line = int(table["line"])
        else:
            source = MATRIX
            section = "Feature Implementation Matrix"
            line = 1
        implementation = _MATRIX_STATUS_MAP.get(
            str(row["reported_status"]), "PARTIAL"
        )
        entry = {
            "id": identifier,
            "title": str(row["title"]),
            "kind": "architecture_requirement",
            "parent_id": None,
            "source_document": source,
            "source_section": section,
            "source_line": line,
            "behavior": str(row["title"]),
            "owner": _OWNER_BY_PREFIX.get(
                re.match(r"[A-Z]+", identifier).group(0)
                if re.match(r"[A-Z]+", identifier)
                else "",
                "unassigned",
            ),
            "implementation_completeness": implementation,
            "runtime_status": _runtime_for(identifier, implementation),
            "governance_status": _governance_for(identifier),
            "evidence": row["sources"] or [MATRIX],
            "tests": row["tests"],
            "dependencies": [],
            "remaining_work": derive_remaining_work(
                implementation=implementation,
                runtime_status=_runtime_for(identifier, implementation),
                tests=list(row["tests"]),
                evidence=list(row["sources"] or [MATRIX]),
                root=root,
            ),
            "matrix_reported_status": row["reported_status"],
            "replacement_id": None,
        }
        entry.update(_ENTRY_TEXT_OVERRIDES.get(identifier, {}))
        entry.update(_availability_fields(identifier, entry["implementation_completeness"]))
        entries.append(entry)
        seen.add(identifier)
        for suffix, behavior, owner in _ATOMIC_SPLITS.get(identifier, []):
            child_id = f"{identifier}.{suffix}"
            if child_id in seen:
                raise ValueError(f"Duplicate atomic requirement ID: {child_id}")
            child_runtime = _ATOMIC_RUNTIME_OVERRIDES.get(
                child_id, _runtime_for(identifier, implementation)
            )
            child_implementation = "PARTIAL"
            entries.append(
                {
                    "id": child_id,
                    "title": behavior,
                    "kind": "atomic_subrequirement",
                    "parent_id": identifier,
                    "source_document": source,
                    "source_section": section,
                    "source_line": line,
                    "behavior": behavior,
                    "owner": owner,
                    "implementation_completeness": implementation,
                    "runtime_status": child_runtime,
                    "governance_status": _governance_for(identifier),
                    "evidence": entry["evidence"],
                    "tests": entry["tests"],
                    "dependencies": [identifier],
                    "remaining_work": entry["remaining_work"],
                    "matrix_reported_status": row["reported_status"],
                    "replacement_id": None,
                }
            )
            entries[-1].update(
                _availability_fields(child_id, str(child_implementation))
            )
            seen.add(child_id)

    # Table-only requirements that are not present in the matrix (defensive).
    for identifier in sorted(set(headings) | set(table_only)):
        if identifier in seen:
            continue
        item = headings.get(identifier) or table_only[identifier]
        entries.append(
            {
                "id": identifier,
                "title": str(item["title"]),
                "kind": "architecture_requirement",
                "parent_id": None,
                "source_document": str(item.get("source", V07)),
                "source_section": str(item["section"]),
                "source_line": int(item["line"]),
                "behavior": str(item["title"]),
                "owner": _OWNER_BY_PREFIX.get(
                    re.match(r"[A-Z]+", identifier).group(0)
                    if re.match(r"[A-Z]+", identifier)
                    else "",
                    "unassigned",
                ),
                "implementation_completeness": "PARTIAL",
                "runtime_status": _runtime_for(identifier, "PARTIAL"),
                "governance_status": _governance_for(identifier),
                "evidence": [MATRIX],
                "tests": [],
                "dependencies": [],
                "remaining_work": "Not represented in the feature matrix; added from source headings.",
                "matrix_reported_status": "NOT_IN_MATRIX",
                "replacement_id": None,
            }
        )
        entries[-1].update(_availability_fields(identifier, "PARTIAL"))
        seen.add(identifier)

    for adr_id, item in _adr_entries(root).items():
        if adr_id in seen:
            continue
        entries.append(
            {
                "id": adr_id,
                "title": str(item["title"]),
                "kind": "implementation_adr",
                "parent_id": None,
                "source_document": str(item["source"]),
                "source_section": str(item["section"]),
                "source_line": int(item["line"]),
                "behavior": str(item["behavior"]),
                "owner": "architecture",
                "implementation_completeness": item["implementation"],
                "runtime_status": item["runtime"],
                "governance_status": item["governance"],
                "evidence": [str(item["source"])],
                "tests": [],
                "dependencies": [],
                "remaining_work": "None recorded for this decision.",
                "matrix_reported_status": "ADR",
                "replacement_id": None,
            }
        )
        entries[-1].update(
            _availability_fields(adr_id, str(item["implementation"]))
        )
        seen.add(adr_id)

    decision_source = "docs/architecture/decisions/phase0-ddr-review.md"
    for decision_id, description in _DEFERRED_DECISIONS.items():
        if decision_id in seen:
            continue
        entries.append(
            {
                "id": decision_id,
                "title": description,
                "kind": "researcher_decision",
                "parent_id": None,
                "source_document": decision_source,
                "source_section": "Deferred researcher decisions",
                "source_line": _line_of_anchor(
                    _read(root, decision_source), decision_id
                ),
                "behavior": description,
                "owner": "researcher",
                "implementation_completeness": "PARTIAL",
                "runtime_status": (
                    "DISABLED" if decision_id != "DDR-02" else "LOCAL_REAL_IMPLEMENTATION"
                ),
                "governance_status": "DEFERRED_BY_RESEARCHER",
                "evidence": [decision_source],
                "tests": [],
                "dependencies": [],
                "remaining_work": (
                    "Researcher-owned decision. Runtime behavior may proceed only "
                    "within the approved safe default."
                ),
                "matrix_reported_status": "DEFERRED",
                "replacement_id": None,
            }
        )
        # A decision that has been taken carries its own record. Without this the
        # registry kept reporting DEFERRED for decisions the researcher had
        # already answered, which is worse than an empty field: it asserts the
        # opposite of the truth.
        entries[-1].update(_ENTRY_TEXT_OVERRIDES.get(decision_id, {}))
        entries[-1].update(
            _availability_fields(
                decision_id, entries[-1]["implementation_completeness"]
            )
        )
        seen.add(decision_id)

    for supplemental in SUPPLEMENTAL_REQUIREMENTS:
        identifier = str(supplemental["id"])
        if identifier in seen:
            raise ValueError(f"Duplicate supplemental requirement ID: {identifier}")
        entries.append(
            {
                "id": identifier,
                "title": supplemental["title"],
                "kind": "supplemental_atomic_requirement",
                "parent_id": supplemental["parent"],
                "source_document": supplemental["source"],
                "source_section": supplemental["section"],
                "source_line": _line_of_anchor(
                    _read(root, str(supplemental["source"])),
                    str(supplemental["anchor"]),
                ),
                "behavior": supplemental["behavior"],
                "owner": supplemental["owner"],
                "implementation_completeness": supplemental["implementation"],
                "runtime_status": supplemental["runtime"],
                "governance_status": supplemental["governance"],
                "evidence": list(supplemental["evidence"]),
                "tests": list(_SUPPLEMENTAL_TESTS.get(identifier, [])),
                "dependencies": list(supplemental["dependencies"]),
                "remaining_work": supplemental["remaining"],
                "matrix_reported_status": "SUPPLEMENTAL",
                "replacement_id": None,
            }
        )
        # An override is how a supplemental entry records work that was actually
        # done. Without this, the registry kept reporting the original
        # description after the code had moved -- the same staleness the DDR
        # branch had.
        entries[-1].update(_ENTRY_TEXT_OVERRIDES.get(identifier, {}))
        entries[-1].update(
            _availability_fields(
                identifier, str(entries[-1]["implementation_completeness"])
            )
        )
        seen.add(identifier)

    entries.sort(key=lambda item: str(item["id"]))
    counts = Counter(str(item["implementation_completeness"]) for item in entries)
    runtime_counts = Counter(str(item["runtime_status"]) for item in entries)
    governance_counts = Counter(str(item["governance_status"]) for item in entries)
    availability_counts = Counter(
        str(item["operational_availability"]) for item in entries
    )
    return {
        "schema_version": REGISTRY_SCHEMA_VERSION,
        "generated_from": {
            "v0.7": V07,
            "v0.8": V08,
            "feature_matrix": MATRIX,
            "technology_decisions": TECH_ADR,
            "implementation_adr_directory": ADR_DIR,
        },
        "id_reconciliation": {
            "matrix_architecture_ids": len(matrix),
            "matrix_implementation_adrs": 9,
            "matrix_total_rows": len(matrix) + 9,
            "requirement_headings": len(headings),
            "table_only_requirements": len(table_only),
            "atomic_split_entries": sum(len(items) for items in _ATOMIC_SPLITS.values()),
            "supplemental_atomic_requirements": len(SUPPLEMENTAL_REQUIREMENTS),
            "registry_entry_total": len(entries),
            "note": (
                "The 254 architecture IDs and 9 ADRs are distinct base rows. "
                "Registry entries are larger because compound requirements are "
                "atomized and prose-only subrequirements are added; the extra "
                "entries do not inflate the base requirement count."
            ),
        },
        "deferred_researcher_decisions": _DEFERRED_DECISIONS,
        "phase5_work_packages": PHASE5_WORK_PACKAGES,
        "phase6_work_packages": PHASE6_WORK_PACKAGES,
        "phase7_work_packages": PHASE7_WORK_PACKAGES,
        "entries": entries,
        "counts": {
            "implementation_completeness": dict(sorted(counts.items())),
            "runtime_status": dict(sorted(runtime_counts.items())),
            "governance_status": dict(sorted(governance_counts.items())),
            "operational_availability": dict(sorted(availability_counts.items())),
        },
    }


def _line_of_anchor(text: str, anchor: str) -> int:
    for number, line in enumerate(text.splitlines(), start=1):
        if anchor.lower() in line.lower():
            return number
    return 1


def _test_function_names(root: Path) -> set[str]:
    names: set[str] = set()
    tests_dir = root / "tests"
    if not tests_dir.exists():
        return names
    pattern = re.compile(r"^\s*def (test_[A-Za-z0-9_]+)\(", re.M)
    for path in sorted(tests_dir.glob("test_*.py")):
        names.update(pattern.findall(path.read_text(encoding="utf-8")))
    return names


def validate_registry(registry: dict, root: Path | None = None) -> list[str]:
    root = Path(root or Path(__file__).resolve().parents[2])
    issues: list[str] = []
    entries = registry.get("entries", [])
    if not isinstance(entries, list) or not entries:
        return ["Registry contains no entries"]
    seen: set[str] = set()
    source_cache: dict[str, str] = {}
    for entry in entries:
        identifier = str(entry.get("id", ""))
        if not identifier:
            issues.append("Registry entry has no ID")
            continue
        if identifier in seen:
            issues.append(f"Duplicate registry ID: {identifier}")
        seen.add(identifier)
        for field, values in (
            ("implementation_completeness", IMPLEMENTATION_VALUES),
            ("runtime_status", RUNTIME_VALUES),
            ("governance_status", GOVERNANCE_VALUES),
            ("operational_availability", UNAVAILABILITY_VALUES),
        ):
            if str(entry.get(field, "")) not in values:
                issues.append(f"{identifier}: invalid {field}")
        # An availability claim is only meaningful with its justification. Without
        # this, an entry could be marked INACTIVE or DEFERRED with no decision, no
        # restriction, and no evidence -- which is how a gap gets laundered into an
        # approved restriction.
        availability = str(entry.get("operational_availability", ""))
        if availability in {"INACTIVE_BY_APPROVED_DESIGN", "DEFERRED_BY_APPROVED_DESIGN"}:
            for field in (
                "availability_reason",
                "availability_decision",
                "availability_restriction",
            ):
                if not str(entry.get(field, "")).strip():
                    issues.append(
                        f"{identifier}: {availability} requires {field}"
                    )
            if not entry.get("availability_evidence"):
                issues.append(
                    f"{identifier}: {availability} requires availability_evidence"
                )
        # Implementation cannot be COMPLETE while nothing operational exists for a
        # capability that is supposed to run: that combination is always a mistake,
        # in either direction.
        if availability == "NOT_OPERATIONAL" and str(
            entry.get("implementation_completeness")
        ) == "COMPLETE":
            issues.append(
                f"{identifier}: COMPLETE implementation marked NOT_OPERATIONAL"
            )
        source = str(entry.get("source_document", ""))
        if source not in source_cache:
            path = root / source
            if not path.exists():
                issues.append(f"{identifier}: source document missing: {source}")
                source_cache[source] = ""
            else:
                source_cache[source] = path.read_text(encoding="utf-8")
        text = source_cache[source]
        if text:
            line = int(entry.get("source_line", 0) or 0)
            if line < 1 or line > len(text.splitlines()):
                issues.append(f"{identifier}: source line is out of range")
        parent = entry.get("parent_id")
        if parent is not None and str(parent) not in seen and str(parent) not in {
            str(item.get("id")) for item in entries
        }:
            issues.append(f"{identifier}: parent {parent} is not in the registry")
        if entry["implementation_completeness"] == "SUPERSEDED" and not entry.get(
            "replacement_id"
        ):
            issues.append(f"{identifier}: superseded entry lacks a replacement ID")
        if not str(entry.get("behavior", "")).strip():
            issues.append(f"{identifier}: missing required behavior")

    test_names = _test_function_names(root)
    for entry in entries:
        for reference in entry.get("tests") or []:
            token = str(reference).strip()
            if not token:
                continue
            if not re.fullmatch(r"test_[A-Za-z0-9_]+", token):
                issues.append(
                    f"{entry.get('id')}: test reference is not a test function: "
                    f"{token!r}"
                )
            elif token not in test_names:
                issues.append(
                    f"{entry.get('id')}: test reference does not exist: {token}"
                )

    matrix = _matrix_rows(_read(root, MATRIX))
    for identifier in matrix:
        if identifier not in seen:
            issues.append(f"Matrix requirement missing from registry: {identifier}")
    for identifier in _adr_entries(root):
        if identifier not in seen:
            issues.append(f"Implementation ADR missing from registry: {identifier}")
    v07 = _read(root, V07)
    v08 = _read(root, V08)
    for document, text in ((V07, v07), (V08, v08)):
        for identifier in _requirement_headings(text):
            if identifier not in seen:
                issues.append(
                    f"{document} requirement heading missing from registry: {identifier}"
                )
    if len(matrix) != 254:
        issues.append(f"Feature matrix base ID count changed: {len(matrix)} (expected 254)")
    adr_count = len(_adr_entries(root))
    if adr_count != 14:
        issues.append(
            f"Implementation/technology ADR count is {adr_count} (expected 14: 9 technology + 5 architecture)"
        )
    return issues


def write_registry(root: Path | None = None) -> Path:
    root = Path(root or Path(__file__).resolve().parents[2])
    registry = build_registry(root)
    issues = validate_registry(registry, root)
    if issues:
        raise ValueError("Registry validation failed:\n" + "\n".join(issues))
    target = root / REGISTRY_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(registry, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    return target
