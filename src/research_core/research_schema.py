"""Additive schema for the complete mock-only research workflow."""

RESEARCH_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_metadata (
    component TEXT PRIMARY KEY,
    version INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS programs (
    program_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL UNIQUE REFERENCES engagements(engagement_id),
    name TEXT NOT NULL,
    platform TEXT NOT NULL,
    state TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    roe_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    origin TEXT NOT NULL,
    kind TEXT NOT NULL,
    scope_status TEXT NOT NULL,
    eligibility TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    UNIQUE(engagement_id, origin)
);

CREATE TABLE IF NOT EXISTS applications (
    application_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    asset_id TEXT NOT NULL REFERENCES assets(asset_id),
    name TEXT NOT NULL,
    technology TEXT NOT NULL,
    evidence_id TEXT REFERENCES evidence(evidence_id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS features (
    feature_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    application_id TEXT NOT NULL REFERENCES applications(application_id),
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence_id TEXT REFERENCES evidence(evidence_id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS feature_investigations (
    investigation_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    feature_id TEXT NOT NULL UNIQUE REFERENCES features(feature_id),
    state TEXT NOT NULL,
    feature_model_json TEXT NOT NULL,
    version INTEGER NOT NULL,
    review_outcome TEXT,
    review_rationale TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS feature_review_records (
    review_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES feature_investigations(investigation_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    version INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    rationale TEXT NOT NULL,
    checks_json TEXT NOT NULL,
    gaps_json TEXT NOT NULL,
    evolution_proposals_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS feature_review_contexts (
    review_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    review_version INTEGER NOT NULL,
    reconstruction_json TEXT NOT NULL,
    comparison_json TEXT NOT NULL,
    evidence_refs_json TEXT NOT NULL,
    claim_refs_json TEXT NOT NULL,
    verification_refs_json TEXT NOT NULL,
    unknowns_json TEXT NOT NULL,
    proposals_json TEXT NOT NULL DEFAULT '[]',
    checkpoint_effect_json TEXT NOT NULL,
    review_kind TEXT NOT NULL,
    deterministic INTEGER NOT NULL DEFAULT 1,
    independent_review_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hypotheses (
    hypothesis_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    feature_id TEXT NOT NULL REFERENCES features(feature_id),
    investigation_id TEXT NOT NULL REFERENCES feature_investigations(investigation_id),
    title TEXT NOT NULL,
    claim TEXT NOT NULL,
    mode TEXT NOT NULL,
    lifecycle TEXT NOT NULL,
    conclusion TEXT NOT NULL,
    version INTEGER NOT NULL,
    confidence TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    claim_scope_json TEXT NOT NULL DEFAULT '{}',
    technique_id TEXT NOT NULL DEFAULT '',
    playbook_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hypothesis_versions (
    hypothesis_id TEXT NOT NULL REFERENCES hypotheses(hypothesis_id),
    version INTEGER NOT NULL,
    claim TEXT NOT NULL,
    lifecycle TEXT NOT NULL,
    conclusion TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    claim_scope_json TEXT NOT NULL DEFAULT '{}',
    rationale TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (hypothesis_id, version)
);

CREATE TABLE IF NOT EXISTS hypothesis_conclusion_verifications (
    verification_id TEXT PRIMARY KEY,
    hypothesis_id TEXT NOT NULL REFERENCES hypotheses(hypothesis_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    attempt_ids_json TEXT NOT NULL,
    scope_json TEXT NOT NULL,
    evidence_mapping_json TEXT NOT NULL,
    outcome TEXT NOT NULL,
    rationale TEXT NOT NULL,
    verifier_kind TEXT NOT NULL,
    provider TEXT NOT NULL,
    guarantee TEXT NOT NULL DEFAULT 'DETERMINISTIC_VALIDATION',
    hypothesis_version INTEGER NOT NULL DEFAULT 0,
    claim_fingerprint TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS methodology_research_findings (
    finding_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    investigation_id TEXT,
    hypothesis_id TEXT,
    feature_id TEXT,
    vulnerability_class TEXT NOT NULL,
    methodology TEXT NOT NULL,
    relevance TEXT NOT NULL,
    preconditions_json TEXT NOT NULL,
    potential_test_path TEXT NOT NULL,
    expected_observations_json TEXT NOT NULL,
    edge_cases_json TEXT NOT NULL,
    bypass_possibilities_json TEXT NOT NULL,
    sources_json TEXT NOT NULL,
    source_quality TEXT NOT NULL,
    uncertainty TEXT NOT NULL,
    limitations TEXT NOT NULL,
    provider TEXT NOT NULL,
    external_access INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blind_spot_findings (
    finding_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    feature_id TEXT,
    opportunity TEXT NOT NULL,
    supporting_facts_json TEXT NOT NULL,
    assumptions_json TEXT NOT NULL,
    overlooked_reason TEXT NOT NULL,
    proposed_test_direction TEXT NOT NULL,
    expected_observations_json TEXT NOT NULL,
    sources_json TEXT NOT NULL,
    source_quality TEXT NOT NULL,
    uncertainty TEXT NOT NULL,
    limitations TEXT NOT NULL,
    provider TEXT NOT NULL,
    external_access INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS synthesis_reports (
    report_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    report_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS test_plan_refinements (
    refinement_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    test_plan_id TEXT NOT NULL REFERENCES test_plans(test_plan_id),
    hypothesis_id TEXT NOT NULL REFERENCES hypotheses(hypothesis_id),
    research_finding_ids_json TEXT NOT NULL,
    suggested_variations_json TEXT NOT NULL,
    evidence_requirements_json TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hypothesis_operation_receipts (
    receipt_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    hypothesis_id TEXT NOT NULL REFERENCES hypotheses(hypothesis_id),
    operation_type TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    UNIQUE(engagement_id, operation_type, fingerprint)
);

CREATE TABLE IF NOT EXISTS researcher_sessions (
    session_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    principal_id TEXT NOT NULL,
    state TEXT NOT NULL,
    context_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    closed_at TEXT
);

-- Which host session is running which Zetsu engagement. A binding is a recorded
-- fact, not a discovery: it is written when the host declares the session (or the
-- researcher names one), and confirmed against the host afterwards. Stale bindings
-- are kept so an ended session is visible as ended rather than silently missing.
CREATE TABLE IF NOT EXISTS runtime_bindings (
    session_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    directory TEXT NOT NULL DEFAULT '',
    agent TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    bound_at TEXT NOT NULL,
    confirmed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_runtime_bindings_engagement
    ON runtime_bindings (engagement_id, bound_at);

-- Commands a researcher issues from the Dashboard for the *running* Zetsu process
-- to consume. Separate from `researcher_commands`, which records a command that the
-- browser executed itself: these are queue items with a producer and a consumer on
-- opposite sides of a process boundary, and mixing the two states would make
-- "accepted by the server" indistinguishable from "performed by the system".
CREATE TABLE IF NOT EXISTS runtime_commands (
    command_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    issued_by TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    result_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    claimed_at TEXT,
    finished_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_runtime_commands_pending
    ON runtime_commands (engagement_id, status, created_at);

CREATE TABLE IF NOT EXISTS researcher_commands (
    command_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES researcher_sessions(session_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    command_text TEXT NOT NULL,
    dedup_key TEXT,
    status TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    UNIQUE(session_id, dedup_key)
);

CREATE TABLE IF NOT EXISTS knowledge_feedback (
    feedback_id TEXT PRIMARY KEY,
    knowledge_id TEXT NOT NULL REFERENCES knowledge_items(knowledge_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    investigation_id TEXT,
    hypothesis_id TEXT,
    context_query TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS adaptive_actions (
    action_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    action_type TEXT NOT NULL,
    reference_id TEXT NOT NULL,
    hypothesis_id TEXT REFERENCES hypotheses(hypothesis_id),
    rationale TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, action_type, reference_id, status)
);

CREATE TABLE IF NOT EXISTS critic_objections (
    objection_id TEXT PRIMARY KEY,
    critic_review_id TEXT NOT NULL REFERENCES critic_reviews(critic_review_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    category TEXT NOT NULL,
    claim TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    recommended_resolution TEXT NOT NULL,
    status TEXT NOT NULL,
    resolution TEXT,
    created_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS hypothesis_lineage (
    lineage_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    source_hypothesis_id TEXT NOT NULL REFERENCES hypotheses(hypothesis_id),
    target_hypothesis_id TEXT NOT NULL REFERENCES hypotheses(hypothesis_id),
    relationship TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS test_plans (
    test_plan_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    hypothesis_id TEXT NOT NULL REFERENCES hypotheses(hypothesis_id),
    objective TEXT NOT NULL,
    baseline TEXT NOT NULL,
    variations_json TEXT NOT NULL,
    success_criteria TEXT NOT NULL,
    failure_criteria TEXT NOT NULL,
    evidence_requirements TEXT NOT NULL,
    coverage_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS test_attempts (
    test_attempt_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    test_plan_id TEXT NOT NULL REFERENCES test_plans(test_plan_id),
    hypothesis_id TEXT NOT NULL REFERENCES hypotheses(hypothesis_id),
    result TEXT,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    account_context TEXT NOT NULL,
    notes TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    approval_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    operation_id TEXT,
    operation_fingerprint TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    state TEXT NOT NULL,
    request_json TEXT NOT NULL,
    requested_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by TEXT,
    consumed_at TEXT
);

CREATE TABLE IF NOT EXISTS leads (
    lead_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    title TEXT NOT NULL,
    fact TEXT NOT NULL,
    category TEXT NOT NULL,
    confidence TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    future_use TEXT NOT NULL,
    created_at TEXT NOT NULL,
    lead_lifecycle TEXT NOT NULL DEFAULT 'OBSERVATION',
    hypothesis_id TEXT,
    finding_id TEXT,
    report_id TEXT,
    updated_at TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS lead_lifecycle_events (
    event_id TEXT PRIMARY KEY,
    lead_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    related_id TEXT NOT NULL DEFAULT '',
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL,
    event_key TEXT NOT NULL DEFAULT '',
    evidence_snapshot_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS lead_hypotheses (
    lead_id TEXT NOT NULL,
    hypothesis_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    linkage TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (lead_id, hypothesis_id)
);

CREATE TABLE IF NOT EXISTS lead_hypothesis_events (
    event_id TEXT PRIMARY KEY,
    lead_id TEXT NOT NULL,
    hypothesis_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    action TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL,
    event_key TEXT NOT NULL DEFAULT '',
    evidence_snapshot_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    hypothesis_id TEXT REFERENCES hypotheses(hypothesis_id),
    test_attempt_id TEXT REFERENCES test_attempts(test_attempt_id),
    title TEXT NOT NULL,
    vulnerability_class TEXT NOT NULL,
    impact TEXT NOT NULL,
    qualification TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_triage (
    finding_id TEXT PRIMARY KEY REFERENCES findings(finding_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    cvss_version TEXT NOT NULL,
    cvss_vector TEXT NOT NULL,
    cvss_base_score REAL NOT NULL,
    cvss_severity TEXT NOT NULL,
    rationale TEXT NOT NULL DEFAULT '',
    assessed_by TEXT NOT NULL,
    assessed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verifications (
    verification_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    outcome TEXT NOT NULL,
    rationale TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    verifier_kind TEXT NOT NULL DEFAULT 'DETERMINISTIC_ENGINE',
    provider TEXT NOT NULL DEFAULT 'local-verification-engine',
    guarantee TEXT NOT NULL DEFAULT 'DETERMINISTIC_VALIDATION',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS critic_reviews (
    critic_review_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    outcome TEXT NOT NULL,
    objection TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    report_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    lifecycle TEXT NOT NULL,
    title TEXT NOT NULL,
    body_markdown TEXT NOT NULL,
    profile TEXT NOT NULL DEFAULT 'default',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_revisions (
    revision_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL REFERENCES reports(report_id),
    version INTEGER NOT NULL,
    body_markdown TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(report_id, version)
);

CREATE TABLE IF NOT EXISTS report_outcomes (
    outcome_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL REFERENCES reports(report_id),
    status TEXT NOT NULL,
    triager_message TEXT NOT NULL,
    analysis TEXT NOT NULL,
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge_items (
    knowledge_id TEXT PRIMARY KEY,
    engagement_id TEXT REFERENCES engagements(engagement_id),
    layer TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    provenance TEXT NOT NULL,
    applicability TEXT NOT NULL,
    confidence TEXT NOT NULL,
    version INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_tasks (
    task_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    role TEXT NOT NULL,
    task_type TEXT NOT NULL,
    state TEXT NOT NULL,
    input_json TEXT NOT NULL,
    output_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recon_runs (
    recon_run_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    depth TEXT NOT NULL,
    state TEXT NOT NULL,
    coverage_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT
);

CREATE TABLE IF NOT EXISTS account_sessions (
    session_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    label TEXT NOT NULL,
    role TEXT NOT NULL,
    tenant TEXT NOT NULL,
    auth_state TEXT NOT NULL,
    permissions_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, label)
);

CREATE TABLE IF NOT EXISTS entity_relationships (
    relationship_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    source_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    provenance TEXT NOT NULL,
    confidence TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, source_type, source_id, target_type, target_id, relationship_type)
);

CREATE TABLE IF NOT EXISTS evidence_access_events (
    access_id TEXT PRIMARY KEY,
    evidence_id TEXT NOT NULL REFERENCES evidence(evidence_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    accessor TEXT NOT NULL,
    purpose TEXT NOT NULL,
    outcome TEXT NOT NULL,
    occurred_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    policy_version INTEGER NOT NULL,
    rules_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, policy_version)
);

CREATE TABLE IF NOT EXISTS checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    state_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS report_lifecycle_events (
    event_id TEXT PRIMARY KEY,
    report_id TEXT NOT NULL REFERENCES reports(report_id),
    from_lifecycle TEXT,
    to_lifecycle TEXT NOT NULL,
    changed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS task_dependencies (
    task_id TEXT NOT NULL REFERENCES agent_tasks(task_id),
    depends_on_task_id TEXT NOT NULL REFERENCES agent_tasks(task_id),
    PRIMARY KEY (task_id, depends_on_task_id),
    CHECK (task_id != depends_on_task_id)
);

CREATE TABLE IF NOT EXISTS knowledge_versions (
    knowledge_id TEXT NOT NULL REFERENCES knowledge_items(knowledge_id),
    version INTEGER NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    provenance TEXT NOT NULL,
    applicability TEXT NOT NULL,
    confidence TEXT NOT NULL,
    change_reason TEXT NOT NULL,
    recorded_at TEXT NOT NULL,
    PRIMARY KEY (knowledge_id, version)
);

CREATE TABLE IF NOT EXISTS knowledge_contradictions (
    contradiction_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    knowledge_id_a TEXT NOT NULL REFERENCES knowledge_items(knowledge_id),
    knowledge_id_b TEXT NOT NULL REFERENCES knowledge_items(knowledge_id),
    description TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS verification_chains (
    chain_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    steps_json TEXT NOT NULL,
    outcome TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_events (
    event_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    event_type TEXT NOT NULL,
    aggregate_type TEXT NOT NULL,
    aggregate_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    occurred_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS browser_sessions (
    session_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    label TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS browser_traffic_events (
    event_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES browser_sessions(session_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    page_url TEXT NOT NULL,
    request_method TEXT NOT NULL,
    request_url TEXT NOT NULL,
    status INTEGER NOT NULL,
    initiator TEXT NOT NULL,
    request_json TEXT NOT NULL,
    response_json TEXT NOT NULL,
    captured_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS discovery_records (
    record_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    host TEXT NOT NULL,
    base_domain TEXT NOT NULL,
    state TEXT NOT NULL,
    resolution_ip TEXT,
    authorization_transfers INTEGER NOT NULL DEFAULT 0,
    indicator TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, host)
);

CREATE TABLE IF NOT EXISTS test_accounts (
    account_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    label TEXT NOT NULL,
    role TEXT NOT NULL,
    tenant TEXT NOT NULL,
    credential_hash TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    verified_at TEXT,
    profile_json TEXT NOT NULL DEFAULT '{}',
    registration_source TEXT NOT NULL DEFAULT 'SYNTHETIC_MAILBOX',
    deleted_at TEXT,
    UNIQUE(engagement_id, label)
);

CREATE TABLE IF NOT EXISTS test_account_permissions (
    account_id TEXT NOT NULL REFERENCES test_accounts(account_id),
    permission TEXT NOT NULL,
    PRIMARY KEY (account_id, permission)
);

CREATE TABLE IF NOT EXISTS test_account_lifecycle_events (
    event_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    action TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS researcher_identities (
    identity_id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL,
    platform TEXT NOT NULL,
    external_id TEXT NOT NULL,
    display_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(platform, external_id)
);

CREATE TABLE IF NOT EXISTS researcher_aliases (
    alias_id TEXT PRIMARY KEY,
    identity_id TEXT NOT NULL REFERENCES researcher_identities(identity_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    address TEXT NOT NULL,
    purpose TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, address)
);

CREATE TABLE IF NOT EXISTS mailbox_messages (
    message_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    alias_id TEXT NOT NULL,
    to_address TEXT NOT NULL,
    subject TEXT NOT NULL,
    message_type TEXT NOT NULL,
    body_preview TEXT NOT NULL,
    status TEXT NOT NULL,
    secret_handle TEXT NOT NULL,
    provenance TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT
);

CREATE TABLE IF NOT EXISTS mailbox_secrets (
    secret_handle TEXT PRIMARY KEY,
    message_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    secret_value TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mailbox_access_events (
    event_id TEXT PRIMARY KEY,
    message_id TEXT NOT NULL,
    secret_handle TEXT NOT NULL,
    accessor TEXT NOT NULL,
    purpose TEXT NOT NULL,
    outcome TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_lifecycle (
    evidence_id TEXT PRIMARY KEY REFERENCES evidence(evidence_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    state TEXT NOT NULL,
    rationale TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS crawl_pages (
    page_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    session_id TEXT NOT NULL REFERENCES browser_sessions(session_id),
    url TEXT NOT NULL,
    depth INTEGER NOT NULL,
    account_context TEXT NOT NULL,
    state TEXT NOT NULL,
    forms_json TEXT NOT NULL,
    discovered_from TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS egress_events (
    event_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    operation_id TEXT NOT NULL,
    method TEXT NOT NULL,
    destination_origin TEXT NOT NULL,
    outcome TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoint_templates (
    template_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    method TEXT NOT NULL,
    template TEXT NOT NULL,
    sample_url TEXT NOT NULL,
    occurrences INTEGER NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    UNIQUE(engagement_id, method, template)
);

CREATE TABLE IF NOT EXISTS browser_stream_events (
    event_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL REFERENCES browser_sessions(session_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    stream_kind TEXT NOT NULL,
    stream_url TEXT NOT NULL,
    direction TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    captured_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    idempotency_key TEXT NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    operation_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS report_library (
    reference_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    vulnerability_class TEXT NOT NULL,
    summary TEXT NOT NULL,
    lessons TEXT NOT NULL,
    source TEXT NOT NULL,
    quality_score REAL NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS model_invocations (
    invocation_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    provider TEXT NOT NULL,
    model_id TEXT NOT NULL,
    task_type TEXT NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    cost_usd REAL NOT NULL,
    latency_ms REAL NOT NULL,
    outcome TEXT NOT NULL,
    fallback_used INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS event_consumer_offsets (
    consumer_name TEXT NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    last_rowid INTEGER NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (consumer_name, engagement_id)
);

CREATE TABLE IF NOT EXISTS event_consumer_leases (
    consumer_name TEXT NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    owner_id TEXT NOT NULL,
    lease_until TEXT NOT NULL,
    PRIMARY KEY (consumer_name, engagement_id)
);

CREATE TABLE IF NOT EXISTS recovery_epochs (
    engagement_id TEXT PRIMARY KEY REFERENCES engagements(engagement_id),
    epoch TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hypothesis_quality (
    hypothesis_id TEXT PRIMARY KEY REFERENCES hypotheses(hypothesis_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    quality_score REAL NOT NULL,
    priority_score REAL NOT NULL,
    information_gain REAL NOT NULL,
    expected_secure_behavior TEXT NOT NULL,
    preconditions TEXT NOT NULL,
    dedup_group TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS event_processing_receipts (
    receipt_id TEXT PRIMARY KEY,
    consumer_name TEXT NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    event_rowid INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(consumer_name, engagement_id, event_rowid)
);

CREATE TABLE IF NOT EXISTS task_attempt_history (
    attempt_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL REFERENCES agent_tasks(task_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    attempt_no INTEGER NOT NULL,
    state TEXT NOT NULL,
    reason TEXT NOT NULL,
    output_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS task_leases (
    task_id TEXT PRIMARY KEY REFERENCES agent_tasks(task_id),
    owner_id TEXT NOT NULL,
    lease_until TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scheduler_rate_events (
    event_id TEXT PRIMARY KEY,
    scheduler_key TEXT NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    origin TEXT NOT NULL,
    occurred_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge_generalizations (
    generalization_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    source_knowledge_id TEXT NOT NULL REFERENCES knowledge_items(knowledge_id),
    review_state TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL,
    reviewed_at TEXT
);

CREATE TABLE IF NOT EXISTS taxonomy_versions (
    taxonomy_version INTEGER PRIMARY KEY,
    status TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS taxonomy_entries (
    entry_id TEXT NOT NULL,
    taxonomy_version INTEGER NOT NULL REFERENCES taxonomy_versions(taxonomy_version),
    dimension TEXT NOT NULL,
    family_id TEXT,
    parent_id TEXT,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    lifecycle_status TEXT NOT NULL DEFAULT 'ACTIVE',
    alias_of TEXT,
    source_refs_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    PRIMARY KEY (entry_id, taxonomy_version)
);

CREATE TABLE IF NOT EXISTS taxonomy_migrations (
    migration_id TEXT PRIMARY KEY,
    taxonomy_version INTEGER NOT NULL,
    old_id TEXT NOT NULL,
    new_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS panel_reviews (
    panel_review_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    role TEXT NOT NULL,
    outcome TEXT NOT NULL,
    rationale TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_panel_reviews_finding
    ON panel_reviews (finding_id, role, created_at);

CREATE TABLE IF NOT EXISTS impact_clarifications (
    clarification_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(finding_id),
    question TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    answer TEXT,
    answered_by TEXT,
    asked_at TEXT NOT NULL,
    answered_at TEXT
);

CREATE TABLE IF NOT EXISTS researcher_providers (
    provider_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    credential_env_json TEXT NOT NULL DEFAULT '[]',
    models_json TEXT NOT NULL DEFAULT '[]',
    registered_by TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_model_assignments (
    assignment_id TEXT PRIMARY KEY,
    specialist_id TEXT NOT NULL UNIQUE,
    model_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    assigned_by TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_model_assignment_history (
    history_id TEXT PRIMARY KEY,
    specialist_id TEXT NOT NULL,
    from_model TEXT NOT NULL,
    to_model TEXT NOT NULL,
    assigned_by TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS program_policies (
    policy_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    program_name TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    document_sha256 TEXT NOT NULL,
    source_text TEXT NOT NULL,
    entries_json TEXT NOT NULL DEFAULT '[]',
    contradictions_json TEXT NOT NULL DEFAULT '[]',
    ambiguities_json TEXT NOT NULL DEFAULT '[]',
    resolutions_json TEXT NOT NULL DEFAULT '{}',
    state TEXT NOT NULL DEFAULT 'DRAFT',
    reviewer TEXT,
    review_rationale TEXT,
    created_at TEXT NOT NULL,
    reviewed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_program_policies_state
    ON program_policies (engagement_id, state);

CREATE TABLE IF NOT EXISTS research_sources (
    source_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    source_type TEXT NOT NULL,
    trust TEXT NOT NULL,
    provenance TEXT NOT NULL,
    freshness TEXT NOT NULL,
    restrictions TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_requests (
    request_id TEXT PRIMARY KEY,
    engagement_id TEXT REFERENCES engagements(engagement_id),
    purpose TEXT NOT NULL,
    sanitised_query TEXT NOT NULL,
    redactions_json TEXT NOT NULL DEFAULT '[]',
    generic INTEGER NOT NULL DEFAULT 0,
    approved_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_knowledge (
    knowledge_id TEXT PRIMARY KEY,
    engagement_id TEXT REFERENCES engagements(engagement_id),
    source_id TEXT REFERENCES research_sources(source_id),
    title TEXT NOT NULL,
    problem TEXT NOT NULL,
    root_cause TEXT NOT NULL,
    mechanism TEXT NOT NULL,
    preconditions_json TEXT NOT NULL DEFAULT '[]',
    evidence_expectations_json TEXT NOT NULL DEFAULT '[]',
    limitations_json TEXT NOT NULL DEFAULT '[]',
    uncertainty TEXT NOT NULL DEFAULT '',
    technique_id TEXT NOT NULL DEFAULT '',
    stage TEXT NOT NULL,
    trust TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_research_knowledge_stage
    ON research_knowledge (stage, created_at);

CREATE TABLE IF NOT EXISTS research_knowledge_history (
    history_id TEXT PRIMARY KEY,
    knowledge_id TEXT NOT NULL REFERENCES research_knowledge(knowledge_id),
    from_stage TEXT NOT NULL,
    to_stage TEXT NOT NULL,
    approver TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS effect_authorisations (
    authorisation_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    operation_id TEXT NOT NULL DEFAULT '',
    permitted INTEGER NOT NULL CHECK (permitted IN (0, 1)),
    reason TEXT NOT NULL,
    tier TEXT NOT NULL,
    confidence TEXT NOT NULL,
    assessment_json TEXT NOT NULL,
    approvals_json TEXT NOT NULL DEFAULT '[]',
    request_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_effect_authorisations_engagement
    ON effect_authorisations (engagement_id, created_at);

-- Lab-only state-change executions. The unique fingerprint is the duplicate-effect
-- guard: one approved operation can be executed once, and a resume can read the row
-- instead of replaying the effect.
CREATE TABLE IF NOT EXISTS effect_executions (
    execution_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    operation_fingerprint TEXT NOT NULL,
    approval_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    state TEXT NOT NULL,
    effect_observed INTEGER NOT NULL DEFAULT 0 CHECK (effect_observed IN (0, 1)),
    restored INTEGER NOT NULL DEFAULT 0 CHECK (restored IN (0, 1)),
    before_hash TEXT NOT NULL DEFAULT '',
    after_hash TEXT NOT NULL DEFAULT '',
    restored_hash TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (engagement_id, operation_fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_effect_executions_engagement
    ON effect_executions (engagement_id, created_at);

CREATE TABLE IF NOT EXISTS taxonomy_proposals (
    proposal_id TEXT PRIMARY KEY,
    engagement_id TEXT REFERENCES engagements(engagement_id),
    proposal_kind TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    reasoning TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    impact_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'PROPOSED',
    created_at TEXT NOT NULL,
    decided_at TEXT,
    decided_by TEXT,
    decision_rationale TEXT,
    applied_version INTEGER
);

CREATE INDEX IF NOT EXISTS idx_taxonomy_proposals_status
    ON taxonomy_proposals (status, created_at);

CREATE TABLE IF NOT EXISTS taxonomy_observations (
    observation_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    observed_subclass_id TEXT NOT NULL,
    coverage_gap INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, entity_type, entity_id)
);

CREATE TABLE IF NOT EXISTS entity_taxonomy (
    classification_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    entry_id TEXT NOT NULL,
    taxonomy_version INTEGER NOT NULL,
    dimension TEXT NOT NULL,
    provenance TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS coverage_vectors (
    subclass_id TEXT PRIMARY KEY,
    taxonomy_version INTEGER NOT NULL,
    vector_json TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    version INTEGER NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS coverage_history (
    history_id TEXT PRIMARY KEY,
    subclass_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    vector_json TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    rationale TEXT NOT NULL,
    updated_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS playbooks (
    playbook_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS playbook_versions (
    playbook_id TEXT NOT NULL REFERENCES playbooks(playbook_id),
    version INTEGER NOT NULL,
    status TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    vulnerability_class_ids_json TEXT NOT NULL,
    attack_surface_ids_json TEXT NOT NULL,
    root_cause_ids_json TEXT NOT NULL,
    impact_ids_json TEXT NOT NULL,
    applicability_json TEXT NOT NULL,
    preconditions_json TEXT NOT NULL,
    security_objective TEXT NOT NULL,
    research_questions_json TEXT NOT NULL,
    hypothesis_patterns_json TEXT NOT NULL,
    indicators_json TEXT NOT NULL,
    methodology_json TEXT NOT NULL,
    expected_observations_json TEXT NOT NULL,
    evidence_requirements_json TEXT NOT NULL,
    positive_conditions_json TEXT NOT NULL,
    negative_conditions_json TEXT NOT NULL,
    invalid_conditions_json TEXT NOT NULL,
    false_positive_checks_json TEXT NOT NULL,
    required_capabilities_json TEXT NOT NULL,
    safety_json TEXT NOT NULL,
    stop_conditions_json TEXT NOT NULL,
    dependencies_json TEXT NOT NULL,
    conflicts_json TEXT NOT NULL,
    sources_json TEXT NOT NULL,
    provenance_json TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    PRIMARY KEY (playbook_id, version)
);

CREATE TABLE IF NOT EXISTS playbook_reviews (
    review_id TEXT PRIMARY KEY,
    playbook_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    from_status TEXT NOT NULL,
    to_status TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    reviewer_role TEXT NOT NULL,
    rationale TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS playbook_overlays (
    overlay_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    playbook_id TEXT NOT NULL,
    base_version INTEGER NOT NULL,
    applicability_json TEXT NOT NULL,
    observations_json TEXT NOT NULL,
    restrictions_json TEXT NOT NULL,
    investigation_refs_json TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS playbook_selection_events (
    selection_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    investigation_id TEXT,
    context_json TEXT NOT NULL,
    selected_json TEXT NOT NULL,
    excluded_json TEXT NOT NULL,
    missing_context_json TEXT NOT NULL,
    rationale_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_needs (
    need_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    feature_id TEXT,
    hypothesis_id TEXT,
    question TEXT NOT NULL,
    trigger TEXT NOT NULL,
    gap TEXT NOT NULL,
    expected_value TEXT NOT NULL,
    sanitized_context_json TEXT NOT NULL,
    budget INTEGER NOT NULL,
    risk TEXT NOT NULL,
    dedupe_key TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(engagement_id, dedupe_key)
);

CREATE TABLE IF NOT EXISTS research_proposals (
    proposal_id TEXT PRIMARY KEY,
    need_id TEXT NOT NULL REFERENCES research_needs(need_id),
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    answer TEXT NOT NULL,
    sources_json TEXT NOT NULL,
    source_verification_status TEXT NOT NULL,
    limitations TEXT NOT NULL,
    taxonomy_implications_json TEXT NOT NULL,
    proposed_playbook_changes_json TEXT NOT NULL,
    status TEXT NOT NULL,
    provider TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS playbook_sources (
    source_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    url TEXT NOT NULL,
    publisher TEXT NOT NULL,
    source_type TEXT NOT NULL,
    verification_status TEXT NOT NULL,
    quality TEXT NOT NULL,
    external_access INTEGER NOT NULL DEFAULT 0,
    notes TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS playbook_source_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL,
    version TEXT NOT NULL,
    section TEXT NOT NULL,
    content TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    retrieved_at TEXT NOT NULL,
    review_state TEXT NOT NULL,
    provenance TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(source_id, version, section, content_sha256)
);

CREATE TABLE IF NOT EXISTS taxonomy_relations (
    relation_id TEXT PRIMARY KEY,
    taxonomy_version INTEGER NOT NULL,
    source_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relation_type TEXT NOT NULL,
    provenance TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(taxonomy_version, source_id, target_id, relation_type)
);

CREATE TABLE IF NOT EXISTS coverage_evidence_links (
    link_id TEXT PRIMARY KEY,
    subclass_id TEXT NOT NULL,
    capability TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    verification_id TEXT NOT NULL,
    hypothesis_id TEXT NOT NULL,
    test_reference TEXT NOT NULL,
    result TEXT NOT NULL,
    provenance TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(subclass_id, capability, evidence_id, verification_id)
);

CREATE TABLE IF NOT EXISTS synthetic_workflow_resources (
    engagement_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    owner_context TEXT NOT NULL,
    tenant TEXT NOT NULL,
    state TEXT NOT NULL,
    data_json TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, resource_id)
);

CREATE TABLE IF NOT EXISTS synthetic_workflow_events (
    event_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    action TEXT NOT NULL,
    actor_context TEXT NOT NULL,
    actor_tenant TEXT NOT NULL,
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    decision TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS synthetic_files (
    engagement_id TEXT NOT NULL,
    file_id TEXT NOT NULL,
    owner_context TEXT NOT NULL,
    tenant TEXT NOT NULL,
    filename TEXT NOT NULL,
    declared_mime TEXT NOT NULL,
    detected_mime TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    storage_key TEXT NOT NULL,
    storage_namespace TEXT NOT NULL,
    state TEXT NOT NULL,
    processing_status TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, file_id)
);

CREATE TABLE IF NOT EXISTS synthetic_file_events (
    event_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    file_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    action TEXT NOT NULL,
    actor_context TEXT NOT NULL,
    actor_tenant TEXT NOT NULL,
    decision TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS synthetic_processing_jobs (
    job_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    file_id TEXT NOT NULL,
    processor TEXT NOT NULL,
    status TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS synthetic_download_tokens (
    token_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    file_id TEXT NOT NULL,
    owner_context TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    single_use INTEGER NOT NULL DEFAULT 1,
    used_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, token_hash)
);

CREATE TABLE IF NOT EXISTS synthetic_auth_accounts (
    engagement_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    label TEXT NOT NULL,
    role TEXT NOT NULL,
    tenant TEXT NOT NULL,
    email TEXT NOT NULL,
    state TEXT NOT NULL,
    credential_hash TEXT NOT NULL,
    mfa_enabled INTEGER NOT NULL DEFAULT 0,
    mfa_code_hash TEXT NOT NULL DEFAULT '',
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (engagement_id, account_id),
    UNIQUE(engagement_id, label)
);

CREATE TABLE IF NOT EXISTS synthetic_auth_attempts (
    attempt_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    account_label TEXT NOT NULL,
    stage TEXT NOT NULL,
    outcome TEXT NOT NULL,
    reason TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS synthetic_auth_sessions (
    session_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    account_label TEXT NOT NULL,
    auth_level TEXT NOT NULL,
    role TEXT NOT NULL,
    tenant TEXT NOT NULL,
    state TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    rotated_from TEXT,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_activity_at TEXT NOT NULL,
    revoked_at TEXT,
    UNIQUE(engagement_id, token_hash)
);

CREATE TABLE IF NOT EXISTS synthetic_auth_session_events (
    event_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    event TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS synthetic_reset_tokens (
    token_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    single_use INTEGER NOT NULL DEFAULT 1,
    used_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, token_hash)
);

CREATE TABLE IF NOT EXISTS sensitive_data_observations (
    observation_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    category TEXT NOT NULL,
    value_sha256 TEXT NOT NULL,
    location TEXT NOT NULL,
    source_context TEXT NOT NULL,
    destination_context TEXT NOT NULL,
    exposure_status TEXT NOT NULL,
    confidence TEXT NOT NULL,
    potential_impact TEXT NOT NULL,
    limitations TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS research_campaigns (
    campaign_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    round_number INTEGER NOT NULL,
    status TEXT NOT NULL,
    budget_json TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    completed_at TEXT,
    handoff_id TEXT,
    state_json TEXT NOT NULL DEFAULT '{}',
    stop_reason TEXT,
    updated_at TEXT,
    UNIQUE(engagement_id, round_number)
);

CREATE TABLE IF NOT EXISTS campaign_decisions (
    decision_id TEXT PRIMARY KEY,
    campaign_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    action_type TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    score REAL NOT NULL,
    rationale TEXT NOT NULL,
    status TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS campaign_loops (
    loop_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    state TEXT NOT NULL,
    round_count INTEGER NOT NULL,
    budget_json TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    stop_reason TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS operation_cancellations (
    cancellation_id TEXT PRIMARY KEY,
    operation_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    state TEXT NOT NULL,
    requested_by TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    acknowledged_at TEXT,
    UNIQUE(operation_id)
);

CREATE TABLE IF NOT EXISTS recon_handoffs (
    handoff_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    recon_run_id TEXT,
    handoff_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);


CREATE TABLE IF NOT EXISTS specialist_work_products (
    product_id TEXT PRIMARY KEY,
    assignment_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    specialist_id TEXT NOT NULL,
    product_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    provenance TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    consumed_at TEXT,
    follow_up_action_id TEXT
);

CREATE TABLE IF NOT EXISTS playbook_evidence_provenance (
    provenance_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    test_plan_id TEXT NOT NULL,
    test_attempt_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    playbook_id TEXT NOT NULL,
    playbook_version INTEGER NOT NULL,
    playbook_hash TEXT NOT NULL,
    plan_step_order INTEGER NOT NULL,
    instruction TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    source_snapshot_id TEXT NOT NULL DEFAULT '',
    source_snapshot_sha256 TEXT NOT NULL DEFAULT '',
    claim_requirement TEXT NOT NULL,
    verification_requirement TEXT NOT NULL,
    provenance_sha256 TEXT NOT NULL,
    state TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(evidence_id, plan_step_order)
);

CREATE TABLE IF NOT EXISTS specialist_assignments (
    assignment_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    specialist_id TEXT NOT NULL,
    state TEXT NOT NULL,
    objective TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scheduler_jobs (
    job_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    job_type TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    state TEXT NOT NULL,
    priority INTEGER NOT NULL DEFAULT 0,
    owner_id TEXT,
    lease_until TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    last_error TEXT,
    result_json TEXT NOT NULL DEFAULT '{}',
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    dedup_key TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(engagement_id, job_type, dedup_key)
);

CREATE TABLE IF NOT EXISTS researcher_notifications (
    notification_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    state TEXT NOT NULL,
    dedup_key TEXT,
    created_at TEXT NOT NULL,
    acknowledged_at TEXT,
    acknowledged_by TEXT,
    UNIQUE(engagement_id, dedup_key)
);

CREATE TABLE IF NOT EXISTS tool_grants (
    grant_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    principal_id TEXT NOT NULL,
    role TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'LOCAL_INSPECTION',
    argument_fingerprint TEXT NOT NULL,
    permissions_json TEXT NOT NULL,
    policy_version INTEGER,
    policy_snapshot_id TEXT,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at TEXT,
    consumed_by TEXT
);

CREATE TRIGGER IF NOT EXISTS tool_grants_no_reissue
BEFORE UPDATE OF argument_fingerprint, tool_name, engagement_id, principal_id
ON tool_grants
BEGIN SELECT RAISE(ABORT, 'tool grant binding is immutable'); END;

CREATE TABLE IF NOT EXISTS oast_tokens (
    token_id TEXT PRIMARY KEY,
    token TEXT NOT NULL UNIQUE,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    label TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    callback_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_oast_tokens_engagement
    ON oast_tokens (engagement_id, created_at);

CREATE TABLE IF NOT EXISTS oast_callbacks (
    callback_id TEXT PRIMARY KEY,
    token_id TEXT NOT NULL REFERENCES oast_tokens(token_id),
    token TEXT NOT NULL,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL,
    headers_json TEXT NOT NULL,
    body_preview TEXT NOT NULL,
    body_bytes INTEGER NOT NULL DEFAULT 0,
    body_sha256 TEXT NOT NULL DEFAULT '',
    source_address TEXT NOT NULL,
    received_at TEXT NOT NULL,
    evidence_id TEXT
);

CREATE INDEX IF NOT EXISTS idx_oast_callbacks_engagement
    ON oast_callbacks (engagement_id, received_at);
CREATE INDEX IF NOT EXISTS idx_oast_callbacks_token
    ON oast_callbacks (token_id, received_at);
"""
