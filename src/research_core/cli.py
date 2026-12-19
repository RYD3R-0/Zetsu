"""Small local CLI for the mock-only foundation."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from research_core.domain import (
    OperationClass,
    OperationIntent,
    ScopeRule,
    scope_ambiguities,
)
from research_core.execution import ExecutionEngine, MockRuntime
from research_core.factory import build_mock_system
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.recovery import RecoveryService
from research_core.store import EvidenceStore, Store


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="zetsu")
    subparsers = parser.add_subparsers(dest="command", required=True)

    demo_parser = subparsers.add_parser(
        "demo",
        help="run a synthetic, local-only operation through the mock runtime",
    )
    _add_data_dir(demo_parser)

    discover_parser = subparsers.add_parser(
        "discover",
        help=(
            "read a program's published page and onboard it: extract the stated scope, "
            "build the Engagement and policy, and report what could not be determined"
        ),
    )
    discover_parser.add_argument("url", help="the program page URL")
    discover_parser.add_argument(
        "--name", default="", help="override the program name read from the page"
    )
    discover_parser.add_argument(
        "--no-browser",
        action="store_true",
        help=(
            "use plain HTTP instead of a rendered page. Correct only for a static page; "
            "a JavaScript application will yield no scope and the run will say so"
        ),
    )
    discover_parser.add_argument(
        "--resolve",
        default="",
        help=(
            "state how a contradiction between the page's own statements is resolved; "
            "required when an excluded path sits under an included host, which the policy "
            "model cannot express at path granularity"
        ),
    )
    discover_parser.add_argument(
        "--activate",
        action="store_true",
        help="activate the Engagement after onboarding (the researcher's step)",
    )
    _add_data_dir(discover_parser)

    engagement_parser = subparsers.add_parser(
        "engagement",
        help="manage local engagement records",
    )
    engagement_commands = engagement_parser.add_subparsers(
        dest="engagement_action",
        required=True,
    )

    create_parser = engagement_commands.add_parser(
        "create",
        help="create a draft engagement",
    )
    create_parser.add_argument("--name", required=True)
    create_parser.add_argument("--scope-origin", required=True)
    create_parser.add_argument("--path-prefix", default="/")
    create_parser.add_argument("--source-reference", required=True)
    _add_data_dir(create_parser)

    list_parser = engagement_commands.add_parser("list", help="list engagements")
    _add_data_dir(list_parser)

    show_parser = engagement_commands.add_parser(
        "show",
        help="show an engagement and its scope",
    )
    show_parser.add_argument("engagement_id")
    _add_data_dir(show_parser)

    activate_parser = engagement_commands.add_parser(
        "activate",
        help="activate a reviewed scope policy",
    )
    activate_parser.add_argument("engagement_id")
    activate_parser.add_argument(
        "--confirm",
        required=True,
        help="must exactly equal 'ACTIVATE <engagement_id>'",
    )
    _add_data_dir(activate_parser)

    lifecycle_commands = (
        ("pause", "pause an active engagement"),
        ("await-researcher", "pause for researcher direction"),
        ("resume", "resume a paused engagement"),
        ("complete", "mark an engagement complete"),
    )
    for action, help_text in lifecycle_commands:
        action_parser = engagement_commands.add_parser(action, help=help_text)
        action_parser.add_argument("engagement_id")
        action_parser.add_argument("--reason", required=True)
        _add_data_dir(action_parser)

    control_parser = subparsers.add_parser(
        "control",
        help="inspect and manage global execution controls",
    )
    control_commands = control_parser.add_subparsers(
        dest="control_action",
        required=True,
    )
    control_status = control_commands.add_parser("status", help="show kill-switch state")
    _add_data_dir(control_status)
    for action in ("enable-kill-switch", "disable-kill-switch"):
        action_parser = control_commands.add_parser(action)
        action_parser.add_argument("--reason", required=True)
        if action == "disable-kill-switch":
            action_parser.add_argument(
                "--confirm",
                required=True,
                help="must equal 'DISABLE GLOBAL KILL SWITCH'",
            )
        _add_data_dir(action_parser)

    operations_parser = subparsers.add_parser(
        "operations",
        help="inspect persisted operation state without reading raw Evidence",
    )
    operations_commands = operations_parser.add_subparsers(
        dest="operations_action",
        required=True,
    )
    operations_list = operations_commands.add_parser("list", help="list operations")
    operations_list.add_argument("--engagement-id")
    _add_data_dir(operations_list)
    operations_show = operations_commands.add_parser(
        "show",
        help="show operation lifecycle events",
    )
    operations_show.add_argument("operation_id")
    _add_data_dir(operations_show)

    events_parser = subparsers.add_parser(
        "events",
        help="inspect engagement audit events",
    )
    events_list = events_parser.add_subparsers(dest="events_action", required=True)
    events_for_engagement = events_list.add_parser(
        "list",
        help="list audit events for one Engagement",
    )
    events_for_engagement.add_argument("engagement_id")
    _add_data_dir(events_for_engagement)

    full_demo = subparsers.add_parser(
        "full-demo",
        help="run the complete local mock research pipeline",
    )
    _add_data_dir(full_demo)

    dashboard_parser = subparsers.add_parser(
        "dashboard",
        help="read the local researcher dashboard state",
    )
    dashboard_commands = dashboard_parser.add_subparsers(
        dest="dashboard_action", required=True
    )
    dashboard_summary = dashboard_commands.add_parser("summary")
    dashboard_summary.add_argument("engagement_id")
    _add_data_dir(dashboard_summary)
    dashboard_export = dashboard_commands.add_parser("export")
    dashboard_export.add_argument("engagement_id")
    dashboard_export.add_argument("--output", required=True, type=Path)
    _add_data_dir(dashboard_export)

    health_parser = subparsers.add_parser(
        "health", help="check local application health and Mock-Only boundary"
    )
    _add_data_dir(health_parser)

    approvals_parser = subparsers.add_parser(
        "approvals", help="inspect and decide local approvals"
    )
    approvals_commands = approvals_parser.add_subparsers(
        dest="approvals_action", required=True
    )
    approvals_list = approvals_commands.add_parser("list")
    approvals_list.add_argument("engagement_id")
    _add_data_dir(approvals_list)
    for action in ("approve", "reject"):
        action_parser = approvals_commands.add_parser(action)
        action_parser.add_argument("approval_id")
        action_parser.add_argument("--approver", default="local-researcher")
        _add_data_dir(action_parser)

    reports_parser = subparsers.add_parser(
        "reports", help="inspect local draft reports"
    )
    reports_commands = reports_parser.add_subparsers(
        dest="reports_action", required=True
    )
    reports_list = reports_commands.add_parser("list")
    reports_list.add_argument("engagement_id")
    _add_data_dir(reports_list)
    reports_revisions = reports_commands.add_parser("revisions")
    reports_revisions.add_argument("report_id")
    _add_data_dir(reports_revisions)
    reports_show = reports_commands.add_parser("show")
    reports_show.add_argument("report_id")
    _add_data_dir(reports_show)
    reports_profiles = reports_commands.add_parser("profiles")
    _add_data_dir(reports_profiles)
    reports_export = reports_commands.add_parser(
        "export",
        help=(
            "export a stored report as markdown, JSON, self-contained HTML, PDF, "
            "SARIF, CSV or JUnit XML"
        ),
    )
    reports_export.add_argument("report_id")
    reports_export.add_argument(
        "--format",
        choices=["markdown", "json", "html", "pdf", "sarif", "csv", "junit"],
        default="markdown",
    )
    reports_export.add_argument("--output", type=Path, default=None)
    _add_data_dir(reports_export)

    triage_parser = subparsers.add_parser(
        "triage",
        help="assign or inspect researcher-supplied CVSS 3.1 finding triage",
    )
    triage_commands = triage_parser.add_subparsers(
        dest="triage_action", required=True
    )
    triage_set = triage_commands.add_parser(
        "set", help="validate and store a CVSS base vector for a finding"
    )
    triage_set.add_argument("finding_id")
    triage_set.add_argument("--vector", required=True)
    triage_set.add_argument("--assessor", required=True)
    triage_set.add_argument("--rationale", default="")
    _add_data_dir(triage_set)
    triage_get = triage_commands.add_parser(
        "get", help="show the stored triage for a finding"
    )
    triage_get.add_argument("finding_id")
    _add_data_dir(triage_get)
    triage_list = triage_commands.add_parser(
        "list", help="list triage assessments for an Engagement"
    )
    triage_list.add_argument("engagement_id")
    _add_data_dir(triage_list)

    recovery_parser = subparsers.add_parser(
        "recovery", help="mark interrupted mock operations for review"
    )
    recovery_commands = recovery_parser.add_subparsers(
        dest="recovery_action", required=True
    )
    recovery_run = recovery_commands.add_parser("run")
    recovery_run.add_argument("engagement_id")
    _add_data_dir(recovery_run)

    search_parser = subparsers.add_parser(
        "search", help="search persisted local research objects"
    )
    search_parser.add_argument("engagement_id")
    search_parser.add_argument("query")
    _add_data_dir(search_parser)

    relationships_parser = subparsers.add_parser(
        "relationships", help="inspect the local relationship graph"
    )
    relationships_parser.add_argument("engagement_id")
    relationships_parser.add_argument("--entity-id")
    _add_data_dir(relationships_parser)

    checkpoints_parser = subparsers.add_parser(
        "checkpoints", help="create and inspect local checkpoints"
    )
    checkpoints_commands = checkpoints_parser.add_subparsers(
        dest="checkpoints_action", required=True
    )
    checkpoints_create = checkpoints_commands.add_parser("create")
    checkpoints_create.add_argument("engagement_id")
    _add_data_dir(checkpoints_create)
    checkpoints_list = checkpoints_commands.add_parser("list")
    checkpoints_list.add_argument("engagement_id")
    _add_data_dir(checkpoints_list)
    checkpoints_inspect = checkpoints_commands.add_parser("inspect")
    checkpoints_inspect.add_argument("checkpoint_id")
    _add_data_dir(checkpoints_inspect)

    assets_parser = subparsers.add_parser(
        "assets", help="inspect and rank registered assets"
    )
    assets_commands = assets_parser.add_subparsers(
        dest="assets_action", required=True
    )
    assets_rank = assets_commands.add_parser("rank")
    assets_rank.add_argument("engagement_id")
    _add_data_dir(assets_rank)

    coverage_parser = subparsers.add_parser(
        "coverage", help="show dimensional coverage and visible gaps"
    )
    coverage_parser.add_argument("engagement_id")
    _add_data_dir(coverage_parser)

    vuln_coverage_parser = subparsers.add_parser(
        "vulnerability-coverage",
        help=(
            "print the comprehensive canonical/universe coverage matrix with "
            "external framework mappings and explicit support states"
        ),
    )
    vuln_coverage_parser.add_argument(
        "--format", choices=["json", "markdown"], default="json"
    )
    vuln_coverage_parser.add_argument(
        "--output", default="", help="optional file path to write the rendered matrix"
    )
    _add_data_dir(vuln_coverage_parser)

    traffic_parser = subparsers.add_parser(
        "traffic",
        help="analyze captured browser traffic for endpoint templates, anomalies and parameter types",
    )
    traffic_commands = traffic_parser.add_subparsers(
        dest="traffic_action", required=True
    )
    traffic_analyze = traffic_commands.add_parser("analyze")
    traffic_analyze.add_argument("engagement_id")
    _add_data_dir(traffic_analyze)
    traffic_replay = traffic_commands.add_parser(
        "replay",
        help=(
            "replay one captured traffic event through the shared policy-gated live "
            "request path and record an evidence-backed differential"
        ),
    )
    traffic_replay.add_argument("engagement_id")
    traffic_replay.add_argument("--event-id", required=True)
    traffic_replay.add_argument("--purpose", required=True)
    traffic_replay.add_argument(
        "--method", default="", help="override method; defaults to captured method"
    )
    traffic_replay.add_argument(
        "--url", default="", help="override URL (required when the capture is redacted)"
    )
    traffic_replay.add_argument("--header", action="append", default=[])
    traffic_replay.add_argument("--header-file", default="")
    traffic_replay.add_argument("--body", default="")
    traffic_replay.add_argument("--body-file", default="")
    traffic_replay.add_argument("--rollback-plan", default="")
    traffic_replay.add_argument("--approval-id", default="")
    traffic_replay.add_argument("--allow-host", action="append", default=[])
    traffic_replay.add_argument("--local-lab", action="store_true")
    _add_data_dir(traffic_replay)

    class_coverage_parser = subparsers.add_parser(
        "class-coverage", help="drive every representable subclass through the runtime"
    )
    class_coverage_parser.add_argument("engagement_id")
    class_coverage_parser.add_argument(
        "--class-key", action="append", dest="class_keys"
    )
    _add_data_dir(class_coverage_parser)

    capability_parser = subparsers.add_parser(
        "capability",
        help=(
            "honest per-subclass capability matrix: registered vs fixture vs "
            "shared runtime, playbook applicability and gaps"
        ),
    )
    capability_commands = capability_parser.add_subparsers(
        dest="capability_action", required=True
    )
    capability_matrix = capability_commands.add_parser("matrix")
    capability_matrix.add_argument("--family", default=None)
    _add_data_dir(capability_matrix)

    techniques_parser = subparsers.add_parser(
        "techniques",
        help=(
            "inspect authored technique knowledge and feature-scoped "
            "discovery candidates"
        ),
    )
    techniques_commands = techniques_parser.add_subparsers(
        dest="techniques_action", required=True
    )
    techniques_list = techniques_commands.add_parser(
        "list", help="list authored technique cards"
    )
    techniques_list.add_argument("--class-id")
    techniques_list.add_argument("--surface-id")
    techniques_list.add_argument(
        "--approved-only",
        action="store_true",
        help="only APPROVED cards from integrity-verified Playbooks",
    )
    _add_data_dir(techniques_list)
    techniques_coverage = techniques_commands.add_parser(
        "coverage", help="report taxonomy coverage of authored techniques"
    )
    _add_data_dir(techniques_coverage)
    techniques_for_feature = techniques_commands.add_parser(
        "for-feature", help="rank authored techniques for an observed Feature"
    )
    techniques_for_feature.add_argument("engagement_id")
    techniques_for_feature.add_argument("feature_id")
    _add_data_dir(techniques_for_feature)

    knowledge_parser = subparsers.add_parser(
        "knowledge", help="retrieve Engagement-scoped learning records"
    )
    knowledge_commands = knowledge_parser.add_subparsers(
        dest="knowledge_action", required=True
    )
    knowledge_search = knowledge_commands.add_parser("search")
    knowledge_search.add_argument("engagement_id")
    knowledge_search.add_argument("query")
    knowledge_search.add_argument("--layer")
    _add_data_dir(knowledge_search)
    knowledge_explain = knowledge_commands.add_parser("explain")
    knowledge_explain.add_argument("knowledge_id")
    _add_data_dir(knowledge_explain)
    knowledge_recommend = knowledge_commands.add_parser("recommend")
    knowledge_recommend.add_argument("engagement_id")
    knowledge_recommend.add_argument("--investigation")
    knowledge_recommend.add_argument("--hypothesis")
    knowledge_recommend.add_argument("--limit", type=int, default=5)
    _add_data_dir(knowledge_recommend)
    knowledge_feedback = knowledge_commands.add_parser("feedback")
    knowledge_feedback.add_argument("engagement_id")
    knowledge_feedback.add_argument("knowledge_id")
    knowledge_feedback.add_argument("--decision", required=True)
    knowledge_feedback.add_argument("--reason", required=True)
    knowledge_feedback.add_argument("--investigation")
    knowledge_feedback.add_argument("--hypothesis")
    knowledge_feedback.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(knowledge_feedback)

    methodology_parser = subparsers.add_parser(
        "methodology", help="research advisory methodology and test refinements"
    )
    methodology_commands = methodology_parser.add_subparsers(
        dest="methodology_action", required=True
    )
    methodology_research = methodology_commands.add_parser("research")
    methodology_research.add_argument("engagement_id")
    methodology_research.add_argument("--investigation")
    methodology_research.add_argument("--hypothesis")
    methodology_research.add_argument("--vulnerability-class")
    _add_data_dir(methodology_research)
    methodology_hypotheses = methodology_commands.add_parser("hypotheses")
    methodology_hypotheses.add_argument("engagement_id")
    methodology_hypotheses.add_argument("--investigation", required=True)
    _add_data_dir(methodology_hypotheses)
    methodology_refine = methodology_commands.add_parser("refine")
    methodology_refine.add_argument("engagement_id")
    methodology_refine.add_argument("--hypothesis", required=True)
    _add_data_dir(methodology_refine)

    blindspot_parser = subparsers.add_parser(
        "blindspot", help="advisory overlooked-opportunity review"
    )
    blindspot_commands = blindspot_parser.add_subparsers(
        dest="blindspot_action", required=True
    )
    blindspot_review = blindspot_commands.add_parser("review")
    blindspot_review.add_argument("engagement_id")
    _add_data_dir(blindspot_review)
    blindspot_hypotheses = blindspot_commands.add_parser("hypotheses")
    blindspot_hypotheses.add_argument("engagement_id")
    _add_data_dir(blindspot_hypotheses)
    synthesis_parser = subparsers.add_parser(
        "synthesis", help="advisory cross-agent synthesis and correlation"
    )
    synthesis_commands = synthesis_parser.add_subparsers(
        dest="synthesis_action", required=True
    )
    synthesis_run = synthesis_commands.add_parser("run")
    synthesis_run.add_argument("engagement_id")
    _add_data_dir(synthesis_run)
    synthesis_list = synthesis_commands.add_parser("list")
    synthesis_list.add_argument("engagement_id")
    _add_data_dir(synthesis_list)

    handoff_parser = subparsers.add_parser(
        "handoff", help="inspect structured Recon-to-Hunting handoff records"
    )
    handoff_commands = handoff_parser.add_subparsers(
        dest="handoff_action", required=True
    )
    handoff_list = handoff_commands.add_parser("list")
    handoff_list.add_argument("engagement_id")
    _add_data_dir(handoff_list)
    handoff_researcher = handoff_commands.add_parser(
        "researcher",
        help="build the AWAITING_RESEARCHER handoff from persisted records",
    )
    handoff_researcher.add_argument("engagement_id")
    _add_data_dir(handoff_researcher)

    campaign_parser = subparsers.add_parser(
        "campaign", help="inspect autonomous research portfolio campaigns"
    )
    campaign_commands = campaign_parser.add_subparsers(
        dest="campaign_action", required=True
    )
    campaign_list = campaign_commands.add_parser("list")
    campaign_list.add_argument("engagement_id")
    _add_data_dir(campaign_list)
    campaign_show = campaign_commands.add_parser("show")
    campaign_show.add_argument("campaign_id")
    _add_data_dir(campaign_show)
    campaign_run = campaign_commands.add_parser("run")
    campaign_run.add_argument("engagement_id")
    campaign_run.add_argument("--max-actions", type=int, default=5)
    campaign_run.add_argument("--round", dest="round_number", type=int, default=2)
    _add_data_dir(campaign_run)
    campaign_loop_status = campaign_commands.add_parser("loop-status")
    campaign_loop_status.add_argument("engagement_id")
    _add_data_dir(campaign_loop_status)
    campaign_loop_run = campaign_commands.add_parser("loop-run")
    campaign_loop_run.add_argument("engagement_id")
    campaign_loop_run.add_argument("--max-rounds", type=int, default=3)
    campaign_loop_run.add_argument("--max-actions", type=int, default=5)
    campaign_loop_run.add_argument("--total-budget", type=int, default=15)
    _add_data_dir(campaign_loop_run)
    for loop_action in ("loop-pause", "loop-resume", "loop-stop"):
        loop_parser = campaign_commands.add_parser(loop_action)
        loop_parser.add_argument("engagement_id")
        _add_data_dir(loop_parser)

    adapter_parser = subparsers.add_parser(
        "adapters", help="inspect adapter contracts and Mock-Only mode"
    )
    adapter_commands = adapter_parser.add_subparsers(
        dest="adapter_action", required=True
    )
    adapter_health = adapter_commands.add_parser("health")
    _add_data_dir(adapter_health)
    adapter_boundary = adapter_commands.add_parser("boundary")
    _add_data_dir(adapter_boundary)

    tools_parser = subparsers.add_parser(
        "tools", help="inspect and call the shared tool/MCP catalog (RA21)"
    )
    tools_commands = tools_parser.add_subparsers(
        dest="tools_action", required=True
    )
    tools_list = tools_commands.add_parser("list")
    _add_data_dir(tools_list)
    tools_boundary = tools_commands.add_parser("boundary")
    _add_data_dir(tools_boundary)
    tools_call = tools_commands.add_parser("call")
    tools_call.add_argument("engagement_id")
    tools_call.add_argument("tool_name")
    tools_call.add_argument(
        "--token-file",
        required=True,
        type=Path,
        help="Signed researcher identity token used to obtain the tool grant",
    )
    tools_call.add_argument(
        "--grant-id",
        default=None,
        help="Consume a grant previously issued by 'tools grant'",
    )
    tools_call.add_argument(
        "--argument", action="append", dest="arguments", default=[]
    )
    _add_data_dir(tools_call)
    tools_grant = tools_commands.add_parser("grant")
    tools_grant.add_argument("engagement_id")
    tools_grant.add_argument("tool_name")
    tools_grant.add_argument("--token-file", required=True, type=Path)
    tools_grant.add_argument(
        "--argument", action="append", dest="arguments", default=[]
    )
    _add_data_dir(tools_grant)

    oast_parser = subparsers.add_parser(
        "oast",
        help="controlled OAST callback receiver for blind SSRF/XXE verification",
    )
    oast_commands = oast_parser.add_subparsers(dest="oast_action", required=True)
    oast_issue = oast_commands.add_parser(
        "issue", help="issue an unguessable callback token for an Engagement"
    )
    oast_issue.add_argument("engagement_id")
    oast_issue.add_argument("--label", default="")
    oast_issue.add_argument("--ttl-seconds", type=int, default=3600)
    oast_issue.add_argument(
        "--base-url",
        default="",
        help="public/loopback callback base URL printed with the token",
    )
    _add_data_dir(oast_issue)
    oast_callbacks = oast_commands.add_parser(
        "callbacks", help="list received callbacks for an Engagement"
    )
    oast_callbacks.add_argument("engagement_id")
    oast_callbacks.add_argument("--token-id", default="")
    oast_callbacks.add_argument("--limit", type=int, default=100)
    _add_data_dir(oast_callbacks)
    oast_tokens = oast_commands.add_parser(
        "tokens", help="list issued OAST callback tokens"
    )
    oast_tokens.add_argument("engagement_id")
    _add_data_dir(oast_tokens)
    oast_serve = oast_commands.add_parser(
        "serve", help="run the controlled callback receiver"
    )
    oast_serve.add_argument("--host", default="127.0.0.1")
    oast_serve.add_argument("--port", type=int, default=8888)
    oast_serve.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="explicitly permit binding a non-loopback interface",
    )
    oast_serve.add_argument("--base-url", default="")
    _add_data_dir(oast_serve)

    identity_parser = subparsers.add_parser(
        "identity", help="issue local signed researcher/approver identity tokens"
    )
    identity_commands = identity_parser.add_subparsers(
        dest="identity_action", required=True
    )
    identity_issue = identity_commands.add_parser("issue")
    identity_issue.add_argument("--principal", required=True)
    identity_issue.add_argument(
        "--role",
        required=True,
        choices=["RESEARCHER", "APPROVER"],
    )
    identity_issue.add_argument("--engagement-id", default=None)
    identity_issue.add_argument("--ttl-seconds", type=int, default=900)
    identity_issue.add_argument(
        "--output",
        type=Path,
        default=None,
        help=(
            "Write the token to this owner-only file. Defaults to "
            "<data-dir>/identity.token."
        ),
    )
    identity_issue.add_argument(
        "--force",
        action="store_true",
        help="Replace an existing token file",
    )
    identity_issue.add_argument(
        "--print-token",
        action="store_true",
        help="Print the token to stdout instead of writing a file",
    )
    _add_data_dir(identity_issue)

    mailbox_parser = subparsers.add_parser(
        "mailbox", help="inspect approved aliases and synthetic mailbox metadata"
    )
    mailbox_commands = mailbox_parser.add_subparsers(
        dest="mailbox_action", required=True
    )
    mailbox_list = mailbox_commands.add_parser("list")
    mailbox_list.add_argument("engagement_id")
    _add_data_dir(mailbox_list)
    mailbox_aliases = mailbox_commands.add_parser("aliases")
    mailbox_aliases.add_argument("engagement_id")
    _add_data_dir(mailbox_aliases)
    mailbox_accounts = mailbox_commands.add_parser("accounts")
    mailbox_accounts.add_argument("engagement_id")
    _add_data_dir(mailbox_accounts)

    scheduler_parser = subparsers.add_parser(
        "scheduler", help="durable campaign scheduler controls"
    )
    scheduler_commands = scheduler_parser.add_subparsers(
        dest="scheduler_action", required=True
    )
    scheduler_status = scheduler_commands.add_parser("status")
    scheduler_status.add_argument("engagement_id")
    _add_data_dir(scheduler_status)
    scheduler_enqueue = scheduler_commands.add_parser("enqueue")
    scheduler_enqueue.add_argument("engagement_id")
    scheduler_enqueue.add_argument("--max-rounds", type=int, default=3)
    scheduler_enqueue.add_argument("--max-actions", type=int, default=5)
    scheduler_enqueue.add_argument("--total-budget", type=int, default=15)
    scheduler_enqueue.add_argument("--dedup-key", default=None)
    _add_data_dir(scheduler_enqueue)
    scheduler_run = scheduler_commands.add_parser("run-once")
    scheduler_run.add_argument("--owner", default="cli-scheduler")
    scheduler_run.add_argument("--lease-seconds", type=int, default=60)
    _add_data_dir(scheduler_run)
    scheduler_cancel = scheduler_commands.add_parser("cancel")
    scheduler_cancel.add_argument("job_id")
    scheduler_cancel.add_argument("--by", default="local-researcher")
    scheduler_cancel.add_argument("--reason", default="researcher cancellation")
    _add_data_dir(scheduler_cancel)

    notification_parser = subparsers.add_parser(
        "notifications", help="persistent researcher notifications"
    )
    notification_commands = notification_parser.add_subparsers(
        dest="notification_action", required=True
    )
    notification_list = notification_commands.add_parser("list")
    notification_list.add_argument("engagement_id")
    notification_list.add_argument("--unacknowledged", action="store_true")
    _add_data_dir(notification_list)
    notification_ack = notification_commands.add_parser("ack")
    notification_ack.add_argument("notification_id")
    notification_ack.add_argument("--by", default="local-researcher")
    _add_data_dir(notification_ack)

    auth_parser = subparsers.add_parser(
        "auth", help="inspect synthetic authentication and session state"
    )
    auth_commands = auth_parser.add_subparsers(dest="auth_action", required=True)
    for action_name in ("accounts", "sessions", "attempts"):
        auth_item = auth_commands.add_parser(action_name)
        auth_item.add_argument("engagement_id")
        _add_data_dir(auth_item)
    api_parser = subparsers.add_parser(
        "api", help="inspect REST authorization and GraphQL schema fixtures"
    )
    api_commands = api_parser.add_subparsers(dest="api_action", required=True)
    api_rest = api_commands.add_parser("rest-matrix")
    api_rest.add_argument("engagement_id")
    _add_data_dir(api_rest)
    api_graphql = api_commands.add_parser("graphql-schema")
    api_graphql.add_argument("engagement_id")
    _add_data_dir(api_graphql)
    sensitive_parser = subparsers.add_parser(
        "sensitive", help="analyze or list sensitive-data observations"
    )
    sensitive_commands = sensitive_parser.add_subparsers(
        dest="sensitive_action", required=True
    )
    for action_name in ("analyze", "list"):
        sensitive_item = sensitive_commands.add_parser(action_name)
        sensitive_item.add_argument("engagement_id")
        _add_data_dir(sensitive_item)

    stateful_parser = subparsers.add_parser(
        "stateful", help="inspect synthetic workflow and file lifecycle state"
    )
    stateful_commands = stateful_parser.add_subparsers(
        dest="stateful_action", required=True
    )
    for action_name in ("resources", "events", "files", "jobs"):
        stateful_item = stateful_commands.add_parser(action_name)
        stateful_item.add_argument("engagement_id")
        _add_data_dir(stateful_item)

    taxonomy_parser = subparsers.add_parser("taxonomy", help="inspect taxonomy registry")
    taxonomy_commands = taxonomy_parser.add_subparsers(dest="taxonomy_action", required=True)
    taxonomy_list = taxonomy_commands.add_parser("list")
    taxonomy_list.add_argument("--dimension")
    _add_data_dir(taxonomy_list)
    taxonomy_resolve = taxonomy_commands.add_parser("resolve")
    taxonomy_resolve.add_argument("entry_id")
    _add_data_dir(taxonomy_resolve)
    taxonomy_classify = taxonomy_commands.add_parser("classify")
    taxonomy_classify.add_argument("engagement_id")
    taxonomy_classify.add_argument("entity_type")
    taxonomy_classify.add_argument("entity_id")
    taxonomy_classify.add_argument("entry_ids", nargs="+")
    _add_data_dir(taxonomy_classify)
    taxonomy_gaps = taxonomy_commands.add_parser(
        "gaps", help="detect where the taxonomy stops fitting observation"
    )
    _add_data_dir(taxonomy_gaps)
    taxonomy_propose = taxonomy_commands.add_parser(
        "propose", help="draft a taxonomy change proposal from a detected gap"
    )
    taxonomy_propose.add_argument("--engagement-id")
    _add_data_dir(taxonomy_propose)
    taxonomy_proposals = taxonomy_commands.add_parser(
        "proposals", help="list taxonomy change proposals"
    )
    taxonomy_proposals.add_argument("--status")
    _add_data_dir(taxonomy_proposals)
    taxonomy_decide = taxonomy_commands.add_parser(
        "decide", help="approve or reject a taxonomy proposal (APPROVER only)"
    )
    taxonomy_decide.add_argument("proposal_id")
    taxonomy_decide.add_argument("--approve", action="store_true")
    taxonomy_decide.add_argument("--reject", action="store_true")
    taxonomy_decide.add_argument("--approver", required=True)
    taxonomy_decide.add_argument("--role", required=True)
    taxonomy_decide.add_argument("--rationale", required=True)
    _add_data_dir(taxonomy_decide)
    taxonomy_apply = taxonomy_commands.add_parser(
        "apply", help="apply an approved taxonomy proposal (APPROVER only)"
    )
    taxonomy_apply.add_argument("proposal_id")
    taxonomy_apply.add_argument("--actor", required=True)
    taxonomy_apply.add_argument("--role", required=True)
    _add_data_dir(taxonomy_apply)

    policy_parser = subparsers.add_parser(
        "program-policy",
        help="ingest, review and inspect a bug-bounty or VDP program policy",
    )
    policy_commands = policy_parser.add_subparsers(
        dest="policy_action", required=True
    )
    policy_ingest = policy_commands.add_parser(
        "ingest", help="parse a program policy into a DRAFT (enforces nothing)"
    )
    policy_ingest.add_argument("engagement_id")
    policy_ingest.add_argument("--name", required=True, help="program name")
    policy_ingest.add_argument(
        "--source", required=True, help="URL or reference for the policy text"
    )
    policy_ingest.add_argument(
        "--file", required=True, type=Path, help="path to the policy document"
    )
    _add_data_dir(policy_ingest)
    policy_show = policy_commands.add_parser(
        "show", help="show a parsed policy, its ambiguities and contradictions"
    )
    policy_show.add_argument("policy_id")
    _add_data_dir(policy_show)
    policy_review = policy_commands.add_parser(
        "review", help="activate a reviewed policy (every ambiguity must be resolved)"
    )
    policy_review.add_argument("policy_id")
    policy_review.add_argument("--reviewer", required=True)
    policy_review.add_argument("--role", required=True)
    policy_review.add_argument("--rationale", required=True)
    policy_review.add_argument(
        "--resolve", action="append", default=[],
        help="'<ambiguity>=<decision>' for each ambiguity; repeatable",
    )
    _add_data_dir(policy_review)
    policy_reject = policy_commands.add_parser("reject", help="reject a policy")
    policy_reject.add_argument("policy_id")
    policy_reject.add_argument("--reviewer", required=True)
    policy_reject.add_argument("--rationale", required=True)
    _add_data_dir(policy_reject)
    policy_check = policy_commands.add_parser(
        "check", help="ask whether a host and method would be permitted"
    )
    policy_check.add_argument("engagement_id")
    policy_check.add_argument("host")
    policy_check.add_argument("--method", default="GET")
    policy_check.add_argument(
        "--path",
        default="/",
        help=(
            "the request path to check. A scope entry may name a path; asking about the "
            "host alone cannot answer whether that path is permitted"
        ),
    )
    _add_data_dir(policy_check)

    context_parser = subparsers.add_parser(
        "context",
        help=(
            "import operator-supplied offline artefacts (HAR, OpenAPI JSON, "
            "GraphQL SDL/introspection, Protobuf .proto/FileDescriptorSet, "
            "WebSocket transcripts, Postman JSON, Burp XML, raw HTTP request, "
            "cURL, URL list, subdomain/DNS/httpx inventory, Nmap XML) into the "
            "Engagement application map"
        ),
    )
    context_commands = context_parser.add_subparsers(
        dest="context_action", required=True
    )
    context_import = context_commands.add_parser(
        "import",
        help=(
            "map in-scope endpoints from a captured artefact; no network request "
            "is made and request credentials are withheld"
        ),
    )
    context_import.add_argument("engagement_id")
    context_import.add_argument("file", type=Path)
    context_import.add_argument(
        "--base-url",
        default="",
        help=(
            "absolute base URL for relative OpenAPI/Postman entries; required when "
            "the artefact does not carry an absolute server URL"
        ),
    )
    context_import.add_argument(
        "--label",
        default="",
        help="researcher-facing label recorded with the imported Evidence",
    )
    context_import.add_argument(
        "--variables",
        type=Path,
        default=None,
        help=(
            "JSON object of Postman URL variables (bounded strings); used only "
            "to resolve {{placeholders}} during import and never stored"
        ),
    )
    _add_data_dir(context_import)
    context_import_evidence = context_commands.add_parser(
        "import-evidence",
        help=(
            "analyse a GraphQL introspection response stored in an approved "
            "RUNTIME_EXCHANGE Evidence record without sending any new request"
        ),
    )
    context_import_evidence.add_argument("engagement_id")
    context_import_evidence.add_argument("evidence_id")
    context_import_evidence.add_argument("--base-url", required=True)
    context_import_evidence.add_argument("--label", default="")
    context_import_evidence.add_argument("--endpoint-path", default="/graphql")
    _add_data_dir(context_import_evidence)
    context_import_stream = context_commands.add_parser(
        "import-stream",
        help=(
            "analyse persisted browser stream events for a session into WebSocket "
            "protocol Evidence, leads and Features without sending a request"
        ),
    )
    context_import_stream.add_argument("engagement_id")
    context_import_stream.add_argument("session_id")
    context_import_stream.add_argument("--base-url", required=True)
    context_import_stream.add_argument("--label", default="")
    context_import_stream.add_argument("--endpoint-path", default="")
    _add_data_dir(context_import_stream)
    context_report = context_commands.add_parser(
        "report",
        help=(
            "show the evidence-backed API attack-surface map assembled from "
            "schema, correlation, and browser research Evidence"
        ),
    )
    context_report.add_argument("engagement_id")
    _add_data_dir(context_report)

    live_parser = subparsers.add_parser(
        "live",
        help=(
            "compose the policy-gated live stack for recon, hunt and explicit "
            "approval-gated live requests against an Engagement's own in-scope origins"
        ),
    )
    live_commands = live_parser.add_subparsers(dest="live_action", required=True)
    live_recon = live_commands.add_parser(
        "recon",
        help=(
            "discover assets and features from real responses; GET-only, through "
            "the policy gateway"
        ),
    )
    live_recon.add_argument("engagement_id")
    live_recon.add_argument(
        "--depth",
        choices=["QUICK", "STANDARD", "DEEP"],
        default="STANDARD",
        help="how much of the surface to probe",
    )
    live_recon.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help=(
            "narrow the destination allowlist to these entries; repeatable. A wildcard "
            "entry such as '*.example.com' covers subdomains only. When omitted, the "
            "allowlist is derived from the Engagement's reviewed scope rules, which is "
            "what the researcher already approved."
        ),
    )
    live_recon.add_argument(
        "--local-lab",
        action="store_true",
        help=(
            "admit loopback and RFC 1918 destinations for local integration. "
            "Cloud metadata, link-local and reserved ranges stay refused."
        ),
    )
    live_recon.add_argument(
        "--browser",
        action="store_true",
        help=(
            "observe the rendered page through the host's browser MCP server at "
            "Standard/Deep, including an authenticated SPA when a session is supplied. "
            "The page's own scripts run; this is an explicit external-tool opt-in."
        ),
    )
    live_recon.add_argument(
        "--browser-url",
        action="append",
        default=[],
        help=(
            "absolute page URL to observe through the browser; repeatable. With no "
            "seed the application root is observed, subject to the page budget."
        ),
    )
    live_recon.add_argument(
        "--wordlist-file",
        default="",
        help=(
            "local text file of read-only path probes (one absolute path per line); "
            "bounded and filtered for traversal/state-changing names"
        ),
    )
    live_recon.add_argument(
        "--session-file",
        default="",
        help=(
            "owner-only file of request headers for authenticated recon, one "
            "'Name: value' per line (for example a Cookie). Values are never stored "
            "in Evidence or printed. Requires at least one --session-host."
        ),
    )
    live_recon.add_argument(
        "--session-host",
        action="append",
        default=[],
        help=(
            "host the session headers belong to; repeatable. Exact match only: a "
            "cookie is never sent to a redirect target or subdomain you did not name."
        ),
    )
    live_recon.add_argument(
        "--session-label",
        default="",
        help=(
            "researcher-facing label for the authenticated session, recorded without "
            "the credential (for example 'linktree-account-a')"
        ),
    )
    _add_data_dir(live_recon)
    live_hunt = live_commands.add_parser(
        "hunt",
        help=(
            "run the live pipeline and the bounded live-class sweep for an Engagement; "
            "read-only class probes through the policy gateway, with real Evidence"
        ),
    )
    live_hunt.add_argument("engagement_id")
    live_hunt.add_argument(
        "--depth",
        choices=["QUICK", "STANDARD", "DEEP"],
        default="STANDARD",
        help="recon depth before the live class sweep",
    )
    live_hunt.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="narrow the destination allowlist; repeatable. Defaults to the scope rules.",
    )
    live_hunt.add_argument(
        "--local-lab",
        action="store_true",
        help="admit loopback and RFC 1918 destinations for local integration.",
    )
    live_hunt.add_argument(
        "--browser",
        action="store_true",
        help="observe rendered pages through the host's browser MCP server.",
    )
    live_hunt.add_argument(
        "--browser-url",
        action="append",
        default=[],
        help=(
            "absolute page URL to observe through the browser; repeatable. With no "
            "seed the application root is observed, subject to the page budget."
        ),
    )
    live_hunt.add_argument(
        "--wordlist-file",
        default="",
        help=(
            "local text file of read-only path probes (one absolute path per line); "
            "bounded and filtered for traversal/state-changing names"
        ),
    )
    live_hunt.add_argument(
        "--oast-base-url",
        default="",
        help=(
            "explicit callback base URL for the controlled OAST receiver used by "
            "the read-only SSRF live class (for example http://127.0.0.1:8888); "
            "without it the SSRF probe fails closed and sends nothing"
        ),
    )
    live_hunt.add_argument(
        "--oast-timeout",
        type=float,
        default=5.0,
        help="seconds to wait for a correlated OAST callback after an SSRF probe (0.1-60)",
    )
    live_hunt.add_argument("--session-file", default="")
    live_hunt.add_argument("--session-host", action="append", default=[])
    live_hunt.add_argument("--session-label", default="")
    live_hunt.add_argument(
        "--session-file-b",
        default="",
        help=(
            "second identity's owner-only session headers; boundary classes need "
            "two distinct identities"
        ),
    )
    live_hunt.add_argument(
        "--session-host-b",
        action="append",
        default=[],
        help="host the second identity's session belongs to; repeatable",
    )
    live_hunt.add_argument(
        "--session-label-b",
        default="",
        help="researcher-facing label for the second identity",
    )
    live_hunt.add_argument(
        "--session-tenant",
        default="",
        help=(
            "researcher-declared tenant label for the first session (for example "
            "'tenant-a'); used only for the AZ-04 tenant-isolation check, recorded "
            "as researcher metadata, and never sent to the target"
        ),
    )
    live_hunt.add_argument(
        "--session-tenant-b",
        default="",
        help=(
            "researcher-declared tenant label for the second session; AZ-04 needs "
            "two labelled sessions whose tenant labels differ"
        ),
    )
    live_hunt.add_argument(
        "--session-profile",
        default="",
        help=(
            "JSON profile declaring one or two researcher sessions (label, role, "
            "hosts, owner-only headers_file). Replaces the --session-file/-host/"
            "-label/-tenant flags; header values stay in the referenced files."
        ),
    )
    live_hunt.add_argument(
        "--mfa-pending-context",
        choices=["account-a", "account-b"],
        default="account-b",
        help="identity context holding only the first authentication factor (default account-b)",
    )
    live_hunt.add_argument(
        "--mfa-completed-context",
        choices=["account-a", "account-b"],
        default="account-a",
        help="identity context with the second factor completed (default account-a)",
    )
    live_hunt.add_argument(
        "--mfa-skip-query",
        default="",
        help=(
            "query string appended to the AUTH-04 skipped-factor probe (for example "
            "'mfa=bypass'); required with a skip header before AUTH-04 probes run"
        ),
    )
    live_hunt.add_argument(
        "--mfa-skip-header",
        action="append",
        default=[],
        metavar="NAME:VALUE",
        help="header applied to the AUTH-04 skipped-factor probe; repeatable",
    )
    live_hunt.add_argument(
        "--resume",
        action="store_true",
        help=(
            "explicit researcher approval: resume an engagement that is not ACTIVE "
            "and run the post-pipeline live-class sweep"
        ),
    )
    live_hunt.add_argument(
        "--feature-id",
        default=None,
        help="sweep only this feature's remaining live classes",
    )
    live_hunt.add_argument(
        "--draft-reports",
        action="store_true",
        help=(
            "draft a report for each verified live finding; the critic and "
            "readiness gates still apply and researcher review is required"
        ),
    )
    live_hunt.add_argument(
        "--max-per-feature",
        type=int,
        default=42,
        help=(
            "maximum live classes attempted per feature (default 42, the full "
            "enabled read-only + approval-bound class set)"
        ),
    )
    live_hunt.add_argument(
        "--max-hypotheses",
        type=int,
        default=100,
        help="maximum hypotheses in the live-class sweep (default 100)",
    )
    live_hunt.add_argument(
        "--phases",
        default="",
        help=(
            "comma-separated methodology phase numbers (1-22) to execute; "
            "empty runs every phase, with an explicit disposition for phases "
            "that have no live class"
        ),
    )
    _add_data_dir(live_hunt)
    live_request = live_commands.add_parser(
        "request",
        help=(
            "send one exact policy-gated live HTTP request for an Engagement. "
            "GET/HEAD run read-only; POST/PUT/PATCH/DELETE require STATE_CHANGING, "
            "a recovery plan and explicit researcher approval consumed at send"
        ),
    )
    live_request.add_argument("engagement_id")
    live_request.add_argument(
        "--method",
        default="GET",
        help="HTTP method: GET, HEAD, POST, PUT, PATCH or DELETE",
    )
    live_request.add_argument("--url", required=True, help="absolute destination URL")
    live_request.add_argument(
        "--purpose",
        required=True,
        help="why this exact operation is performed (bound into the fingerprint)",
    )
    live_request.add_argument(
        "--header",
        action="append",
        default=[],
        help="request header 'Name: value'; repeatable; values are not stored in logs",
    )
    live_request.add_argument(
        "--header-file",
        default="",
        help="owner-only file of request headers, one 'Name: value' per line",
    )
    live_request.add_argument(
        "--body", default="", help="UTF-8 request body for state-changing methods"
    )
    live_request.add_argument(
        "--body-file",
        default="",
        help="path to a binary/text request body for state-changing methods",
    )
    live_request.add_argument(
        "--rollback-plan",
        default="",
        help="stated recovery plan required for state-changing operations",
    )
    live_request.add_argument(
        "--approval-id",
        default="",
        help=(
            "approved researcher approval bound to this exact request; omit to "
            "create a pending approval on the first call"
        ),
    )
    live_request.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="narrow the destination allowlist; repeatable. Defaults to the scope rules.",
    )
    live_request.add_argument(
        "--local-lab",
        action="store_true",
        help="admit loopback and RFC 1918 destinations for local integration.",
    )
    _add_data_dir(live_request)
    live_graphql_introspect = live_commands.add_parser(
        "graphql-introspect",
        help=(
            "build the standard bounded GraphQL introspection request for exact "
            "POST approval and, after approval, execute it once, import the "
            "resulting schema into Features/Leads/hypotheses, and record Evidence"
        ),
    )
    live_graphql_introspect.add_argument("engagement_id", nargs="?", default="")
    live_graphql_introspect.add_argument("--url", required=True, help="GraphQL endpoint URL")
    live_graphql_introspect.add_argument(
        "--purpose",
        default="GraphQL introspection schema discovery",
        help="why this exact operation is performed (bound into the fingerprint)",
    )
    live_graphql_introspect.add_argument(
        "--header",
        action="append",
        default=[],
        help="request header 'Name: value'; repeatable; values are not stored in logs",
    )
    live_graphql_introspect.add_argument(
        "--header-file",
        default="",
        help="owner-only file of request headers, one 'Name: value' per line",
    )
    live_graphql_introspect.add_argument(
        "--rollback-plan",
        default="",
        help="optional explicit recovery plan; a truthful POST recovery plan is used when omitted",
    )
    live_graphql_introspect.add_argument(
        "--approval-id",
        default="",
        help="approved researcher approval bound to this exact request; omit to create a pending approval",
    )
    live_graphql_introspect.add_argument(
        "--allow-host",
        action="append",
        default=[],
        help="narrow the destination allowlist; repeatable",
    )
    live_graphql_introspect.add_argument(
        "--label",
        default="",
        help="researcher-facing label for the imported introspection schema",
    )
    live_graphql_introspect.add_argument(
        "--local-lab",
        action="store_true",
        help="admit loopback and RFC 1918 destinations for local integration",
    )
    live_graphql_introspect.add_argument(
        "--prepare-only",
        action="store_true",
        help="print the credential-safe exact request plan without sending or creating approvals",
    )
    _add_data_dir(live_graphql_introspect)
    live_session_import = live_commands.add_parser(
        "session-import",
        help=(
            "import a researcher-supplied browser cookie export into an owner-only "
            "host-scoped Cookie header file for existing session bindings"
        ),
    )
    live_session_import.add_argument("engagement_id")
    live_session_import.add_argument(
        "--origin",
        required=True,
        help="in-scope origin URL; its hostname is used for cookie domain matching",
    )
    live_session_import.add_argument(
        "--export",
        required=True,
        type=Path,
        help="Playwright/Chrome JSON or Netscape cookies.txt export",
    )
    live_session_import.add_argument(
        "--output",
        required=True,
        type=Path,
        help="new owner-only header file to create (must not exist)",
    )
    live_session_import.add_argument("--label", default="")
    _add_data_dir(live_session_import)
    live_browser = live_commands.add_parser(
        "browser",
        help=(
            "discover and report an MCP browser server, and capture a page through "
            "it; read-only, requires approval like any external tool"
        ),
    )
    live_browser.add_argument("--server", default="", help="server name from discovery")
    live_browser.add_argument("--url", default="", help="page to capture, if any")
    _add_data_dir(live_browser)
    live_dom = live_commands.add_parser(
        "dom-probe",
        help=(
            "run one governed read-only browser DOM XSS probe for an INJ-03 "
            "live hypothesis with a stored canary/marker claim"
        ),
    )
    live_dom.add_argument("engagement_id")
    live_dom.add_argument("--hypothesis-id", required=True)
    live_dom.add_argument("--attempt-id", required=True)
    live_dom.add_argument(
        "--query-param", default="q", help="query parameter carrying the inert marker"
    )
    live_dom.add_argument(
        "--local-lab",
        action="store_true",
        help="explicitly admit a loopback-lab destination for the browser probe",
    )
    live_dom.add_argument(
        "--server", default="", help="MCP browser server name (host-declared)"
    )
    _add_data_dir(live_dom)
    live_flow = live_commands.add_parser(
        "flow-probe",
        help=(
            "run one governed read-only browser client-side flow probe for an "
            "INJ-10 hypothesis with a stored canary/marker claim"
        ),
    )
    live_flow.add_argument("engagement_id")
    live_flow.add_argument("--hypothesis-id", required=True)
    live_flow.add_argument("--attempt-id", required=True)
    live_flow.add_argument(
        "--query-param", default="q", help="query parameter carrying the inert marker"
    )
    live_flow.add_argument(
        "--wait-ms", type=int, default=800, help="bounded wait for async sinks (0-8000)"
    )
    live_flow.add_argument(
        "--local-lab",
        action="store_true",
        help="explicitly admit a loopback-lab destination for the browser probe",
    )
    live_flow.add_argument(
        "--server", default="", help="MCP browser server name (host-declared)"
    )
    _add_data_dir(live_flow)
    live_parser_pair = live_commands.add_parser(
        "parser-pair-probe",
        help=(
            "governed loopback native HTTP parser-pair workflow for BRW-05: "
            "prepare an exact pending approval without sending, then execute it"
        ),
    )
    parser_pair_commands = live_parser_pair.add_subparsers(
        dest="parser_pair_action", required=True
    )
    pp_prepare = parser_pair_commands.add_parser(
        "prepare", help="validate the loopback probe and create a pending approval"
    )
    pp_prepare.add_argument("engagement_id")
    pp_prepare.add_argument("--hypothesis-id", required=True)
    pp_prepare.add_argument("--attempt-id", required=True)
    pp_prepare.add_argument(
        "--local-lab",
        action="store_true",
        help="explicitly admit a loopback-lab destination for the parser-pair probe",
    )
    _add_data_dir(pp_prepare)
    pp_execute = parser_pair_commands.add_parser(
        "execute", help="send the exact approved parser-pair probe"
    )
    pp_execute.add_argument("engagement_id")
    pp_execute.add_argument("--hypothesis-id", required=True)
    pp_execute.add_argument("--attempt-id", required=True)
    pp_execute.add_argument("--approval-id", required=True)
    pp_execute.add_argument(
        "--local-lab",
        action="store_true",
        help="explicitly admit a loopback-lab destination for the parser-pair probe",
    )
    _add_data_dir(pp_execute)
    live_scenario = live_commands.add_parser(
        "scenario",
        help=(
            "governed loopback stateful/concurrent scenario workflow: prepare "
            "per-step approvals without sending, then execute with exact approvals"
        ),
    )
    scenario_commands = live_scenario.add_subparsers(
        dest="scenario_action", required=True
    )
    scenario_prepare = scenario_commands.add_parser(
        "prepare", help="validate steps and create pending approvals; sends nothing"
    )
    scenario_prepare.add_argument("engagement_id")
    scenario_prepare.add_argument(
        "--steps-file", required=True, help="JSON list of scenario step objects"
    )
    _add_data_dir(scenario_prepare)
    scenario_execute = scenario_commands.add_parser(
        "execute", help="execute steps with exact per-step researcher approvals"
    )
    scenario_execute.add_argument("engagement_id")
    scenario_execute.add_argument(
        "--steps-file", required=True, help="JSON list of scenario step objects"
    )
    scenario_execute.add_argument(
        "--approval",
        action="append",
        default=[],
        metavar="STEP_ID=APPROVAL_ID",
        help="approval id for a state-changing step; repeatable",
    )
    scenario_execute.add_argument(
        "--concurrent",
        action="append",
        default=[],
        metavar="STEP_ID",
        help="step id in a bounded concurrent group; repeat 2-4 times",
    )
    scenario_execute.add_argument(
        "--subclass-id",
        default="",
        help="optional canonical subclass verifier id (e.g. BL-03)",
    )
    _add_data_dir(scenario_execute)
    live_status = live_commands.add_parser(
        "status", help="report whether the live path is composed and why not"
    )
    _add_data_dir(live_status)
    # The runtime side of the Dashboard's command channel. Without something that
    # claims pending commands, a Dashboard control is a request nobody performs -- and
    # the page would sit on "queued" forever, which is honest but useless.
    live_commands_parser = live_commands
    runtime_commands_parser = subparsers.add_parser(
        "runtime",
        help=(
            "consume commands a researcher issued from the Dashboard and perform them "
            "against this process's runtime"
        ),
    )
    runtime_sub = runtime_commands_parser.add_subparsers(
        dest="runtime_action", required=True
    )
    runtime_drain = runtime_sub.add_parser(
        "drain",
        help=(
            "claim and perform pending Dashboard commands for an Engagement, then "
            "exit; reports what was done and what failed"
        ),
    )
    runtime_drain.add_argument("engagement_id")
    runtime_drain.add_argument(
        "--limit", type=int, default=20, help="maximum commands to perform in this pass"
    )
    runtime_drain.add_argument(
        "--as",
        dest="claimed_by",
        default="",
        help="identity of this runtime in the command record (defaults to host+pid)",
    )
    _add_data_dir(runtime_drain)
    runtime_watch = runtime_sub.add_parser(
        "watch",
        help=(
            "drain continuously until interrupted; the loop a running Engagement uses "
            "to stay responsive to the Dashboard"
        ),
    )
    runtime_watch.add_argument("engagement_id")
    runtime_watch.add_argument("--interval", type=float, default=2.0)
    runtime_watch.add_argument("--as", dest="claimed_by", default="")
    _add_data_dir(runtime_watch)

    opencode_parser = subparsers.add_parser(
        "opencode",
        help=(
            "OpenCode host integration: runtime status, session binding, "
            "engagement summaries and specialist model assignment"
        ),
    )
    opencode_commands = opencode_parser.add_subparsers(
        dest="opencode_action", required=True
    )
    opencode_status = opencode_commands.add_parser(
        "status",
        help="report runtime health, live gate, engagements and host session binding",
    )
    _add_data_dir(opencode_status)
    opencode_bind = opencode_commands.add_parser(
        "bind",
        help=(
            "bind an OpenCode session to an Engagement after the host confirms "
            "the session exists"
        ),
    )
    opencode_bind.add_argument("engagement_id")
    opencode_bind.add_argument(
        "--session-id",
        default="",
        help=(
            "OpenCode session id to confirm with the host; defaults to "
            "OPENCODE_SESSION_ID when omitted"
        ),
    )
    _add_data_dir(opencode_bind)
    opencode_bindings = opencode_commands.add_parser(
        "bindings", help="list engagement session bindings with host state"
    )
    opencode_bindings.add_argument("engagement_id")
    _add_data_dir(opencode_bindings)
    opencode_session = opencode_commands.add_parser(
        "session", help="show the engagement binding for one OpenCode session"
    )
    opencode_session.add_argument("session_id")
    _add_data_dir(opencode_session)
    opencode_summary = opencode_commands.add_parser(
        "summary",
        help=(
            "concise engagement context: findings, reports, evidence, pending "
            "approvals and bindings"
        ),
    )
    opencode_summary.add_argument("engagement_id")
    opencode_summary.add_argument("--limit", type=int, default=50)
    _add_data_dir(opencode_summary)
    opencode_models = opencode_commands.add_parser(
        "models",
        help=(
            "query the bounded OpenCode model catalogue contract: provider/model "
            "metadata, availability reasons, specialist assignments and effective "
            "models without credential values"
        ),
    )
    opencode_models.add_argument(
        "--cursor",
        default="",
        help="opaque pagination cursor returned by a previous models page",
    )
    opencode_models.add_argument(
        "--limit",
        type=int,
        default=25,
        help="page size (1-100; default 25)",
    )
    opencode_models.add_argument(
        "--provider",
        default="",
        help="filter to one exact provider identifier",
    )
    opencode_models.add_argument(
        "--search",
        default="",
        help="case-insensitive search across provider/model identifiers and display names",
    )
    opencode_models.add_argument(
        "--detail-model",
        default="",
        help="return exact detail for one provider/model key instead of a page",
    )
    _add_data_dir(opencode_models)
    opencode_assign = opencode_commands.add_parser(
        "assign-model",
        help="assign a validated catalogue model to a Zetsu specialist",
    )
    opencode_assign.add_argument("specialist_id")
    opencode_assign.add_argument("--model", required=True)
    opencode_assign.add_argument("--by", required=True)
    opencode_assign.add_argument("--rationale", required=True)
    _add_data_dir(opencode_assign)
    opencode_clear = opencode_commands.add_parser(
        "clear-model",
        help="clear a specialist model override back to the default layer",
    )
    opencode_clear.add_argument("specialist_id")
    opencode_clear.add_argument("--by", required=True)
    opencode_clear.add_argument("--rationale", required=True)
    _add_data_dir(opencode_clear)
    opencode_invoke = opencode_commands.add_parser(
        "invoke",
        help=(
            "invoke a typed OpenCode workflow adapter action over real Zetsu "
            "services (policy, research state, approvals, reports, campaigns, "
            "dashboard and diagnostics)"
        ),
    )
    opencode_invoke.add_argument("--action", required=True)
    opencode_invoke.add_argument("--payload", default="{}")
    opencode_invoke.add_argument("--session-id", default="")
    _add_data_dir(opencode_invoke)

    environment_parser = subparsers.add_parser(
        "environment", help="discover the host environment and assess capability"
    )
    environment_commands = environment_parser.add_subparsers(
        dest="environment_action", required=True
    )
    environment_probe = environment_commands.add_parser(
        "probe", help="report the host interface and available capabilities"
    )
    environment_probe.add_argument("--binary", action="append", default=[])
    environment_probe.add_argument("--mcp-server", action="append", default=[])
    _add_data_dir(environment_probe)
    environment_doctor = environment_commands.add_parser(
        "doctor",
        help=(
            "check core and optional local capabilities (encryption, database, DNS, "
            "OAST, Playwright MCP, report formats, providers) with guidance"
        ),
    )
    environment_doctor.add_argument(
        "--browser-server",
        default="",
        help="optional declared browser MCP server name for the health check",
    )
    environment_doctor.add_argument(
        "--browser-command",
        action="append",
        default=[],
        help="command token for --browser-server; repeat in order",
    )
    _add_data_dir(environment_doctor)
    environment_skills = environment_commands.add_parser(
        "skills", help="assess installed Skills by description (never executed)"
    )
    environment_skills.add_argument("--skill", action="append", default=[],
                                   help="name=description of an installed Skill")
    environment_skills.add_argument("--existing-technique", action="append",
                                   default=[])
    environment_skills.add_argument("--record", action="store_true")
    _add_data_dir(environment_skills)

    panel_parser = subparsers.add_parser(
        "panel", help="role-separated review panel (REPRODUCE/NOVELTY/CRITERION/IMPACT)"
    )
    panel_commands = panel_parser.add_subparsers(dest="panel_action", required=True)
    panel_review = panel_commands.add_parser(
        "review", help="run all four panel checks on a finding"
    )
    panel_review.add_argument("finding_id")
    panel_review.add_argument("--record", action="store_true")
    _add_data_dir(panel_review)
    panel_ask = panel_commands.add_parser(
        "ask-impact", help="ask the researcher to clarify an undemonstrated impact"
    )
    panel_ask.add_argument("finding_id")
    panel_ask.add_argument("question")
    panel_ask.add_argument("--requested-by", required=True)
    _add_data_dir(panel_ask)

    effect_parser = subparsers.add_parser(
        "effect", help="classify and authorise operation effects (DDR-07)"
    )
    effect_commands = effect_parser.add_subparsers(
        dest="effect_action", required=True
    )
    effect_classify = effect_commands.add_parser(
        "classify", help="classify an operation's expected effect"
    )
    effect_classify.add_argument("method")
    effect_classify.add_argument("--resource", default="")
    effect_classify.add_argument("--intent", default="")
    effect_classify.add_argument("--rollback-plan", default="")
    _add_data_dir(effect_classify)
    effect_authorise = effect_commands.add_parser(
        "authorise", help="decide whether an operation may proceed"
    )
    effect_authorise.add_argument("engagement_id")
    effect_authorise.add_argument("method")
    effect_authorise.add_argument("--resource", default="")
    effect_authorise.add_argument("--intent", default="")
    effect_authorise.add_argument("--rollback-plan", default="")
    effect_authorise.add_argument("--fingerprint", required=True)
    effect_authorise.add_argument(
        "--policy-refused", action="store_true",
        help="simulate a scope/eligibility/policy refusal",
    )
    _add_data_dir(effect_authorise)
    effect_history = effect_commands.add_parser(
        "history", help="list recorded effect authorisations for an engagement"
    )
    effect_history.add_argument("engagement_id")
    _add_data_dir(effect_history)

    coverage_parser = subparsers.add_parser("coverage-registry", help="inspect subclass coverage")
    coverage_commands = coverage_parser.add_subparsers(dest="coverage_action", required=True)
    coverage_list = coverage_commands.add_parser("list")
    _add_data_dir(coverage_list)
    coverage_show = coverage_commands.add_parser("show")
    coverage_show.add_argument("subclass_id")
    _add_data_dir(coverage_show)
    coverage_links = coverage_commands.add_parser("links")
    coverage_links.add_argument("engagement_id")
    coverage_links.add_argument("subclass_id")
    _add_data_dir(coverage_links)
    coverage_update = coverage_commands.add_parser("update")
    coverage_update.add_argument("subclass_id")
    coverage_update.add_argument("capability")
    coverage_update.add_argument("status")
    coverage_update.add_argument("--provenance", required=True)
    coverage_update.add_argument("--rationale", required=True)
    coverage_update.add_argument("--actor", default="local-researcher")
    _add_data_dir(coverage_update)

    playbooks_parser = subparsers.add_parser("playbooks", help="inspect and review Playbooks")
    playbook_commands = playbooks_parser.add_subparsers(dest="playbook_action", required=True)
    playbook_list = playbook_commands.add_parser("list")
    _add_data_dir(playbook_list)
    playbook_show = playbook_commands.add_parser("show")
    playbook_show.add_argument("playbook_id")
    playbook_show.add_argument("--version", type=int)
    _add_data_dir(playbook_show)
    playbook_sources = playbook_commands.add_parser("sources")
    _add_data_dir(playbook_sources)
    playbook_transition = playbook_commands.add_parser("transition")
    playbook_transition.add_argument("playbook_id")
    playbook_transition.add_argument("version", type=int)
    playbook_transition.add_argument("target_status")
    playbook_transition.add_argument("--actor", required=True)
    playbook_transition.add_argument("--role", required=True)
    playbook_transition.add_argument("--rationale", required=True)
    _add_data_dir(playbook_transition)
    playbook_select = playbook_commands.add_parser("select")
    playbook_select.add_argument("engagement_id")
    playbook_select.add_argument("--class-id", action="append", default=[])
    playbook_select.add_argument("--surface-id", action="append", default=[])
    playbook_select.add_argument("--technology", action="append", default=[])
    playbook_select.add_argument("--capability", action="append", default=[])
    _add_data_dir(playbook_select)
    playbook_overlay = playbook_commands.add_parser("overlay-list")
    playbook_overlay.add_argument("engagement_id")
    _add_data_dir(playbook_overlay)

    research_parser = subparsers.add_parser("research", help="inspect research needs/proposals")
    research_commands = research_parser.add_subparsers(dest="research_action", required=True)
    research_needs = research_commands.add_parser("needs")
    research_needs.add_argument("engagement_id")
    _add_data_dir(research_needs)
    research_proposals = research_commands.add_parser("proposals")
    research_proposals.add_argument("engagement_id")
    _add_data_dir(research_proposals)
    research_sources = research_commands.add_parser(
        "sources", help="list the governed research source registry"
    )
    research_sources.add_argument("--trust")
    _add_data_dir(research_sources)
    research_register = research_commands.add_parser(
        "register-source", help="add a source to the governed registry"
    )
    research_register.add_argument("name")
    research_register.add_argument("--type", required=True)
    research_register.add_argument("--trust", required=True)
    research_register.add_argument("--provenance", required=True)
    research_register.add_argument("--freshness", required=True)
    research_register.add_argument("--restrictions", default="")
    _add_data_dir(research_register)
    research_sanitise = research_commands.add_parser(
        "sanitise", help="show what the outbound sanitisation gate would emit"
    )
    research_sanitise.add_argument("text")
    research_sanitise.add_argument("--deny-term", action="append", default=[])
    _add_data_dir(research_sanitise)
    research_knowledge = research_commands.add_parser(
        "knowledge", help="list recorded research knowledge"
    )
    research_knowledge.add_argument("--stage")
    _add_data_dir(research_knowledge)
    research_promote = research_commands.add_parser(
        "promote", help="move knowledge along its lifecycle (APPROVER for APPROVED)"
    )
    research_promote.add_argument("knowledge_id")
    research_promote.add_argument("--to", required=True)
    research_promote.add_argument("--approver", required=True)
    research_promote.add_argument("--role", required=True)
    research_promote.add_argument("--rationale", required=True)
    _add_data_dir(research_promote)
    research_novelty = research_commands.add_parser(
        "novelty", help="compare a technique against existing knowledge"
    )
    research_novelty.add_argument("title")
    research_novelty.add_argument("--mechanism", required=True)
    research_novelty.add_argument("--technique-id", default="")
    _add_data_dir(research_novelty)

    evidence_parser = subparsers.add_parser(
        "evidence", help="inspect or export redacted local Evidence"
    )
    evidence_commands = evidence_parser.add_subparsers(
        dest="evidence_action", required=True
    )
    evidence_view = evidence_commands.add_parser("view")
    evidence_view.add_argument("engagement_id")
    evidence_view.add_argument("evidence_id")
    evidence_view.add_argument("--principal", default="local-researcher")
    evidence_view.add_argument("--purpose", default="cli-evidence-view")
    evidence_view.add_argument("--offset", type=int, default=0)
    evidence_view.add_argument("--max-bytes", type=int, default=4096)
    _add_data_dir(evidence_view)
    evidence_export = evidence_commands.add_parser("export")
    evidence_export.add_argument("engagement_id")
    evidence_export.add_argument("--output", required=True, type=Path)
    evidence_export.add_argument("--principal", default="local-researcher")
    _add_data_dir(evidence_export)

    session_parser = subparsers.add_parser(
        "session", help="durable researcher command sessions"
    )
    session_commands = session_parser.add_subparsers(
        dest="session_action", required=True
    )
    session_start = session_commands.add_parser("start")
    session_start.add_argument("engagement_id")
    session_start.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(session_start)
    session_execute = session_commands.add_parser("execute")
    session_execute.add_argument("session_id")
    session_execute.add_argument("command_text")
    session_execute.add_argument("--token-file", required=True, type=Path)
    session_execute.add_argument("--dedup-key")
    _add_data_dir(session_execute)
    session_resume = session_commands.add_parser("resume")
    session_resume.add_argument("session_id")
    session_resume.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(session_resume)
    session_close = session_commands.add_parser("close")
    session_close.add_argument("session_id")
    session_close.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(session_close)

    intervention_parser = subparsers.add_parser(
        "intervention", help="authenticated researcher intervention actions"
    )
    intervention_commands = intervention_parser.add_subparsers(
        dest="intervention_action", required=True
    )
    intervention_list = intervention_commands.add_parser("list")
    intervention_list.add_argument("engagement_id")
    intervention_list.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(intervention_list)
    intervention_revise = intervention_commands.add_parser("revise")
    intervention_revise.add_argument("engagement_id")
    intervention_revise.add_argument("action_id")
    intervention_revise.add_argument("claim")
    intervention_revise.add_argument("--confidence", default="MEDIUM")
    intervention_revise.add_argument("--rationale", required=True)
    intervention_revise.add_argument("--evidence-id", action="append", default=[])
    intervention_revise.add_argument(
        "--claim-scope-file", type=Path,
        help="JSON claim scope; required to resolve a NEEDS_CONTEXT candidate",
    )
    intervention_revise.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(intervention_revise)
    intervention_reject = intervention_commands.add_parser("reject")
    intervention_reject.add_argument("engagement_id")
    intervention_reject.add_argument("action_id")
    intervention_reject.add_argument("--reason", required=True)
    intervention_reject.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(intervention_reject)
    intervention_reopen = intervention_commands.add_parser("reopen")
    intervention_reopen.add_argument("engagement_id")
    intervention_reopen.add_argument("hypothesis_id")
    intervention_reopen.add_argument("--evidence-id", action="append", required=True)
    intervention_reopen.add_argument("--rationale", required=True)
    intervention_reopen.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(intervention_reopen)
    intervention_split = intervention_commands.add_parser("split")
    intervention_split.add_argument("engagement_id")
    intervention_split.add_argument("hypothesis_id")
    intervention_split.add_argument(
        "--child", action="append", required=True,
        help="title::claim pair for each split child",
    )
    intervention_split.add_argument("--evidence-id", action="append", required=True)
    intervention_split.add_argument("--rationale", required=True)
    intervention_split.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(intervention_split)
    intervention_merge = intervention_commands.add_parser("merge")
    intervention_merge.add_argument("engagement_id")
    intervention_merge.add_argument("hypothesis_ids", nargs="+")
    intervention_merge.add_argument("--evidence-id", action="append", required=True)
    intervention_merge.add_argument("--title", required=True)
    intervention_merge.add_argument("--claim", required=True)
    intervention_merge.add_argument("--confidence", default="MEDIUM")
    intervention_merge.add_argument("--rationale", required=True)
    intervention_merge.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(intervention_merge)
    intervention_resolve = intervention_commands.add_parser("resolve-objection")
    intervention_resolve.add_argument("engagement_id")
    intervention_resolve.add_argument("objection_id")
    intervention_resolve.add_argument("--resolution", required=True)
    intervention_resolve.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(intervention_resolve)
    intervention_feedback = intervention_commands.add_parser("feedback")
    intervention_feedback.add_argument("engagement_id")
    intervention_feedback.add_argument("knowledge_id")
    intervention_feedback.add_argument("--decision", required=True)
    intervention_feedback.add_argument("--reason", required=True)
    intervention_feedback.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(intervention_feedback)

    web_parser = subparsers.add_parser(
        "web", help="loopback-only interactive researcher control center"
    )
    web_commands = web_parser.add_subparsers(dest="web_action", required=True)
    web_serve = web_commands.add_parser("serve")
    def _port(value: str) -> int:
        """Reject an unusable port at the argument layer.

        Without this, `--port 70000` reached `socket.bind` and surfaced as an
        OverflowError traceback. A bad port is a typo, so it should read like
        one: argparse reports it with usage, before any state is touched.
        """
        try:
            port = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError(f"port must be an integer: {value!r}")
        if not 1 <= port <= 65535:
            raise argparse.ArgumentTypeError(
                f"port must be between 1 and 65535: {port}"
            )
        return port

    web_demo = web_commands.add_parser(
        "demo",
        help=(
            "serve the console against synthetic demonstration data, signed in, with a "
            "live event stream; for looking at the Dashboard, not for research"
        ),
    )
    web_demo.add_argument("--port", type=_port, default=8899)
    web_demo.add_argument(
        "--fresh", action="store_true", help="re-seed the demo data (slow)"
    )
    web_demo.add_argument(
        "--event-interval",
        type=float,
        default=2.5,
        help="seconds between demonstration events; 0 disables them",
    )
    # Deliberately *not* `_add_data_dir`: that defaults to the production directory, and
    # a demonstration command that seeds fabricated engagements into the researcher's
    # real database is the exact contamination this separation exists to prevent. The
    # default is its own directory; naming another one is allowed, but checked below.
    web_demo.add_argument(
        "--data-dir",
        type=Path,
        default=Path(tempfile.gettempdir()) / "zetsu-demo",
        help="isolated demo directory (default: <tmp>/zetsu-demo)",
    )

    web_serve.add_argument("--port", type=_port, default=8765)
    web_serve.add_argument(
        "--engagement",
        dest="engagement_id",
        default="",
        help=(
            "Engagement to serve; defaults to the first active one. The launch link "
            "opens this Engagement already signed in."
        ),
    )
    _add_data_dir(web_serve)

    console_parser = subparsers.add_parser(
        "console", help="interactive researcher command console"
    )
    console_parser.add_argument("session_id")
    console_parser.add_argument("--token-file", required=True, type=Path)
    _add_data_dir(console_parser)

    args = parser.parse_args(argv)

    if args.command == "demo":
        return _run_demo(args.data_dir)
    if args.command == "full-demo":
        return _run_full_demo(args.data_dir)
    store = Store(args.data_dir / "state.sqlite3")
    # Every command below can raise an expected precondition failure -- an
    # inactive Engagement, a missing Recon run, a disabled adapter. Those are
    # user-facing refusals, not crashes, so they are reported as a JSON error
    # document with a non-zero status rather than a traceback. Handling them
    # here rather than in 38 separate handlers is what makes the behaviour
    # uniform: a command added later inherits it automatically.
    try:
        if args.command == "discover":
            return _run_discover_command(store, args)
        if args.command == "engagement":
            return _run_engagement_command(store, args)
        if args.command == "control":
            return _run_control_command(store, args)
        if args.command == "operations":
            return _run_operations_command(store, args)
        if args.command == "events":
            return _run_events_command(store, args)
        if args.command == "dashboard":
            return _run_dashboard_command(store, args)
        if args.command == "health":
            from research_core.health import authoritative_health_summary

            _print_json(authoritative_health_summary(store, args.data_dir))
            return 0
        if args.command == "approvals":
            return _run_approvals_command(store, args)
        if args.command == "reports":
            return _run_reports_command(store, args)
        if args.command == "triage":
            return _run_triage_command(store, args)
        if args.command == "recovery":
            return _run_recovery_command(store, args)
        if args.command == "search":
            return _run_search_command(store, args)
        if args.command == "relationships":
            return _run_relationships_command(store, args)
        if args.command == "checkpoints":
            return _run_checkpoints_command(store, args)
        if args.command == "assets":
            return _run_assets_command(store, args)
        if args.command == "traffic":
            return _run_traffic_command(store, args)
        if args.command == "coverage":
            return _run_coverage_command(store, args)
        if args.command == "class-coverage":
            return _run_class_coverage_command(store, args)
        if args.command == "capability":
            return _run_capability_command(store, args)
        if args.command == "techniques":
            return _run_techniques_command(store, args)
        if args.command == "knowledge":
            return _run_knowledge_command(store, args)
        if args.command == "evidence":
            return _run_evidence_command(store, args)
        if args.command == "methodology":
            return _run_methodology_command(store, args)
        if args.command == "handoff":
            return _run_handoff_command(store, args)
        if args.command == "campaign":
            return _run_campaign_command(store, args)
        if args.command == "adapters":
            return _run_adapter_command(store, args)
        if args.command == "tools":
            return _run_tools_command(store, args)
        if args.command == "oast":
            return _run_oast_command(store, args)
        if args.command == "identity":
            return _run_identity_command(store, args)
        if args.command == "mailbox":
            return _run_mailbox_command(store, args)
        if args.command == "scheduler":
            return _run_scheduler_command(store, args)
        if args.command == "notifications":
            return _run_notification_command(store, args)
        if args.command == "auth":
            return _run_auth_command(store, args)
        if args.command == "api":
            return _run_api_command(store, args)
        if args.command == "sensitive":
            return _run_sensitive_command(store, args)
        if args.command == "stateful":
            return _run_stateful_command(store, args)
        if args.command == "program-policy":
            return _run_program_policy_command(store, args)
        if args.command == "context":
            return _run_context_command(store, args)
        if args.command == "live":
            return _run_live_command(store, args)
        if args.command == "runtime":
            return _run_runtime_command(store, args, data_dir=args.data_dir)
        if args.command == "opencode":
            return _run_opencode_command(store, args)
        if args.command == "environment":
            return _run_environment_command(store, args)
        if args.command == "panel":
            return _run_panel_command(store, args)
        if args.command == "research":
            if args.research_action in {
                "sources", "register-source", "sanitise", "knowledge", "promote",
                "novelty",
            }:
                return _run_research_command(store, args)
        if args.command == "effect":
            return _run_effect_command(store, args)
        if args.command == "taxonomy":
            return _run_taxonomy_command(store, args)
        if args.command == "coverage-registry":
            return _run_coverage_registry_command(store, args)
        if args.command == "vulnerability-coverage":
            from research_core.vulnerability_coverage import (
                build_universe,
                render_markdown,
            )
            import json as _json
            from pathlib import Path as _Path

            document = build_universe()
            rendered = (
                _json.dumps(document, indent=2, sort_keys=False)
                if args.format == "json"
                else render_markdown(document)
            )
            output = str(getattr(args, "output", "") or "").strip()
            if output:
                target = _Path(output).expanduser()
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(rendered + "\n", encoding="utf-8")
                _print_json(
                    {
                        "written": str(target),
                        "canonical_classes": document["denominator"]["canonical_classes"],
                        "total_entries": document["denominator"]["total_universe_entries"],
                        "operational_entries": len(document["operational_entries"]),
                    }
                )
            else:
                print(rendered)
            return 0
        if args.command == "playbooks":
            return _run_playbooks_command(store, args)
        if args.command == "research":
            return _run_research_command(store, args)
        if args.command == "blindspot":
            return _run_blindspot_command(store, args)
        if args.command == "synthesis":
            return _run_synthesis_command(store, args)
        if args.command == "session":
            return _run_session_command(store, args)
        if args.command == "intervention":
            return _run_intervention_command(store, args)
        if args.command == "console":
            return _run_console_command(store, args)
        if args.command == "web":
            if args.web_action == "demo":
                return _run_web_demo(store, args)
            return _run_web_command(store, args)
    except (ValueError, KeyError, PermissionError, RuntimeError) as exc:
        message = str(exc) or type(exc).__name__
        print(f"error: {message}", file=sys.stderr)
        _print_json({"error": message})
        return 2
    return 2


def _add_data_dir(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path.home() / ".local" / "share" / "zetsu",
        help="local state/evidence directory (default: ~/.local/share/zetsu)",
    )


def _run_discover_command(store: Store, args: argparse.Namespace) -> int:
    """Onboard a program from its published page.

    The researcher supplies a URL. Zetsu reads the page, extracts what the program states
    about its own scope, and builds the Engagement and policy from that. Whatever it could
    not determine is reported rather than guessed: a scope entry has to have appeared on
    the page.
    """
    from research_core.program_discovery import (
        ProgramDiscovery,
        html_to_text,
        static_fetcher,
    )
    from research_core.program_policy import ProgramPolicyIngestor

    url = str(args.url).strip()

    if args.no_browser:
        def fetcher(target: str) -> str:
            return html_to_text(static_fetcher(target))

        fetcher.kind = "static-http"  # type: ignore[attr-defined]
        discovery = ProgramDiscovery(fetcher)
    else:
        try:
            from research_core.adapters import AdapterCallContext, McpBrowserAdapter
            from research_core.environment_discovery import discover_browser_server
            from research_core.mcp_client import McpStdioClient

            # The host's own declaration of its MCP servers, read from its config rather
            # than from a hardcoded path. A machine that declares no browser server gets
            # the plain-HTTP fallback and a note saying so, which is the honest outcome --
            # the alternative is embedding this machine's layout in the product.
            from research_core.model_catalogue import ModelCatalogue

            servers: list[dict[str, object]] = []
            try:
                document = ModelCatalogue(store).opencode_document()
                declared = (document.get("mcp") or {}).get("servers") or {}
                if isinstance(declared, dict):
                    for name, spec in declared.items():
                        if not isinstance(spec, dict):
                            continue
                        command = spec.get("command")
                        if isinstance(command, str):
                            command = [command]
                        if not isinstance(command, list) or not command:
                            continue
                        servers.append(
                            {
                                "name": str(name),
                                "command": [str(item) for item in command],
                                "tools": [],
                            }
                        )
            except Exception:
                servers = []
            candidate = discover_browser_server(servers)
            if candidate is None or not candidate.get("command"):
                raise RuntimeError("no browser server is available on this host")
            command = [str(item) for item in candidate["command"]]

            def fetcher(target: str) -> str:  # type: ignore[misc]
                adapter = McpBrowserAdapter(
                    adapter_id="real-browser-mcp",
                    client_factory=lambda: McpStdioClient(command, timeout=120),
                    server_name=str(candidate.get("server") or "browser"),
                )
                result = adapter.execute(
                    AdapterCallContext(
                        engagement_id="discovery",
                        purpose=f"program onboarding: {url}",
                        authorization_reference="program page",
                    ),
                    operation="page_text",
                    payload={"url": target},
                )
                return str(getattr(result, "data", {}).get("text") or "")

            fetcher.kind = "rendered-browser"  # type: ignore[attr-defined]
            discovery = ProgramDiscovery(fetcher)
        except Exception as exc:  # noqa: BLE001 - fallback is the point
            print(
                f"note: no rendered browser available ({type(exc).__name__}: {exc}); "
                "falling back to plain HTTP, which cannot read a JavaScript page",
                file=sys.stderr,
            )

            def fetcher(target: str) -> str:  # type: ignore[misc]
                return html_to_text(static_fetcher(target))

            fetcher.kind = "static-http"  # type: ignore[attr-defined]
            discovery = ProgramDiscovery(fetcher)

    print(f"reading {url} ...", flush=True)
    program = discovery.discover(url)
    if args.name:
        program.program_name = args.name

    print(json.dumps(program.to_dict(), indent=2))
    if not program.in_scope:
        print(
            "No scope was read. Nothing was created: onboarding does not invent a "
            "target.",
            file=sys.stderr,
        )
        return 3

    # A scope entry is one of three shapes, and each becomes the rule that actually
    # expresses it. Treating them alike failed on the first real program: `*.example.com`
    # is a wildcard rule, not a host, and `from_origin` rejects it.
    rules = []
    skipped_entries: list[str] = []
    for entry in program.in_scope:
        text = str(entry).strip().lower().rstrip("/")
        if not text:
            continue
        if text.startswith("*."):
            try:
                rules.append(ScopeRule.wildcard(text, source_reference=url))
            except ValueError as exc:
                skipped_entries.append(f"{text} ({exc})")
            continue
        host_part, _, path_part = text.partition("/")
        host_part = host_part.split(":", 1)[0]
        if not host_part:
            continue
        if path_part:
            # A path-scoped target authorises that path, not the whole host.
            try:
                rules.append(
                    ScopeRule.from_origin(
                        f"https://{host_part}", path_prefix=f"/{path_part}",
                        source_reference=url,
                    )
                )
            except ValueError as exc:
                skipped_entries.append(f"{text} ({exc})")
            continue
        try:
            rules.append(ScopeRule.from_origin(f"https://{host_part}", source_reference=url))
        except ValueError as exc:
            skipped_entries.append(f"{text} ({exc})")

    if not rules:
        print(
            "No scope entry could be expressed as a rule; nothing was created.",
            file=sys.stderr,
        )
        for item in skipped_entries:
            print(f"  skipped: {item}", file=sys.stderr)
        return 3

    engagement = store.create_engagement(
        program.program_name or "Discovered program", rules
    )
    engagement_id = engagement.engagement_id
    print(f"\nengagement created: {engagement_id}")

    ingestor = ProgramPolicyIngestor(store)
    policy = ingestor.ingest(
        engagement_id=engagement_id,
        program_name=program.program_name or "Discovered program",
        source_reference=url,
        text=program.policy_text(),
    )
    print(f"policy drafted: {policy['policy_id']}")

    if program.out_of_scope:
        print(f"out-of-scope entries recorded: {len(program.out_of_scope)}")
    if program.unclassified:
        print(f"unclassified hostnames (not placed in scope): {len(program.unclassified)}")

    if args.activate:
        resolves = {}
        if args.resolve:
            # The ingestor cannot express "host in scope, one path excluded", so the
            # researcher states how that is honoured. Recorded with the policy, not
            # assumed.
            resolves["__contradictions__"] = str(args.resolve)
        # Review before activation. The earlier order activated first, so a policy the
        # ingestor refused left an ACTIVE engagement whose policy was still a draft --
        # an engagement that looks ready and is not.
        try:
            ingestor.review(
                policy["policy_id"],
                reviewer="researcher",
                role="RESEARCHER",
                rationale=f"read from {url}",
                resolve_ambiguities=resolves or None,
            )
        except Exception as exc:
            print(
                f"policy review refused: {exc}\n"
                "Nothing was activated. Re-run with --resolve \"<how you resolve it>\" "
                "once you have decided.",
                file=sys.stderr,
            )
            return 4
        # The confirmation must be exactly `ACTIVATE <id>`; a suffix breaks the match and
        # reads as "activation refused" rather than "you typed it wrong".
        store.activate_engagement(engagement_id, f"ACTIVATE {engagement_id}")
        print(f"engagement activated: {engagement_id}")
    else:
        print("not activated; pass --activate when you have reviewed the scope")
    return 0


def _run_engagement_command(store: Store, args: argparse.Namespace) -> int:
    action = args.engagement_action
    if action == "create":
        # Ambiguity is enforced here, at the human entry point, rather than in
        # ScopeRule.from_origin, which must keep accepting the spellings the
        # reviewed API path already relies on.
        reasons = scope_ambiguities(args.scope_origin)
        if reasons:
            message = (
                "Ambiguous scope origin: scope rules take only scheme, host, "
                "and an optional port, and must not include a path, query, or "
                "fragment. " + "; ".join(reasons)
            )
            # Match the existing user-error convention (a JSON error document
            # and a non-zero status) while also naming the reason on stderr so
            # an interactive caller does not need to parse stdout.
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        rule = ScopeRule.from_origin(
            args.scope_origin,
            path_prefix=args.path_prefix,
            source_reference=args.source_reference,
        )
        engagement = store.create_engagement(args.name, [rule])
    elif action == "list":
        _print_json(
            [
                {
                    "engagement_id": item.engagement_id,
                    "name": item.name,
                    "state": item.state.value,
                    "policy_version": item.policy_version,
                    "policy_approved": item.policy_approved,
                }
                for item in store.list_engagements()
            ]
        )
        return 0
    elif action == "show":
        engagement = store.get_engagement(args.engagement_id)
        if engagement is None:
            _print_json({"error": "engagement not found"})
            return 1
        _print_json(
            {
                "engagement_id": engagement.engagement_id,
                "name": engagement.name,
                "state": engagement.state.value,
                "policy_version": engagement.policy_version,
                "policy_approved": engagement.policy_approved,
                "scope_rules": [
                    {
                        "rule_id": rule.rule_id,
                        "scheme": rule.scheme,
                        "host": rule.host,
                        "port": rule.port,
                        "path_prefix": rule.path_prefix,
                        "source_reference": rule.source_reference,
                    }
                    for rule in store.get_scope_rules(args.engagement_id)
                ],
            }
        )
        return 0
    elif action == "activate":
        engagement = store.activate_engagement(args.engagement_id, args.confirm)
    elif action == "pause":
        engagement = store.pause_engagement(args.engagement_id, reason=args.reason)
    elif action == "await-researcher":
        engagement = store.await_researcher(
            args.engagement_id,
            reason=args.reason,
            stop_basis="RESEARCHER_REQUEST",
        )
    elif action == "resume":
        engagement = store.resume_engagement(args.engagement_id, reason=args.reason)
    elif action == "complete":
        engagement = store.complete_engagement(args.engagement_id, reason=args.reason)
    else:
        return 2

    _print_json(
        {
            "engagement_id": engagement.engagement_id,
            "name": engagement.name,
            "state": engagement.state.value,
            "policy_version": engagement.policy_version,
            "policy_approved": engagement.policy_approved,
        }
    )
    return 0


def _run_control_command(store: Store, args: argparse.Namespace) -> int:
    if args.control_action == "status":
        _print_json(
            {
                "kill_switch_active": store.is_global_kill_switch_active(),
                "reason": store.global_kill_switch_reason(),
            }
        )
        return 0

    enabled = args.control_action == "enable-kill-switch"
    store.set_global_kill_switch(
        enabled,
        reason=args.reason,
        confirmation=getattr(args, "confirm", None),
    )
    _print_json(
        {
            "kill_switch_active": store.is_global_kill_switch_active(),
            "reason": store.global_kill_switch_reason(),
        }
    )
    return 0


def _run_operations_command(store: Store, args: argparse.Namespace) -> int:
    if args.operations_action == "list":
        rows = store.list_execution_operations(args.engagement_id)
        _print_json(
            [
                _public_operation_fields(row)
                for row in rows
            ]
        )
        return 0

    operation = store.get_execution_operation(args.operation_id)
    if operation is None:
        _print_json({"error": "operation not found"})
        return 1
    _print_json(
        {
            "operation": _public_operation_fields(operation),
            "history": [
                {
                    "sequence": event["sequence"],
                    "from_status": event["from_status"],
                    "to_status": event["to_status"],
                    "evidence_id": event["evidence_id"],
                    "details": json.loads(str(event["details_json"])),
                    "occurred_at": event["occurred_at"],
                }
                for event in store.get_execution_events(args.operation_id)
            ],
        }
    )
    return 0


def _run_events_command(store: Store, args: argparse.Namespace) -> int:
    if store.get_engagement(args.engagement_id) is None:
        _print_json({"error": "engagement not found"})
        return 1
    events = store.list_events(args.engagement_id)
    _print_json(
        [
            {
                "event_id": event["event_id"],
                "event_type": event["event_type"],
                "occurred_at": event["occurred_at"],
                "details": json.loads(str(event["details_json"])),
            }
            for event in events
        ]
    )
    return 0


def _run_dashboard_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    dashboard = system["dashboard"]
    if args.dashboard_action == "export":
        output = dashboard.export_html(args.engagement_id, args.output)
        _print_json({"exported": str(output), "mock_only": True})
        return 0
    _print_json(dashboard.summary(args.engagement_id))
    return 0


def _run_approvals_command(store: Store, args: argparse.Namespace) -> int:
    if args.approvals_action == "list":
        system = build_mock_system(store, args.data_dir)
        _print_json(system["dashboard"].pending_approvals(args.engagement_id))
        return 0
    approval = store.decide_approval(
        args.approval_id,
        approved=args.approvals_action == "approve",
        approver=args.approver,
    )
    _print_json(
        {
            "approval_id": approval["approval_id"],
            "state": approval["state"],
            "operation_fingerprint": approval["operation_fingerprint"],
            "decided_by": approval.get("decided_by"),
        }
    )
    return 0


def _run_traffic_command(store: Store, args: argparse.Namespace) -> int:
    if args.traffic_action == "analyze":
        system = build_mock_system(store, args.data_dir)
        report = system["traffic_analysis"].analyze(args.engagement_id)
        _print_json(report)
        return 0
    if args.traffic_action != "replay":
        return 2
    from research_core.live_stack import LiveStackRefused
    from research_core.live_transport import LiveTransportDisabled
    from research_core.traffic_replay import replay_traffic_event

    try:
        headers = _parse_live_request_headers(
            getattr(args, "header", []), str(getattr(args, "header_file", "") or "")
        )
    except (OSError, ValueError, PermissionError) as exc:
        _print_json({"error": "invalid request headers", "detail": type(exc).__name__})
        return 2
    body_text = str(getattr(args, "body", "") or "")
    body_file = str(getattr(args, "body_file", "") or "")
    if body_text and body_file:
        _print_json({"error": "conflicting body options"})
        return 2
    try:
        if body_file:
            body = Path(body_file).expanduser().read_bytes()
        elif body_text:
            body = body_text.encode("utf-8")
        else:
            body = b""
    except OSError as exc:
        _print_json({"error": "body file unreadable", "detail": _safe_error(exc)})
        return 2
    system = build_mock_system(store, args.data_dir)
    try:
        payload = replay_traffic_event(
            store=store,
            evidence_store=system["evidence"],
            engagement_id=str(args.engagement_id),
            event_id=str(args.event_id),
            purpose=str(args.purpose),
            method=str(getattr(args, "method", "") or ""),
            url=str(getattr(args, "url", "") or ""),
            headers=headers,
            body=body,
            rollback_plan=str(getattr(args, "rollback_plan", "") or ""),
            approval_id=str(getattr(args, "approval_id", "") or ""),
            allow_hosts=tuple(getattr(args, "allow_host", []) or []),
            local_lab=bool(getattr(args, "local_lab", False)),
        )
    except LiveTransportDisabled as exc:
        print(f"error: live transport disabled ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "live transport disabled"})
        return 2
    except LiveStackRefused as exc:
        print(f"error: live stack refused ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "live stack refused"})
        return 2
    except (ValueError, KeyError, PermissionError) as exc:
        print(f"error: traffic replay refused ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "traffic replay refused", "status": "REFUSED"})
        return 2
    _print_json(payload)
    live_result = payload.get("live_result") if isinstance(payload.get("live_result"), dict) else {}
    if str(live_result.get("status")) in {"COMPLETED", "AWAITING_APPROVAL"}:
        return 0
    return 2


def _render_report_html(report: dict[str, object], triage: dict[str, object] | None) -> str:
    from research_core.report_formats import render_report_html

    return render_report_html(report, triage)


def _run_reports_command(store: Store, args: argparse.Namespace) -> int:
    if args.reports_action == "export":
        from research_core.report_formats import export_report

        report = store.get_report(args.report_id)
        if report is None:
            _print_json({"error": "Report does not exist"})
            return 2
        finding = store.get_finding(str(report.get("finding_id") or "")) or {}
        triage = store.get_finding_triage(str(report.get("finding_id") or ""))
        rendered = export_report(report, finding, triage, args.format)
        content = rendered.content
        if args.output is not None:
            target = Path(args.output).expanduser()
            try:
                target.write_text(content, encoding="utf-8")
            except OSError as exc:
                raise ValueError(
                    f"report export could not be written: {type(exc).__name__}"
                ) from exc
            _print_json(
                {
                    "report_id": report["report_id"],
                    "format": rendered.format,
                    "media_type": rendered.media_type,
                    "exported": str(target),
                    "bytes": len(content.encode("utf-8")),
                }
            )
            return 0
        sys.stdout.write(content)
        if content and not content.endswith("\n"):
            sys.stdout.write("\n")
        return 0
    if args.reports_action == "profiles":
        from research_core.report_profiles import PROFILES

        _print_json(
            [
                {
                    "name": profile.name,
                    "required_sections": list(profile.required_sections),
                    "title_prefix": profile.title_prefix,
                }
                for profile in PROFILES.values()
            ]
        )
        return 0
    if args.reports_action == "show":
        report = store.get_report(args.report_id)
        if report is None:
            _print_json({"error": "Report does not exist"})
            return 2
        _print_json(
            {
                "report_id": report["report_id"],
                "title": report["title"],
                "lifecycle": report["lifecycle"],
                "profile": report.get("profile", "default"),
                "revision_count": len(
                    store.list_report_revisions(str(report["report_id"]))
                ),
                "body_markdown": report["body_markdown"],
            }
        )
        return 0
    if args.reports_action == "revisions":
        _print_json(store.list_report_revisions(args.report_id))
        return 0
    _print_json(
        [
            {
                "report_id": report["report_id"],
                "finding_id": report["finding_id"],
                "lifecycle": report["lifecycle"],
                "title": report["title"],
                "revision_count": len(
                    store.list_report_revisions(str(report["report_id"]))
                ),
            }
            for report in store.list_reports(args.engagement_id)
        ]
    )
    return 0


def _run_triage_command(store: Store, args: argparse.Namespace) -> int:
    if args.triage_action == "set":
        record = store.set_finding_triage(
            args.finding_id,
            cvss_vector=args.vector,
            assessed_by=args.assessor,
            rationale=str(args.rationale or ""),
        )
        _print_json(record)
        return 0
    if args.triage_action == "get":
        record = store.get_finding_triage(args.finding_id)
        if record is None:
            _print_json({"error": "Finding has no triage assessment"})
            return 2
        _print_json(record)
        return 0
    _print_json(store.list_finding_triages(args.engagement_id))
    return 0


def _run_recovery_command(store: Store, args: argparse.Namespace) -> int:
    recovery = RecoveryService(store)
    report = recovery.recover_started_operations(args.engagement_id)
    _print_json({"scanned": report.scanned, "marked": list(report.marked)})
    return 0


def _run_search_command(store: Store, args: argparse.Namespace) -> int:
    _print_json(store.search_research(args.engagement_id, args.query))
    return 0


def _run_relationships_command(store: Store, args: argparse.Namespace) -> int:
    _print_json(
        store.list_relationships(
            args.engagement_id,
            entity_id=args.entity_id,
        )
    )
    return 0


def _run_checkpoints_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.checkpoint import CheckpointService

    service = CheckpointService(store)
    if args.checkpoints_action == "create":
        checkpoint = service.create(args.engagement_id)
        _print_json(
            {
                "checkpoint_id": checkpoint.checkpoint_id,
                "engagement_id": checkpoint.engagement_id,
                "created_at": checkpoint.created_at,
            }
        )
        return 0
    if args.checkpoints_action == "list":
        _print_json(
            [
                {
                    "checkpoint_id": item["checkpoint_id"],
                    "created_at": item["created_at"],
                }
                for item in store.list_checkpoints(args.engagement_id)
            ]
        )
        return 0
    # `inspect` verifies the checkpoint signature, so a tampered or downgraded
    # checkpoint raises here. Reporting that as a JSON error document with a
    # non-zero status (the convention used elsewhere in this CLI) keeps the
    # refusal legible; letting the exception escape printed a traceback and
    # exited 1, which is easy to mistake for an internal fault.
    try:
        inspected = service.inspect(args.checkpoint_id)
    except (ValueError, KeyError) as exc:
        message = str(exc) or type(exc).__name__
        print(f"error: {message}", file=sys.stderr)
        _print_json({"error": message})
        return 2
    _print_json(inspected)
    return 0


def _run_assets_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.prioritization import AssetPrioritizer

    _print_json(AssetPrioritizer(store).rank(args.engagement_id))
    return 0


def _run_capability_command(store: Store, args: argparse.Namespace) -> int:
    """Report the honest per-subclass capability matrix.

    This intentionally does not compute a completion percentage. A class is
    reported by the weakest accurate label, and a playbook gap is shown rather
    than hidden.
    """
    from research_core.capability_matrix import CapabilityMatrixService
    from research_core.factory import build_mock_system

    system = build_mock_system(store, args.data_dir)
    matrix = CapabilityMatrixService(
        store, playbooks=system["playbooks"]
    ).build()
    if args.family is not None:
        family = args.family.upper()
        matrix = {
            **matrix,
            "families": {
                key: value
                for key, value in matrix["families"].items()
                if key == family
            },
        }
    _print_json(matrix)
    return 0


def _run_techniques_command(store: Store, args: argparse.Namespace) -> int:
    """Inspect authored technique knowledge without implying execution authority.

    Cards and discovery candidates are knowledge artifacts derived from stored
    Playbooks and observed Feature evidence. They are not findings, and nothing
    here contacts a network or runs a runtime.
    """
    from dataclasses import asdict

    from research_core.factory import build_mock_system
    from research_core.technique_knowledge import TechniqueKnowledgeService

    system = build_mock_system(store, args.data_dir)
    service = TechniqueKnowledgeService(system["store"], system["playbooks"])

    if args.techniques_action == "list":
        if args.approved_only:
            cards = service.cards(
                statuses=("APPROVED",), include_untrusted=False
            )
        else:
            cards = service.cards()
        if args.class_id is not None:
            cards = [card for card in cards if card.class_id == args.class_id]
        if args.surface_id is not None:
            cards = [card for card in cards if card.surface_id == args.surface_id]
        diagnostics = service.diagnostics()
        _print_json(
            {
                "count": len(cards),
                "techniques": [card.as_dict() for card in cards],
                "diagnostics": diagnostics,
            }
        )
        if diagnostics["registry_ok"] is False:
            # A failed registry read also yields zero cards, so exiting 0 would
            # make a broken registry indistinguishable from an empty library.
            return 2
        return 0

    if args.techniques_action == "coverage":
        _print_json(service.coverage())
        return 0

    from research_core.technique_discovery import (
        discover_techniques,
        observe_feature,
    )

    feature = store.get_feature(args.feature_id)
    if feature is None:
        raise ValueError(f"Feature does not exist: {args.feature_id}")
    if str(feature["engagement_id"]) != args.engagement_id:
        raise ValueError(
            "Feature does not belong to Engagement "
            f"{args.engagement_id}: {args.feature_id}"
        )
    raw_evidence = system["evidence"].read_verified(str(feature["evidence_id"]))
    evidence = json.loads(raw_evidence)
    endpoints = evidence.get("endpoints")
    if not isinstance(endpoints, list):
        endpoints = []
    application = store.get_application(str(feature["application_id"]))
    technology = ""
    if application is not None and application.get("technology") is not None:
        technology = str(application["technology"])

    observed = observe_feature(
        feature_name=str(feature["name"]),
        endpoint_facts=endpoints,
        application_technology=technology,
    )
    result = discover_techniques(observed=observed, cards=service.cards())
    _print_json(
        {
            "feature_name": result.feature_name,
            "observed": asdict(observed),
            "summary": result.summary,
            "candidates": [asdict(candidate) for candidate in result.candidates],
            "class_coverage": list(result.class_coverage),
            "gaps": list(result.gaps),
        }
    )
    return 0


def _run_coverage_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.coverage import CoverageService

    _print_json(CoverageService(store).report(args.engagement_id))
    return 0


def _run_class_coverage_command(store: Store, args: argparse.Namespace) -> int:
    """Drive every representable vulnerability subclass through its real runtime.

    This is the command-path proof for subclass-level coverage: each class gets a
    precise claim, a Test Plan, an Attempt, execution, Evidence, independent
    verification, a conclusion, and a coverage update. Idempotent: a re-run
    reports the existing outcome instead of re-executing.
    """
    from research_core.factory import build_mock_system

    system = build_mock_system(store, args.data_dir)
    try:
        result = system["class_coverage"].run(
            args.engagement_id, class_keys=args.class_keys
        )
    except PermissionError as exc:
        # Fail closed with a readable denial instead of a traceback. No sweep was
        # attempted, so this must not be reported as a coverage result.
        _print_json(
            {
                "status": "DENIED",
                "reason": str(exc),
                "classes_not_completed": [],
                "sweep_executed": False,
            }
        )
        return 1
    _print_json(result)
    return 0 if result["classes_not_completed"] == 0 else 1


def _run_web_demo(store: Store, args: argparse.Namespace) -> int:
    """Serve the console against synthetic demonstration data, signed in, live.

    This is a *demonstration* path, and it says so in three places: the engagement name,
    every event payload, and the banner it prints. It exists so the Dashboard can be
    inspected against a system that is visibly working, which is not something an empty
    engagement or a unit test can show.

    It is not a research path. Nothing here contacts a network, and the data is a
    deterministic fixture.
    """
    import shutil

    from research_core.demo_fixture import describe, live_writer, seed
    from research_core.web_ui import WebControlCenter

    root = args.data_dir
    production = Path.home() / ".local" / "share" / "zetsu"
    try:
        same = root.resolve() == production.resolve()
    except OSError:
        same = False
    if same:
        # Accepting this would write synthetic engagements, findings and reports into
        # the researcher's real database, where they would be indistinguishable from
        # research after the fact. Refused rather than warned: a warning on a destructive
        # command is a command that runs anyway.
        print(
            "error: refusing to seed demonstration data into the production data "
            f"directory ({production}). Pass a different --data-dir.",
            file=sys.stderr,
        )
        return 2
    if args.fresh and root.exists():
        shutil.rmtree(root)
    if not (root / "state.sqlite3").is_file():
        result = seed(root)
        store = result["store"]
        engagement_id = str(result["engagement_id"])
        system = result["system"]
    else:
        engagement_id = ""
        for item in store.list_engagements():
            if item.state.value in {"ACTIVE", "AWAITING_RESEARCHER", "PAUSED"}:
                engagement_id = item.engagement_id
                break
        if not engagement_id:
            print(
                "error: the demo data directory has no active engagement; re-run with "
                "--fresh",
                file=sys.stderr,
            )
            return 2
        system = build_mock_system(store, root)

    if args.event_interval > 0:
        live_writer(store, engagement_id, interval=float(args.event_interval))

    token = system["identity_authority"].issue(
        principal_id="researcher", role="APPROVER", engagement_id=None
    )
    session = system["researcher_sessions"].start(engagement_id, token=token)
    system["dashboard"].session_binder.bind_launch_session(engagement_id)

    center = WebControlCenter(system, store)
    server = center.create_server(port=args.port)
    host, port = server.server_address
    link = center.launch_url(
        session_id=str(session["session_id"]),
        token=token,
        host=host,
        port=port,
        ttl_seconds=12 * 60 * 60,
    )
    try:
        link_file = root / "console-link.txt"
        link_file.write_text(link + chr(10), encoding="utf-8")
        link_file.chmod(0o600)
    except OSError:
        pass

    print()
    print("=" * 74)
    print("  ZETSU DASHBOARD - DEMONSTRATION DATA")
    print("=" * 74)
    print("  Synthetic fixtures only. No real target, no authorization, no network.")
    print()
    print(f"  Open:  {link}")
    print()
    print("  Already signed in. Single-use link; re-run for a fresh one.")
    print(f"  At a glance: {describe(store, engagement_id)}")
    print("=" * 74)
    print(
        f"  A demonstration event is recorded every {args.event_interval:g}s so the "
        "live indicator has something to show."
    )
    print("  Ctrl-C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped", flush=True)
    finally:
        server.server_close()
    return 0


def _run_web_command(store: Store, args: argparse.Namespace) -> int:
    """Serve the console and hand the researcher a link straight into it.

    Zetsu starts this itself, so it already knows the engagement and the researcher it
    is running for. Printing a link that is already signed in is the difference between
    "here is your dashboard" and "here is a form; go and find a token". The link is a
    bounded-use capability, not a standing credential: it expires, it works a few times, and it
    is exchanged for a SameSite=Strict cookie on first load.
    """
    import time as _time

    from research_core.web_ui import WebControlCenter

    system = build_mock_system(store, args.data_dir)
    engagement_id = str(getattr(args, "engagement_id", "") or "").strip()
    if not engagement_id:
        active = [
            item for item in store.list_engagements()
            if item.state.value in {"ACTIVE", "AWAITING_RESEARCHER", "PAUSED"}
        ]
        if active:
            engagement_id = active[0].engagement_id
    if not engagement_id:
        print(
            "error: no Engagement to serve. Create or activate one first, or pass "
            "--engagement.",
            file=sys.stderr,
        )
        return 2

    token = system["identity_authority"].issue(
        principal_id="researcher", role="APPROVER", engagement_id=None
    )
    session = system["researcher_sessions"].start(engagement_id, token=token)
    system["dashboard"].session_binder.bind_launch_session(engagement_id)

    center = WebControlCenter(system, store)
    server = center.create_server(port=args.port)
    host, port = server.server_address
    link = center.launch_url(
        session_id=str(session["session_id"]), token=token, host=host, port=port
    )
    # The link is also written next to the database, owner-only, so a host that started
    # this console on the researcher's behalf (an agent under OpenCode, an editor task)
    # can read it and present it without either side inventing a protocol. The file is
    # not a credential store: it holds one short-lived link and is rewritten on every
    # start.
    link_path = args.data_dir / "console-link.txt"
    try:
        link_path.write_text(link + chr(10), encoding="utf-8")
        link_path.chmod(0o600)
    except OSError:
        # A read-only data directory must not stop the console from starting; the
        # link is still printed.
        pass

    print("Zetsu research console")
    print(f"  Engagement: {engagement_id}")
    print()
    print(f"  Open:  {link}")
    print()
    print("  The link signs you in directly; it works a bounded number of times and")
    print("  expires in 15 minutes. Re-run this command for a fresh one. Loopback only -- no")
    print("  external listener is opened. Ctrl-C to stop.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _run_console_command(store: Store, args: argparse.Namespace) -> int:
    import sys

    from research_core.console import ResearcherConsole

    system = build_mock_system(store, args.data_dir)
    token = args.token_file.read_text(encoding="utf-8").strip()
    return ResearcherConsole(
        system["researcher_sessions"],
        args.session_id,
        token,
        intervention=system["intervention"],
        approval_center=system["approval_center"],
        evidence_hypothesis=system["evidence_hypothesis"],
    ).run(sys.stdin, sys.stdout)


def _run_intervention_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    service = system["intervention"]
    token = args.token_file.read_text(encoding="utf-8").strip()
    action = args.intervention_action
    if action == "list":
        # Snapshot listing is read-only but still requires a valid identity.
        service._authorize(token, args.engagement_id)
        _print_json(service.snapshot(args.engagement_id))
        return 0
    if action == "revise":
        _print_json(
            service.revise_from_action(
                args.engagement_id,
                args.action_id,
                token=token,
                claim=args.claim,
                confidence=args.confidence,
                rationale=args.rationale,
                evidence_ids=args.evidence_id or None,
                claim_scope=(
                    json.loads(args.claim_scope_file.read_text(encoding="utf-8"))
                    if args.claim_scope_file is not None
                    else None
                ),
            )
        )
        return 0
    if action == "reject":
        _print_json(
            service.reject_action(
                args.engagement_id,
                args.action_id,
                token=token,
                reason=args.reason,
            )
        )
        return 0
    if action == "reopen":
        _print_json(
            service.reopen_hypothesis(
                args.engagement_id,
                args.hypothesis_id,
                token=token,
                new_evidence_ids=args.evidence_id,
                rationale=args.rationale,
            )
        )
        return 0
    if action == "split":
        children = []
        for child in args.child:
            if "::" not in child:
                raise ValueError("Split children must use title::claim")
            title, claim = child.split("::", 1)
            children.append({"title": title.strip(), "claim": claim.strip()})
        _print_json(
            system["evidence_hypothesis"].apply_split(
                args.hypothesis_id,
                token=token,
                evidence_ids=args.evidence_id,
                children=children,
                rationale=args.rationale,
            )
        )
        return 0
    if action == "merge":
        _print_json(
            system["evidence_hypothesis"].apply_merge(
                args.hypothesis_ids,
                token=token,
                evidence_ids=args.evidence_id,
                title=args.title,
                claim=args.claim,
                confidence=args.confidence,
                rationale=args.rationale,
            )
        )
        return 0
    if action == "resolve-objection":
        _print_json(
            service.resolve_objection(
                args.engagement_id,
                args.objection_id,
                token=token,
                resolution=args.resolution,
            )
        )
        return 0
    _print_json(
        service.record_learning_feedback(
            args.engagement_id,
            token=token,
            knowledge_id=args.knowledge_id,
            decision=args.decision,
            reason=args.reason,
        )
    )
    return 0


def _run_session_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    sessions = system["researcher_sessions"]
    token = args.token_file.read_text(encoding="utf-8").strip()
    if args.session_action == "start":
        _print_json(sessions.start(args.engagement_id, token=token))
        return 0
    if args.session_action == "execute":
        _print_json(
            sessions.execute(
                args.session_id,
                token=token,
                command=args.command_text,
                dedup_key=args.dedup_key,
            )
        )
        return 0
    if args.session_action == "resume":
        _print_json(sessions.resume(args.session_id, token=token))
        return 0
    _print_json(sessions.close(args.session_id, token=token))
    return 0


def _run_evidence_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    viewer = system["evidence_viewer"]
    if args.evidence_action == "export":
        _print_json(
            viewer.export_redacted(
                principal_id=args.principal,
                engagement_id=args.engagement_id,
                output_path=args.output,
            )
        )
        return 0
    record = store.get_evidence(args.evidence_id)
    if record is None or record["engagement_id"] != args.engagement_id:
        _print_json({"error": "Evidence does not belong to this Engagement"})
        return 2
    _print_json(
        viewer.view(
            principal_id=args.principal,
            evidence_id=args.evidence_id,
            purpose=args.purpose,
            offset=args.offset,
            max_bytes=args.max_bytes,
        )
    )
    return 0


def _run_blindspot_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    if args.blindspot_action == "review":
        _print_json(system["blind_spot_agent"].review(args.engagement_id))
        return 0
    from research_core.research_synthesis import BlindSpotResearchService

    _print_json(
        BlindSpotResearchService(store).propose_hypotheses(args.engagement_id)
    )
    return 0


def _run_synthesis_command(store: Store, args: argparse.Namespace) -> int:
    if args.synthesis_action == "run":
        system = build_mock_system(store, args.data_dir)
        _print_json(system["synthesis"].synthesize(args.engagement_id))
        return 0
    _print_json(
        [
            {
                "report_id": item["report_id"],
                "created_at": item["created_at"],
                "report": json.loads(str(item["report_json"])),
            }
            for item in store.list_synthesis_reports(args.engagement_id)
        ]
    )
    return 0


def _run_taxonomy_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    if args.taxonomy_action == "list":
        _print_json(system["taxonomy"].list_entries(dimension=args.dimension))
        return 0
    if args.taxonomy_action == "resolve":
        _print_json(system["taxonomy"].resolve_entry(args.entry_id))
        return 0
    if args.taxonomy_action == "classify":
        # Routed through the governance wrapper so a retired entry cannot
        # receive a new classification from the command line either.
        from research_core.taxonomy_intelligence import (
            TaxonomyGovernanceError,
            classify_with_governance,
        )

        try:
            _print_json(
                classify_with_governance(
                    store,
                    args.engagement_id,
                    entity_type=args.entity_type,
                    entity_id=args.entity_id,
                    entry_ids=args.entry_ids,
                    provenance="cli-taxonomy-classification",
                )
            )
        except TaxonomyGovernanceError as exc:
            message = str(exc)
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        return 0
    from research_core.taxonomy_intelligence import (
        TaxonomyGovernanceError,
        TaxonomyIntelligence,
    )

    intelligence = TaxonomyIntelligence(store)
    if args.taxonomy_action == "gaps":
        _print_json(intelligence.detect_gaps())
        return 0
    if args.taxonomy_action == "proposals":
        _print_json(intelligence.list_proposals(status=args.status))
        return 0
    if args.taxonomy_action == "propose":
        # Draft from every signal that is actionable, so an operator sees the
        # full set rather than having to map signals to proposals by hand.
        drafted = []
        for signal in intelligence.detect_gaps():
            proposal = intelligence.draft_from_signal(
                signal, engagement_id=args.engagement_id
            )
            if proposal is not None:
                drafted.append(proposal)
        _print_json(drafted)
        return 0
    if args.taxonomy_action == "decide":
        if args.approve == args.reject:
            message = "specify exactly one of --approve or --reject"
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        try:
            decided = intelligence.decide(
                args.proposal_id,
                approved=args.approve,
                approver=args.approver,
                role=args.role,
                rationale=args.rationale,
            )
        except TaxonomyGovernanceError as exc:
            message = str(exc)
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        _print_json(decided)
        return 0
    try:
        applied = intelligence.apply(
            args.proposal_id, role=args.role, actor=args.actor
        )
    except TaxonomyGovernanceError as exc:
        message = str(exc)
        print(f"error: {message}", file=sys.stderr)
        _print_json({"error": message})
        return 2
    _print_json(applied)
    return 0


def _run_program_policy_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.program_policy import (
        PolicyIngestionRefused,
        ProgramPolicyIngestor,
    )

    ingestor = ProgramPolicyIngestor(store)
    action = args.policy_action
    if action == "ingest":
        try:
            text = Path(args.file).read_text(encoding="utf-8")
        except OSError as exc:
            message = f"could not read the policy file: {exc}"
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        try:
            _print_json(
                ingestor.ingest(
                    engagement_id=args.engagement_id,
                    program_name=args.name,
                    source_reference=args.source,
                    text=text,
                )
            )
        except (ValueError, PolicyIngestionRefused) as exc:
            message = str(exc)
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        return 0
    if action == "show":
        policy = ingestor.get(args.policy_id)
        if policy is None:
            _print_json({"error": "Program policy does not exist"})
            return 2
        _print_json(policy)
        return 0
    if action == "check":
        permitted, reason = ingestor.permits(
            args.engagement_id, host=args.host, method=args.method, path=args.path
        )
        _print_json(
            {"permitted": permitted, "reason": reason,
             "host": args.host, "method": args.method.upper(), "path": args.path}
        )
        return 0 if permitted else 2
    if action == "reject":
        try:
            _print_json(
                ingestor.reject(
                    args.policy_id,
                    reviewer=args.reviewer,
                    rationale=args.rationale,
                )
            )
        except (KeyError, PolicyIngestionRefused) as exc:
            message = str(exc)
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        return 0
    resolved: dict[str, str] = {}
    for item in args.resolve:
        key, _, decision = item.partition("=")
        if not key or not decision:
            message = f"--resolve expects '<ambiguity>=<decision>', got {item!r}"
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        resolved[key] = decision
    try:
        _print_json(
            ingestor.review(
                args.policy_id,
                reviewer=args.reviewer,
                role=args.role,
                rationale=args.rationale,
                resolve_ambiguities=resolved,
            )
        )
    except (KeyError, PolicyIngestionRefused) as exc:
        message = str(exc)
        print(f"error: {message}", file=sys.stderr)
        _print_json({"error": message})
        return 2
    return 0


def _run_runtime_command(store, args, *, data_dir) -> int:
    """Perform Dashboard commands against this process's runtime.

    This is the other half of the Dashboard's command channel. The Dashboard writes a
    request; this claims it, performs it through the same services the CLI uses, and
    records the outcome. Nothing here is Dashboard-specific: a command cannot do
    anything a CLI invocation could not.
    """
    import os
    import time as _time

    from research_core.factory import build_mock_system
    from research_core.runtime_commands import RuntimeCommandRunner

    engagement_id = str(args.engagement_id)
    engagement = store.get_engagement(engagement_id)
    if engagement is None:
        print(f"error: no such Engagement {engagement_id!r}", file=sys.stderr)
        return 2
    claimed_by = str(getattr(args, "claimed_by", "") or "").strip() or (
        f"{os.uname().nodename}:{os.getpid()}"
    )
    system = build_mock_system(store, Path(data_dir))
    runner = RuntimeCommandRunner(store, system, claimed_by=claimed_by)

    def drain_once() -> int:
        outcomes = runner.drain(engagement_id, limit=int(getattr(args, "limit", 20)))
        for outcome in outcomes:
            # One object per line rather than pretty-printed: this output is consumed
            # by an operator watching a stream or by `jq`, and a multi-line record per
            # outcome breaks both.
            print(json.dumps(outcome.to_dict(), sort_keys=True), flush=True)
        return len(outcomes)

    if args.runtime_action == "drain":
        performed = drain_once()
        if performed == 0:
            _print_json({"performed": 0, "note": "no pending commands"})
        return 0

    interval = max(0.2, float(getattr(args, "interval", 2.0)))
    print(
        f"watching Dashboard commands for {engagement_id} as {claimed_by} "
        f"(every {interval:g}s; Ctrl-C to stop)",
        file=sys.stderr,
    )
    try:
        while True:
            drain_once()
            _time.sleep(interval)
    except KeyboardInterrupt:
        print("stopped", file=sys.stderr)
        return 0


def _build_browser_adapter(store: Store) -> object:
    """Build the host's browser adapter from the host's own MCP declaration."""
    from research_core.adapters import McpBrowserAdapter
    from research_core.environment_discovery import discover_browser_server
    from research_core.mcp_client import McpStdioClient
    from research_core.model_catalogue import ModelCatalogue

    document = ModelCatalogue(store).opencode_document()
    declared = (document.get("mcp") or {}).get("servers") or {}
    servers: list[dict[str, object]] = []
    if isinstance(declared, dict):
        for name, spec in declared.items():
            if not isinstance(spec, dict):
                continue
            command = spec.get("command")
            if isinstance(command, str):
                command = [command]
            if not isinstance(command, list) or not command:
                continue
            servers.append(
                {
                    "name": str(name),
                    "command": [str(item) for item in command],
                    "tools": [],
                }
            )
    candidate = discover_browser_server(servers)
    if candidate is None or not candidate.get("command"):
        raise RuntimeError("no browser server is declared by the host")
    command = [str(item) for item in candidate["command"]]
    return McpBrowserAdapter(
        adapter_id="real-browser-mcp",
        client_factory=lambda: McpStdioClient(command, timeout=120),
        server_name=str(candidate.get("server") or "browser"),
    )


def _read_session_headers(path: Path) -> tuple[tuple[str, str], ...]:
    """Read owner-only session headers, never echoing their values.

    The file is the researcher's credential; it lives outside the repository and is
    read once per run. Group/other-readable files are refused rather than quietly used:
    a cookie on a world-readable path is already compromised.
    """
    resolved = Path(path).expanduser()
    if not resolved.is_file():
        raise ValueError("session file does not exist or is not a regular file")
    mode = resolved.stat().st_mode
    if mode & 0o077:
        raise PermissionError(
            "session file must be owner-only (chmod 600); group/other access is refused"
        )
    forbidden = {"host", "content-length", "transfer-encoding", "connection"}
    headers: list[tuple[str, str]] = []
    for number, raw in enumerate(
        resolved.read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, separator, value = line.partition(":")
        name = name.strip()
        if not separator or not name:
            raise ValueError(f"session file line {number} is not 'Name: value'")
        if name.lower() in forbidden:
            raise ValueError(
                f"session file line {number} sets a framing header ({name}); "
                "those belong to the transport"
            )
        headers.append((name, value.strip()))
    if not headers:
        raise ValueError("session file contains no headers")
    return tuple(headers)


def _session_arguments(
    args: argparse.Namespace, *, suffix: str = ""
) -> tuple[tuple[tuple[str, str], ...] | None, tuple[str, ...]]:
    """Validate one identity's session options and return (headers, hosts).

    `(None, ())` means the command must stop; the reason has already been printed.
    """
    path = str(getattr(args, f"session_file{suffix}", "") or "").strip()
    hosts = tuple(
        str(host).strip().lower()
        for host in (getattr(args, f"session_host{suffix}", []) or [])
        if str(host).strip()
    )
    file_flag = f"--session-file{suffix.replace('_', '-')}"
    host_flag = f"--session-host{suffix.replace('_', '-')}"
    if not path and not hosts:
        return (), ()
    if not path or not hosts:
        print(
            f"error: {file_flag} and at least one {host_flag} must be supplied "
            "together; a credential is never sent to an unnamed host",
            file=sys.stderr,
        )
        _print_json({"error": "session host binding required"})
        return None, ()
    try:
        headers = _read_session_headers(Path(path))
    except (OSError, ValueError, PermissionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        _print_json({"error": "session file refused", "detail": str(exc)})
        return None, ()
    return headers, hosts


def _session_tenant(args: argparse.Namespace, *, suffix: str = "") -> str:
    """The researcher-declared tenant label for one session, validated as text."""
    value = str(getattr(args, f"session_tenant{suffix}", "") or "").strip()
    if not value:
        return ""
    if len(value) > 64 or any(ord(character) < 32 for character in value):
        raise ValueError("session tenant label must be printable text up to 64 characters")
    return value


def _record_research_session(
    store: Store,
    engagement_id: str,
    label: str,
    *,
    role: str = "USER",
    tenant: str = "",
) -> None:
    """Record that a researcher-supplied session was used, without its secret.

    The session row carries a label, role and (optional) researcher-declared
    tenant, not a credential. It is metadata for the audit trail and the account
    context; recon's header binding is what actually authenticates the requests.
    """
    declared_tenant = str(tenant or "").strip() or "researcher-supplied"
    try:
        for session in store.list_account_sessions(engagement_id):
            if str(session.get("label")) == label:
                return
        store.create_account_session(
            engagement_id,
            label=label,
            role=str(role or "USER"),
            tenant=declared_tenant,
            auth_state="AUTHENTICATED",
            permissions=[],
        )
    except Exception as exc:  # noqa: BLE001 - metadata, not the run
        print(
            f"note: session metadata was not recorded ({type(exc).__name__}: {exc}); "
            "the run itself is unaffected",
            file=sys.stderr,
        )


def _allowlist_from_scope(store: Store, engagement_id: str) -> list[str]:
    """The transport allowlist a reviewed Engagement already authorises."""
    from research_core.live_request import scope_allowlist

    return scope_allowlist(store, engagement_id)


def _host_covered(host: str, entries: list[str]) -> bool:
    """Whether an exact host is named by the allowlist, exactly or by wildcard."""
    wanted = str(host).strip().lower().rstrip(".")
    if not wanted:
        return False
    for entry in entries:
        text = str(entry).strip().lower()
        if not text:
            continue
        if text.startswith("*."):
            suffix = text[2:].rstrip(".")
            if suffix and "*" not in suffix and wanted.endswith("." + suffix):
                return True
        elif wanted == text.rstrip("."):
            return True
    return False


def _narrow_allowlist(scope_entries: list[str], requested: list[str]) -> list[str]:
    """Keep only requested destinations the reviewed scope already covers."""
    from research_core.live_request import narrow_allowlist

    return narrow_allowlist(scope_entries, requested)


def _safe_error(exc: BaseException) -> str:
    """An error label without the exception message, which may carry a credential."""
    return type(exc).__name__


def _validate_live_limits(max_per_feature: int, max_hypotheses: int) -> str | None:
    if max_per_feature < 0:
        return "--max-per-feature must be zero or greater"
    if max_hypotheses < 0:
        return "--max-hypotheses must be zero or greater"
    return None


def _sweep_failed(sweep: object) -> bool:
    """Whether a sweep result must not read as success."""
    if not isinstance(sweep, dict):
        return True
    if str(sweep.get("status", "")).strip().upper() in {"FAILED", "STOPPED"}:
        return True
    return bool(sweep.get("error") or sweep.get("transition_error"))


def _validate_browser_urls(
    raw: list[str], allowlist: list[str]
) -> tuple[str, ...]:
    """Absolute, credential-free browser seeds whose hosts are allowlisted."""
    seeds: list[str] = []
    for item in raw or []:
        text = str(item).strip()
        if not text:
            continue
        split = urlsplit(text)
        if split.scheme.lower() not in {"http", "https"} or not split.hostname:
            raise ValueError("browser URLs must be absolute http(s) URLs")
        try:
            split.port
        except ValueError as exc:
            raise ValueError("browser URLs must use a valid port") from exc
        if split.username or split.password:
            raise ValueError("browser URLs must not embed credentials")
        if split.fragment:
            raise ValueError("browser URLs must not contain a fragment")
        if split.query:
            raise ValueError("browser URLs must not contain a query string")
        host = split.hostname.lower()
        if not _host_covered(host, allowlist):
            raise ValueError(
                f"browser URL host {host!r} is outside the allowlist"
            )
        seeds.append(text)
    return tuple(seeds)


def _best_effort_await_researcher(
    store: Store, engagement_id: str, reason: str
) -> None:
    """Return an engagement to the researcher after a failed live setup."""
    try:
        store.await_researcher(
            engagement_id, reason=reason, stop_basis="EXECUTION_FAILURE"
        )
    except Exception as exc:  # noqa: BLE001 - the setup failure is the reportable event
        print(
            "note: engagement was not returned to the researcher "
            f"({_safe_error(exc)})",
            file=sys.stderr,
        )


def _run_context_command(store: Store, args: argparse.Namespace) -> int:
    if args.context_action == "report":
        from research_core.api_intelligence import ApiIntelligenceService

        system = build_mock_system(store, args.data_dir)
        report = ApiIntelligenceService(store, system["evidence"]).attack_surface_report(
            args.engagement_id
        )
        _print_json(report)
        return 0
    if args.context_action == "import-stream":
        from research_core.protocol_intelligence import ProtocolIntelligenceService

        system = build_mock_system(store, args.data_dir)
        try:
            summary = ProtocolIntelligenceService(
                store, system["evidence"]
            ).ingest_stream_events(
                str(args.engagement_id),
                str(args.session_id),
                base_url=str(args.base_url),
                label=str(getattr(args, "label", "") or ""),
                endpoint_path=str(getattr(args, "endpoint_path", "") or ""),
            )
        except (ValueError, KeyError, PermissionError) as exc:
            print(
                f"error: stream evidence import refused ({_safe_error(exc)})",
                file=sys.stderr,
            )
            _print_json({"error": "stream evidence import refused", "status": "REFUSED"})
            return 2
        _print_json(summary)
        return 0
    if args.context_action == "import-evidence":
        from research_core.api_intelligence import ApiIntelligenceService

        system = build_mock_system(store, args.data_dir)
        try:
            summary = ApiIntelligenceService(
                store, system["evidence"]
            ).ingest_evidence_artifact(
                str(args.engagement_id),
                str(args.evidence_id),
                base_url=str(args.base_url),
                label=str(getattr(args, "label", "") or ""),
                endpoint_path=str(
                    getattr(args, "endpoint_path", "/graphql") or "/graphql"
                ),
            )
        except (ValueError, KeyError, PermissionError) as exc:
            print(
                f"error: evidence schema import refused ({_safe_error(exc)})",
                file=sys.stderr,
            )
            _print_json({"error": "evidence schema import refused", "status": "REFUSED"})
            return 2
        _print_json(summary)
        return 0
    if args.context_action != "import":
        return 2
    from research_core.surface_import import (
        SurfaceImportService,
        load_variables_file,
    )

    variables_path = getattr(args, "variables", None)
    variables = (
        load_variables_file(variables_path) if variables_path is not None else None
    )
    system = build_mock_system(store, args.data_dir)
    service = SurfaceImportService(store, system["evidence"])
    engagement = store.get_engagement(str(args.engagement_id))
    reentry = system.get("research_reentry")
    baseline = None
    if engagement is not None and reentry is not None:
        baseline = reentry.snapshot(str(args.engagement_id))
    summary = service.import_artifact(
        args.engagement_id,
        path=args.file,
        base_url=str(getattr(args, "base_url", "") or ""),
        label=str(getattr(args, "label", "") or ""),
        variables=variables,
    )
    if baseline is not None and reentry is not None:
        import_summary = dict(summary) if isinstance(summary, dict) else {}
        try:
            state = getattr(engagement.state, "value", engagement.state)
            if str(state) == "ACTIVE":
                reentry_result = reentry.apply(
                    str(args.engagement_id),
                    baseline,
                    reason="CONTEXT_IMPORT_NEW_SURFACE",
                    max_features=10,
                )
            else:
                reentry_result = {
                    "applied": False,
                    "reason": "engagement not active; import persisted without re-entry",
                }
        except (ValueError, KeyError, PermissionError) as exc:
            reentry_result = {
                "applied": False,
                "reason": f"research re-entry deferred ({_safe_error(exc)})",
            }
        import_summary["research_reentry"] = reentry_result
        summary = import_summary
    _print_json(summary)
    return 0


def _run_live_command(store: Store, args: argparse.Namespace) -> int:
    """The researcher-facing entry point for the policy-gated live path.

    Before this existed, `live_stack` and `LiveReconEngine` were reachable only from
    tests: the capability was implemented and nothing could invoke it. That is the
    disconnection this command closes.

    It refuses in every direction that matters. No allowlist means no stack, because
    `resolve_and_validate` refuses without one and inventing it would defeat the
    point. A closed activation gate is reported as a refusal with the reason, not as
    an empty result that looks like "nothing found".
    """
    from research_core.entities import ReconDepth
    from research_core.live_stack import (
        LiveStackRefused,
        build_live_stack,
    )
    from research_core.live_transport import (
        LIVE_TRANSPORT_ENABLED,
        LiveTransportDisabled,
    )

    if args.live_action == "status":
        _print_json(
            {
                "live_transport_enabled": bool(LIVE_TRANSPORT_ENABLED),
                "gate": (
                    "OPEN"
                    if LIVE_TRANSPORT_ENABLED
                    else "CLOSED: LIVE_TRANSPORT_ENABLED is False in source"
                ),
                "composed_by_this_process": False,
                "read_only_methods": ["GET", "HEAD"],
                "state_changing_methods": ["DELETE", "PATCH", "POST", "PUT"],
                "state_changing_policy": (
                    "explicit researcher approval bound to the exact fingerprint, "
                    "stated recovery plan, program policy method allowance and "
                    "single-use permit; approval consumed at the effect boundary"
                ),
                "note": (
                    "Composing a stack also requires an explicit destination "
                    "allowlist and a reviewed program policy for the Engagement."
                ),
            }
        )
        return 0

    if args.live_action == "browser":
        return _run_live_browser(store, args)

    if args.live_action == "dom-probe":
        return _run_live_dom_probe(store, args)

    if args.live_action == "flow-probe":
        return _run_live_flow_probe(store, args)

    if args.live_action == "parser-pair-probe":
        return _run_live_parser_pair_probe(store, args)

    if args.live_action == "scenario":
        return _run_live_scenario_command(store, args)

    if args.live_action == "request":
        return _run_live_request_command(store, args)

    if args.live_action == "graphql-introspect":
        return _run_live_graphql_introspect_command(store, args)

    if args.live_action == "session-import":
        return _run_live_session_import_command(store, args)

    if args.live_action == "hunt":
        return _run_live_hunt(store, args)

    engagement_id = str(args.engagement_id)
    allowlist = [str(item) for item in (args.allow_host or []) if str(item).strip()]
    if not allowlist:
        allowlist = _allowlist_from_scope(store, engagement_id)
    if not allowlist:
        # Report a structured refusal rather than letting the stack raise deeper.
        print(
            "error: no destination allowlist could be derived: the Engagement has no "
            "active scope rule and --allow-host was not supplied",
            file=sys.stderr,
        )
        _print_json({"error": "allowlist required"})
        return 2

    session_headers, auth_hosts = _session_arguments(args)
    if session_headers is None:
        return 2
    try:
        browser_urls = _validate_browser_urls(
            list(getattr(args, "browser_url", []) or []), allowlist
        )
    except ValueError as exc:
        print("error: a browser URL is not permitted", file=sys.stderr)
        _print_json({"error": "invalid browser URL"})
        return 2
    if browser_urls and not getattr(args, "browser", False):
        print("error: --browser-url requires --browser", file=sys.stderr)
        _print_json({"error": "browser URL requires --browser"})
        return 2

    wordlist_paths: tuple[str, ...] = ()
    wordlist_file = str(getattr(args, "wordlist_file", "") or "").strip()
    if wordlist_file:
        from research_core.live_recon import load_path_wordlist
        try:
            wordlist_paths = load_path_wordlist(wordlist_file)
        except (OSError, ValueError) as exc:
            print(f"error: wordlist refused ({_safe_error(exc)})", file=sys.stderr)
            _print_json({"error": "invalid wordlist"})
            return 2
    from research_core.live_recon import LiveReconEngine
    from research_core.live_stack import build_live_execution_engine
    from research_core.live_resolver import StrictResolver
    from research_core.live_sender import SocketSender
    from research_core.policy import PolicyEngine, RequestPolicyGateway
    from research_core.evidence_crypto import (
        EncryptedEvidenceStore,
        EvidenceKeyManager,
    )

    resolved_root = args.data_dir.expanduser()
    evidence = EncryptedEvidenceStore(
        resolved_root / "evidence", store, EvidenceKeyManager(resolved_root / "keys")
    )
    try:
        stack = build_live_stack(
            store,
            engagement_id=engagement_id,
            allowed_cidrs_or_hosts=allowlist,
            allow_private_addresses=bool(args.local_lab),
            resolver=StrictResolver(allow_private=bool(args.local_lab)),
            sender=SocketSender(),
        )
    except LiveTransportDisabled as exc:
        print(
            f"error: live transport disabled ({_safe_error(exc)})", file=sys.stderr
        )
        _print_json({"error": "live transport disabled"})
        return 2
    except LiveStackRefused as exc:
        print(f"error: live stack refused ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "live stack refused"})
        return 2

    engine = build_live_execution_engine(
        store, stack=stack, evidence_store=evidence
    )
    browser = None
    if getattr(args, "browser", False):
        try:
            browser = _build_browser_adapter(store)
        except Exception as exc:  # noqa: BLE001 - explicit flag, explicit refusal
            print(
                f"error: no browser server is available ({_safe_error(exc)})",
                file=sys.stderr,
            )
            _print_json({"error": "browser unavailable"})
            return 2
    if session_headers and args.session_label:
        _record_research_session(store, engagement_id, str(args.session_label))
    recon = LiveReconEngine(
        store,
        evidence,
        engine,
        resolver=getattr(stack, "resolver", None),
        browser=browser,
        request_headers=session_headers,
        auth_hosts=auth_hosts,
        auth_label=str(args.session_label or ""),
        browser_urls=browser_urls,
        wordlist_paths=wordlist_paths,
    )
    try:
        result = recon.run(
            engagement_id, depth=ReconDepth(str(args.depth))
        )
    except Exception as exc:  # noqa: BLE001 - credential-safe refusal
        print(f"error: live recon failed ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "live recon failed"})
        return 2
    _print_json(
        {
            "recon_run_id": result.recon_run_id,
            "depth": result.depth.value,
            "assets": result.assets,
            "in_scope_assets": result.in_scope_assets,
            "applications": result.applications,
            "features": result.features,
            "requests_made": result.requests_made,
            "refused": list(result.refused),
            "limitations": list(result.limitations),
            "network_request_sent": True,
            "read_only": True,
        }
    )
    return 0


def _parse_live_request_headers(
    header_values: list[object] | None, header_file: str
) -> tuple[tuple[str, str], ...]:
    headers: list[tuple[str, str]] = []
    if header_file:
        headers.extend(_read_session_headers(Path(header_file)))
    for raw in header_values or []:
        text = str(raw)
        name, separator, value = text.partition(":")
        name = name.strip()
        if not separator or not name:
            raise ValueError("request header must be written 'Name: value'")
        headers.append((name, value.strip()))
    return tuple(headers)


def _run_live_request_command(store: Store, args: argparse.Namespace) -> int:
    """Send one exact live request through the shared policy/permit/evidence path."""
    from research_core.factory import build_mock_system
    from research_core.live_request import execute_live_request
    from research_core.live_stack import LiveStackRefused
    from research_core.live_transport import LiveTransportDisabled

    try:
        headers = _parse_live_request_headers(
            getattr(args, "header", []), str(getattr(args, "header_file", "") or "")
        )
    except (OSError, ValueError, PermissionError) as exc:
        _print_json({"error": "invalid request headers", "detail": type(exc).__name__})
        return 2
    body_text = str(getattr(args, "body", "") or "")
    body_file = str(getattr(args, "body_file", "") or "")
    if body_text and body_file:
        _print_json({"error": "conflicting body options"})
        return 2
    try:
        if body_file:
            body = Path(body_file).expanduser().read_bytes()
        elif body_text:
            body = body_text.encode("utf-8")
        else:
            body = b""
    except OSError as exc:
        _print_json({"error": "body file unreadable", "detail": _safe_error(exc)})
        return 2
    system = build_mock_system(store, args.data_dir)
    try:
        payload = execute_live_request(
            store=store,
            evidence_store=system["evidence"],
            engagement_id=str(args.engagement_id),
            method=str(getattr(args, "method", "") or ""),
            url=str(getattr(args, "url", "") or ""),
            purpose=str(getattr(args, "purpose", "") or ""),
            headers=headers,
            body=body,
            rollback_plan=str(getattr(args, "rollback_plan", "") or ""),
            approval_id=str(getattr(args, "approval_id", "") or ""),
            allow_hosts=tuple(getattr(args, "allow_host", []) or []),
            local_lab=bool(getattr(args, "local_lab", False)),
        )
    except LiveTransportDisabled as exc:
        print(
            f"error: live transport disabled ({_safe_error(exc)})", file=sys.stderr
        )
        _print_json({"error": "live transport disabled"})
        return 2
    except LiveStackRefused as exc:
        print(f"error: live stack refused ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "live stack refused"})
        return 2
    except (ValueError, KeyError, PermissionError) as exc:
        print(f"error: live request refused ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "live request refused", "status": "REFUSED"})
        return 2
    _print_json(payload)
    if str(payload.get("status")) in {"COMPLETED", "AWAITING_APPROVAL"}:
        return 0
    return 2


def _run_live_session_import_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.domain import ScopeStatus, parse_target_url
    from research_core.policy import classify_scope_status
    from research_core.session_import import (
        import_cookies_to_header_file,
        normalise_cookie_host,
    )

    engagement_id = str(getattr(args, "engagement_id", "") or "")
    if store.get_engagement(engagement_id) is None:
        _print_json({"error": "Engagement does not exist"})
        return 2
    rules = store.get_active_scope_rules(engagement_id)
    if not rules:
        _print_json({"error": "Engagement has no active scope rule"})
        return 2
    origin = str(getattr(args, "origin", "") or "")
    try:
        target = parse_target_url(origin)
    except ValueError:
        _print_json({"error": "invalid origin URL"})
        return 2
    if classify_scope_status(rules, target) is not ScopeStatus.IN_SCOPE:
        _print_json({"error": "origin is outside the Engagement scope"})
        return 2
    host = normalise_cookie_host(target.host)
    if not host:
        _print_json({"error": "origin hostname is not a supported bare host"})
        return 2
    try:
        summary = import_cookies_to_header_file(
            Path(str(getattr(args, "export", "") or "")),
            output_path=Path(str(getattr(args, "output", "") or "")),
            host=host,
            label=str(getattr(args, "label", "") or ""),
        )
    except (OSError, ValueError, PermissionError) as exc:
        # Do not echo cookie values or file contents; report the exception type
        # plus a bounded safe message where it contains no credential material.
        message = str(exc)
        if "cookie" in message.lower() and any(
            token in message.lower() for token in ("value", "header")
        ):
            message = type(exc).__name__
        _print_json(
            {
                "error": "session cookie import refused",
                "detail": type(exc).__name__,
            }
        )
        return 2
    _print_json(summary)
    return 0


def _run_live_graphql_introspect_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.factory import build_mock_system
    from research_core.graphql_introspection import (
        GraphQLIntrospectionService,
        prepare_introspection,
    )
    from research_core.live_stack import LiveStackRefused
    from research_core.live_transport import LiveTransportDisabled

    try:
        headers = _parse_live_request_headers(
            getattr(args, "header", []),
            str(getattr(args, "header_file", "") or ""),
        )
    except (OSError, ValueError, PermissionError) as exc:
        _print_json({"error": "invalid request headers", "detail": type(exc).__name__})
        return 2
    if bool(getattr(args, "prepare_only", False)):
        try:
            plan = prepare_introspection(
                str(getattr(args, "url", "") or ""),
                purpose=str(
                    getattr(args, "purpose", "")
                    or "GraphQL introspection schema discovery"
                ),
                headers=headers,
            )
        except ValueError as exc:
            _print_json({"error": "invalid introspection plan", "detail": str(exc)[:200]})
            return 2
        _print_json(plan)
        return 0
    engagement_id = str(getattr(args, "engagement_id", "") or "").strip()
    if not engagement_id:
        _print_json({"error": "engagement_id is required unless --prepare-only is used"})
        return 2
    system = build_mock_system(store, args.data_dir)
    service = GraphQLIntrospectionService(
        store,
        system["evidence"],
        research_reentry=system.get("research_reentry"),
    )
    try:
        result = service.execute(
            engagement_id,
            url=str(getattr(args, "url", "") or ""),
            purpose=str(
                getattr(args, "purpose", "")
                or "GraphQL introspection schema discovery"
            ),
            headers=headers,
            rollback_plan=str(getattr(args, "rollback_plan", "") or ""),
            approval_id=str(getattr(args, "approval_id", "") or ""),
            allow_hosts=tuple(getattr(args, "allow_host", []) or []),
            local_lab=bool(getattr(args, "local_lab", False)),
            label=str(getattr(args, "label", "") or ""),
        )
    except LiveTransportDisabled as exc:
        print(
            f"error: live transport disabled ({_safe_error(exc)})", file=sys.stderr
        )
        _print_json({"error": "live transport disabled"})
        return 2
    except LiveStackRefused as exc:
        print(f"error: live stack refused ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "live stack refused"})
        return 2
    except (ValueError, KeyError, PermissionError) as exc:
        print(
            f"error: GraphQL introspection refused ({_safe_error(exc)})",
            file=sys.stderr,
        )
        _print_json(
            {"error": "GraphQL introspection refused", "status": "REFUSED"}
        )
        return 2
    _print_json(result)
    if str(result.get("status")) in {"COMPLETED", "AWAITING_APPROVAL"}:
        return 0
    return 2


def _run_live_hunt(store: Store, args: argparse.Namespace) -> int:
    """Run the bounded live hunt behind a credential-safe last-resort handler."""
    from research_core.domain import EngagementState

    engagement_id = str(getattr(args, "engagement_id", "") or "")
    try:
        result = _run_live_hunt_bounded(store, args)
    except Exception as exc:  # noqa: BLE001 - never emit a message that may hold a secret
        if engagement_id:
            try:
                current = store.get_engagement(engagement_id)
            except Exception:  # noqa: BLE001 - the original failure is the report
                current = None
            if current is not None and current.state is EngagementState.ACTIVE:
                _best_effort_await_researcher(
                    store, engagement_id, "live hunt failed"
                )
        print(f"error: live hunt failed ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "live hunt failed"})
        return 2
    if engagement_id:
        try:
            current = store.get_engagement(engagement_id)
        except Exception:  # noqa: BLE001 - the run result is still the answer
            current = None
        if current is not None and current.state is EngagementState.ACTIVE:
            _best_effort_await_researcher(
                store,
                engagement_id,
                "live hunt completed without a researcher handoff",
            )
    return result


def _run_live_hunt_bounded(store: Store, args: argparse.Namespace) -> int:
    """Run the live pipeline and the bounded live-class sweep.

    Recon discovers real features, the normal pipeline attempts one claim per feature,
    and the sweep executes the remaining live-class hypotheses. Every request is
    read-only and passes the policy gateway, scope validation, permit, and transport.
    """
    from research_core.domain import EngagementState
    from research_core.entities import ReconDepth
    from research_core.factory import build_mock_system
    from research_core.live_recon import LiveReconEngine
    from research_core.live_resolver import StrictResolver
    from research_core.live_sender import SocketSender
    from research_core.live_stack import (
        LiveStackRefused,
        build_live_class_engine,
        build_live_stack,
    )
    from research_core.live_transport import (
        LIVE_TRANSPORT_ENABLED,
        LiveTransportDisabled,
    )

    engagement_id = str(args.engagement_id)
    engagement = store.get_engagement(engagement_id)
    if engagement is None:
        print("error: unknown engagement", file=sys.stderr)
        _print_json({"error": "unknown engagement"})
        return 2
    if not LIVE_TRANSPORT_ENABLED:
        print(
            "error: LIVE_TRANSPORT_ENABLED is False in source; live hunt is closed",
            file=sys.stderr,
        )
        _print_json({"error": "live transport disabled"})
        return 2
    permitted_states = {
        EngagementState.ACTIVE,
        EngagementState.PAUSED,
        EngagementState.AWAITING_RESEARCHER,
    }
    if engagement.state not in permitted_states:
        print(
            "error: live hunt requires an ACTIVE engagement, or PAUSED/"
            "AWAITING_RESEARCHER with --resume",
            file=sys.stderr,
        )
        _print_json({"error": "engagement state does not permit a live hunt"})
        return 2
    if engagement.state is not EngagementState.ACTIVE and not bool(args.resume):
        print(
            "error: the engagement is not ACTIVE; pass --resume to authorise "
            "resuming it and running the live-class sweep",
            file=sys.stderr,
        )
        _print_json({"error": "explicit resume approval required"})
        return 2
    scope_allowlist = _allowlist_from_scope(store, engagement_id)
    try:
        allowlist = _narrow_allowlist(
            scope_allowlist, list(getattr(args, "allow_host", []) or [])
        )
    except ValueError as exc:
        print(
            "error: the requested allowlist is not covered by the Engagement scope",
            file=sys.stderr,
        )
        _print_json({"error": "allowlist is not covered by the Engagement scope"})
        return 2
    if not allowlist:
        print(
            "error: no destination allowlist could be derived; supply --allow-host",
            file=sys.stderr,
        )
        _print_json({"error": "allowlist required"})
        return 2
    profile_path = str(getattr(args, "session_profile", "") or "").strip()
    session_flag_names = (
        "session_file", "session_host", "session_label", "session_tenant",
        "session_file_b", "session_host_b", "session_label_b", "session_tenant_b",
    )
    if profile_path and any(
        bool(getattr(args, name, "") or "") for name in session_flag_names
    ):
        print(
            "error: --session-profile cannot be combined with individual session "
            "flags",
            file=sys.stderr,
        )
        _print_json({"error": "conflicting session options"})
        return 2
    role_a = "USER"
    role_b = "USER"
    if profile_path:
        from research_core.session_profile import load_session_profile

        try:
            loaded_sessions = load_session_profile(
                Path(profile_path), header_reader=_read_session_headers
            )
        except (OSError, ValueError, PermissionError) as exc:
            print(
                f"error: session profile refused ({type(exc).__name__}: {exc})",
                file=sys.stderr,
            )
            _print_json({"error": "session profile refused"})
            return 2
        first = loaded_sessions[0]
        second = loaded_sessions[1] if len(loaded_sessions) > 1 else None
        session_headers = tuple(first["headers"])
        auth_hosts = tuple(first["hosts"])
        label_a = str(first["label"])
        role_a = str(first["role"])
        tenant_a = str(first["tenant"])
        if second is not None:
            alternate_headers = tuple(second["headers"])
            alternate_hosts = tuple(second["hosts"])
            label_b = str(second["label"])
            role_b = str(second["role"])
            tenant_b = str(second["tenant"])
        else:
            alternate_headers = ()
            alternate_hosts = ()
            label_b = ""
            tenant_b = ""
    else:
        session_headers, auth_hosts = _session_arguments(args)
        if session_headers is None:
            return 2
        alternate_headers, alternate_hosts = _session_arguments(
            args, suffix="_b"
        )
        if alternate_headers is None:
            return 2
        label_a = str(getattr(args, "session_label", "") or "").strip()
        label_b = str(getattr(args, "session_label_b", "") or "").strip()
        if alternate_headers:
            if (
                not label_a
                or not label_b
                or label_a.casefold() == label_b.casefold()
            ):
                print(
                    "error: two identities require distinct --session-label and "
                    "--session-label-b",
                    file=sys.stderr,
                )
                _print_json({"error": "distinct identity labels required"})
                return 2
        try:
            tenant_a = _session_tenant(args)
            tenant_b = _session_tenant(args, suffix="_b")
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            _print_json({"error": "invalid session tenant label"})
            return 2
        if tenant_a and (not session_headers or not label_a):
            print(
                "error: --session-tenant requires --session-file and --session-label",
                file=sys.stderr,
            )
            _print_json({"error": "session tenant requires a labelled session"})
            return 2
        if tenant_b and (not alternate_headers or not label_b):
            print(
                "error: --session-tenant-b requires --session-file-b and "
                "--session-label-b",
                file=sys.stderr,
            )
            _print_json({"error": "second session tenant requires a labelled session"})
            return 2
    for host in auth_hosts + alternate_hosts:
        if not _host_covered(host, allowlist):
            print(
                f"error: session host {host!r} is not covered by the destination "
                "allowlist",
                file=sys.stderr,
            )
            _print_json({"error": "session host is outside the allowlist"})
            return 2
    try:
        browser_urls = _validate_browser_urls(
            list(getattr(args, "browser_url", []) or []), allowlist
        )
    except ValueError as exc:
        print("error: a browser URL is not permitted", file=sys.stderr)
        _print_json({"error": "invalid browser URL"})
        return 2
    if browser_urls and not getattr(args, "browser", False):
        print("error: --browser-url requires --browser", file=sys.stderr)
        _print_json({"error": "browser URL requires --browser"})
        return 2
    try:
        max_per_feature = int(args.max_per_feature)
        max_hypotheses = int(args.max_hypotheses)
    except (TypeError, ValueError) as exc:
        print(f"error: invalid live limit ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "invalid live limit"})
        return 2
    limits_error = _validate_live_limits(max_per_feature, max_hypotheses)
    if limits_error:
        print(f"error: {limits_error}", file=sys.stderr)
        _print_json({"error": "invalid live limit"})
        return 2
    from research_core.live_engine import (
        MethodologyLiveEngine,
        normalize_phase_selection,
    )

    try:
        phase_selection = normalize_phase_selection(
            getattr(args, "phases", "") or ""
        )
    except ValueError as exc:
        print(f"error: invalid phase selection ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "invalid phase selection"})
        return 2
    resumed = False
    if engagement.state is not EngagementState.ACTIVE:
        try:
            store.resume_engagement(
                engagement_id, reason="live hunt: explicit --resume approval"
            )
            resumed = True
        except Exception as exc:  # noqa: BLE001 - explicit refusal to the operator
            print(
                f"error: cannot resume the engagement ({_safe_error(exc)})",
                file=sys.stderr,
            )
            _print_json({"error": "engagement cannot be resumed"})
            return 2
    system = build_mock_system(store, args.data_dir)
    evidence = system["evidence"]
    try:
        stack = build_live_stack(
            store,
            engagement_id=engagement_id,
            allowed_cidrs_or_hosts=allowlist,
            allow_private_addresses=bool(args.local_lab),
            resolver=StrictResolver(allow_private=bool(args.local_lab)),
            sender=SocketSender(),
        )
    except LiveTransportDisabled as exc:
        print(
            f"error: live transport disabled ({_safe_error(exc)})", file=sys.stderr
        )
        _print_json({"error": "live transport disabled"})
        if resumed:
            _best_effort_await_researcher(
                store,
                engagement_id,
                "live hunt setup failed after an explicit resume",
            )
        return 2
    except LiveStackRefused as exc:
        print(f"error: live stack refused ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "live stack refused"})
        if resumed:
            _best_effort_await_researcher(
                store,
                engagement_id,
                "live hunt setup failed after an explicit resume",
            )
        return 2
    tenant_labels = {
        account: tenant
        for account, tenant in (
            ("account-a", tenant_a),
            ("account-b", tenant_b),
        )
        if tenant
    }
    wordlist_paths: tuple[str, ...] = ()
    wordlist_file = str(getattr(args, "wordlist_file", "") or "").strip()
    if wordlist_file:
        from research_core.live_recon import load_path_wordlist
        try:
            wordlist_paths = load_path_wordlist(wordlist_file)
        except (OSError, ValueError) as exc:
            print(f"error: wordlist refused ({_safe_error(exc)})", file=sys.stderr)
            _print_json({"error": "invalid wordlist"})
            if resumed:
                _best_effort_await_researcher(
                    store,
                    engagement_id,
                    "live hunt setup failed after an explicit resume",
                )
            return 2
    oast_service = None
    oast_base_url = str(getattr(args, "oast_base_url", "") or "").strip()
    oast_timeout = getattr(args, "oast_timeout", 5.0)
    if (
        isinstance(oast_timeout, bool)
        or not isinstance(oast_timeout, (int, float))
        or not 0.1 <= float(oast_timeout) <= 60.0
    ):
        print("error: --oast-timeout must be between 0.1 and 60 seconds", file=sys.stderr)
        _print_json({"error": "invalid OAST timeout"})
        if resumed:
            _best_effort_await_researcher(
                store,
                engagement_id,
                "live hunt setup failed after an explicit resume",
            )
        return 2
    if oast_base_url:
        from research_core.oast import OastError, OastService

        try:
            oast_service = OastService(
                store,
                evidence_store=evidence,
                base_url=oast_base_url,
            )
        except OastError as exc:
            print(
                f"error: OAST callback base URL refused ({_safe_error(exc)})",
                file=sys.stderr,
            )
            _print_json({"error": "invalid OAST callback base URL"})
            if resumed:
                _best_effort_await_researcher(
                    store,
                    engagement_id,
                    "live hunt setup failed after an explicit resume",
                )
            return 2
    engine = build_live_class_engine(
        store,
        stack=stack,
        evidence_store=evidence,
        tenant_resolver=(
            (lambda intent: tenant_labels.get(intent.account_context, ""))
            if tenant_labels
            else None
        ),
    )
    browser = None
    if getattr(args, "browser", False):
        try:
            browser = _build_browser_adapter(store)
        except Exception as exc:  # noqa: BLE001 - explicit opt-in, explicit refusal
            print(
                f"error: no browser server is available ({_safe_error(exc)})",
                file=sys.stderr,
            )
            _print_json({"error": "browser unavailable"})
            if resumed:
                _best_effort_await_researcher(
                    store,
                    engagement_id,
                    "live hunt setup failed after an explicit resume",
                )
            return 2
    recon = LiveReconEngine(
        store,
        evidence,
        engine,
        resolver=getattr(stack, "resolver", None),
        browser=browser,
        request_headers=session_headers or (),
        auth_hosts=auth_hosts,
        auth_label=str(args.session_label or ""),
        browser_urls=browser_urls,
        wordlist_paths=wordlist_paths,
    )

    class _DepthRecon:
        def __init__(self, engine: LiveReconEngine, depth: ReconDepth):
            self.engine = engine
            self.depth = depth

        def run(self, engagement_id: str):
            return self.engine.run(engagement_id, depth=self.depth)

    orchestrator = system["orchestrator"]
    orchestrator.recon_engine = _DepthRecon(recon, ReconDepth(str(args.depth)))
    orchestrator.execution_engine = engine
    orchestrator.live_request_headers = tuple(session_headers or ())
    orchestrator.live_alternate_request_headers = tuple(
        alternate_headers or ()
    )
    orchestrator.live_auth_hosts = tuple(auth_hosts)
    orchestrator.live_alternate_auth_hosts = tuple(alternate_hosts)
    orchestrator.live_oast_service = oast_service
    orchestrator.live_oast_callback_timeout = float(oast_timeout)
    mfa_context = None
    if str(getattr(args, "mfa_skip_query", "") or "").strip() or list(
        getattr(args, "mfa_skip_header", []) or []
    ):
        try:
            skip_headers = _parse_live_request_headers(
                list(getattr(args, "mfa_skip_header", []) or []), ""
            )
        except (OSError, ValueError, PermissionError) as exc:
            print(
                f"error: invalid MFA skip header ({_safe_error(exc)})",
                file=sys.stderr,
            )
            _print_json({"error": "invalid MFA skip header"})
            return 2
        mfa_context = {
            "pending_context": str(
                getattr(args, "mfa_pending_context", "account-b") or "account-b"
            ),
            "completed_context": str(
                getattr(args, "mfa_completed_context", "account-a") or "account-a"
            ),
            "skip_query": str(getattr(args, "mfa_skip_query", "") or ""),
            "skip_headers": skip_headers,
        }
        from research_core.live_class_attempt import LiveClassAttemptService

        _, mfa_error = LiveClassAttemptService._validate_mfa_context(mfa_context)
        if mfa_error:
            print(f"error: invalid MFA context: {mfa_error}", file=sys.stderr)
            _print_json({"error": "invalid MFA context"})
            return 2
    orchestrator.live_mfa_context = mfa_context
    from research_core.capability_router import (
        CapabilityRouter,
        default_execution_capabilities,
    )

    orchestrator.capability_router = CapabilityRouter(
        store=store,
        profiles=default_execution_capabilities(
            browser_configured=browser is not None,
            oast_configured=oast_service is not None,
            parser_pair_configured=True,
            mock_configured=False,
        ),
        tool_catalog=system.get("tool_catalog"),
    )
    if session_headers and label_a:
        _record_research_session(
            store, engagement_id, label_a, role=role_a, tenant=tenant_a
        )
    if alternate_headers and label_b:
        _record_research_session(
            store, engagement_id, label_b, role=role_b, tenant=tenant_b
        )
    summary = orchestrator.run_mock_engagement(engagement_id)
    if not bool(args.resume):
        sweep: dict[str, object] = {
            "status": "SKIPPED",
            "reason": "explicit --resume approval was not supplied",
        }
    else:
        try:
            current = store.get_engagement(engagement_id)
            if current is None:
                raise LookupError("engagement disappeared before the sweep")
            if current.state not in permitted_states:
                raise ValueError("engagement state changed before the sweep")
            if current.state is not EngagementState.ACTIVE:
                store.resume_engagement(
                    engagement_id,
                    reason="live hunt: explicit --resume approval for the sweep",
                )
            sweep = MethodologyLiveEngine(store, orchestrator).run(
                engagement_id,
                phases=phase_selection,
                plan=False,
                feature_id=getattr(args, "feature_id", None),
                draft_reports=bool(getattr(args, "draft_reports", False)),
                max_per_feature=max_per_feature,
                max_hypotheses=max_hypotheses,
            )
        except Exception as exc:  # noqa: BLE001 - report the stage, do not hide it
            sweep = {"status": "FAILED", "error": _safe_error(exc)}
    try:
        current_after = store.get_engagement(engagement_id)
        if current_after is None:
            raise LookupError(
                "engagement disappeared before the researcher handoff"
            )
        if current_after.state is not EngagementState.AWAITING_RESEARCHER:
            store.await_researcher(
                engagement_id,
                reason="live hunt complete; awaiting researcher review",
            )
    except Exception as exc:  # noqa: BLE001 - the results matter more than the transition
        if isinstance(sweep, dict):
            sweep = dict(sweep)
        else:
            sweep = {
                "status": "FAILED",
                "error": "UnexpectedSweepResult",
                "original": type(sweep).__name__,
            }
        sweep["transition_error"] = _safe_error(exc)
    findings = store.list_findings(engagement_id)
    _print_json(
        {
            "engagement_id": engagement_id,
            "allowlist": allowlist,
            "depth": str(args.depth),
            "pipeline": {
                "recon_run_id": summary.recon_run_id,
                "investigations": summary.investigations,
                "hypotheses": summary.hypotheses,
                "test_attempts": summary.test_attempts,
                "findings": summary.findings,
                "reports": summary.reports,
                "queued_tasks": summary.queued_tasks,
                "unplanned_features": summary.unplanned_features,
            },
            "sweep": sweep,
            "findings": [
                {
                    "finding_id": str(item["finding_id"]),
                    "title": str(item["title"]),
                    "vulnerability_class": str(item["vulnerability_class"]),
                    "impact": str(item["impact"]),
                }
                for item in findings[:100]
            ],
            "findings_count": len(findings),
            "read_only": True,
            "network_request_sent": True,
        }
    )
    return 1 if _sweep_failed(sweep) else 0


def _run_live_browser(store: Store, args: argparse.Namespace) -> int:
    """Report the discovered browser server, and optionally capture one page.

    Discovery is a proposal, never a registration: this command can say what the
    host offers and can drive it for one read-only capture, but it does not grant
    itself permission and does not change any stored configuration.
    """
    import shutil

    from research_core.environment_discovery import discover_browser_server

    servers: list[dict[str, object]] = []
    # Configured servers are supplied by the caller's host, not read from a fixed
    # path here. Without that input there is nothing to discover, and saying so is
    # more useful than guessing.
    for entry in getattr(args, "server", None) and [str(args.server)] or []:
        servers.append({"name": entry, "tools": []})
    if not servers:
        _print_json(
            {
                "discovered": None,
                "note": (
                    "No server was named. Discovery reads a host-provided list; pass "
                    "--server with a configured name to inspect one."
                ),
                "browsers_available": bool(shutil.which("node")),
            }
        )
        return 0
    proposal = discover_browser_server(servers)
    if proposal is None:
        _print_json({"discovered": None, "servers_considered": servers})
        return 0
    if not args.url:
        _print_json({"discovered": proposal})
        return 0

    from research_core.adapters import AdapterCallContext, McpBrowserAdapter
    from research_core.mcp_client import McpError, McpStdioClient

    command = list(proposal.get("command") or [])
    if not command:
        _print_json(
            {
                "discovered": proposal,
                "error": (
                    "the host supplied no command for this server, so it cannot be "
                    "launched; discovery reports, it does not invent a path"
                ),
            }
        )
        return 2
    adapter = McpBrowserAdapter(
        adapter_id="cli-browser",
        client_factory=lambda: McpStdioClient(command, timeout=90),
        server_name=str(proposal["server"]),
    )
    try:
        result = adapter.execute(
            AdapterCallContext(
                engagement_id="cli",
                purpose="researcher-initiated browser capture",
                authorization_reference="cli",
            ),
            operation="navigate",
            payload={"url": str(args.url)},
        )
    except (McpError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        _print_json({"error": str(exc)})
        return 2
    _print_json(
        {
            "server": proposal["server"],
            "url": result.data["url"],
            "snapshot": result.data["snapshot"],
            "external_effect": result.external_effect,
            "registered": False,
        }
    )
    return 0


def _run_live_dom_probe(store: Store, args: argparse.Namespace) -> int:
    """Run one governed DOM probe for a stored INJ-03 hypothesis."""
    from research_core.browser_dom_attempt import BrowserDomAttemptService
    from research_core.evidence_crypto import EncryptedEvidenceStore, EvidenceKeyManager

    root = Path(str(args.data_dir)).expanduser().resolve()
    evidence = EncryptedEvidenceStore(
        root / "evidence", store, EvidenceKeyManager(root / "keys")
    )
    try:
        browser = _build_browser_adapter(store)
    except Exception as exc:  # noqa: BLE001 - explicit refusal, no browser launch
        print(f"error: no browser server is available ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "browser unavailable"})
        return 2
    service = BrowserDomAttemptService(store, evidence, browser)
    try:
        outcome = service.execute(
            str(args.engagement_id),
            hypothesis_id=str(args.hypothesis_id),
            attempt_id=str(args.attempt_id),
            local_lab=bool(args.local_lab),
            query_param=str(args.query_param or "q"),
        )
    except Exception as exc:  # noqa: BLE001 - structured refusal, no traceback
        print(f"error: {_safe_error(exc)}", file=sys.stderr)
        _print_json({"error": _safe_error(exc)})
        return 2
    _print_json(outcome)
    return 0 if outcome["verdict"]["verdict"] != "INCONCLUSIVE" else 2


def _run_live_flow_probe(store: Store, args: argparse.Namespace) -> int:
    """Run one governed browser client-flow probe for a stored INJ-10 hypothesis."""
    from research_core.browser_flow_attempt import BrowserClientFlowAttemptService
    from research_core.evidence_crypto import EncryptedEvidenceStore, EvidenceKeyManager

    root = Path(str(args.data_dir)).expanduser().resolve()
    evidence = EncryptedEvidenceStore(
        root / "evidence", store, EvidenceKeyManager(root / "keys")
    )
    try:
        browser = _build_browser_adapter(store)
    except Exception as exc:  # noqa: BLE001 - explicit refusal, no browser launch
        print(f"error: no browser server is available ({_safe_error(exc)})", file=sys.stderr)
        _print_json({"error": "browser unavailable"})
        return 2
    service = BrowserClientFlowAttemptService(store, evidence, browser)
    try:
        outcome = service.execute(
            str(args.engagement_id),
            hypothesis_id=str(args.hypothesis_id),
            attempt_id=str(args.attempt_id),
            local_lab=bool(args.local_lab),
            query_param=str(args.query_param or "q"),
            wait_ms=int(args.wait_ms),
        )
    except Exception as exc:  # noqa: BLE001 - structured refusal, no traceback
        print(f"error: {_safe_error(exc)}", file=sys.stderr)
        _print_json({"error": _safe_error(exc)})
        return 2
    _print_json(outcome)
    return 0 if outcome["verdict"]["verdict"] != "INCONCLUSIVE" else 2


def _run_live_parser_pair_probe(store: Store, args: argparse.Namespace) -> int:
    """Prepare or execute one governed loopback native parser-pair probe."""
    from research_core.evidence_crypto import EncryptedEvidenceStore, EvidenceKeyManager
    from research_core.parser_pair import ParserPairAttemptService

    root = Path(str(args.data_dir)).expanduser().resolve()
    evidence = EncryptedEvidenceStore(
        root / "evidence", store, EvidenceKeyManager(root / "keys")
    )
    service = ParserPairAttemptService(store, evidence)
    action = str(getattr(args, "parser_pair_action", "") or "")
    if action == "prepare":
        outcome = service.prepare(
            str(args.engagement_id),
            hypothesis_id=str(args.hypothesis_id),
            attempt_id=str(args.attempt_id),
            local_lab=bool(args.local_lab),
        )
        _print_json(outcome)
        return 0 if outcome.get("status") == "AWAITING_APPROVAL" else 2
    outcome = service.execute(
        str(args.engagement_id),
        hypothesis_id=str(args.hypothesis_id),
        attempt_id=str(args.attempt_id),
        local_lab=bool(args.local_lab),
        approval_id=str(args.approval_id),
    )
    _print_json(outcome)
    return 0 if outcome["verdict"]["verdict"] != "INCONCLUSIVE" else 2


def _run_live_scenario_command(store: Store, args: argparse.Namespace) -> int:
    """Prepare or execute a governed loopback scenario."""
    import json as _json
    from research_core.evidence_crypto import (
        EncryptedEvidenceStore,
        EvidenceKeyManager,
    )
    from research_core.scenario_runner import (
        ScenarioExecutionService,
        ScenarioRefused,
    )

    steps_path = Path(str(args.steps_file)).expanduser()
    try:
        if not steps_path.is_file() or steps_path.stat().st_size > 1_048_576:
            raise ValueError("steps file missing or larger than 1 MiB")
        steps = _json.loads(steps_path.read_text(encoding="utf-8"))
        if not isinstance(steps, list):
            raise ValueError("steps file must contain a JSON list")
    except (OSError, ValueError, _json.JSONDecodeError) as exc:
        _print_json({"error": "invalid steps file", "detail": _safe_error(exc)})
        return 2
    root = Path(str(args.data_dir)).expanduser().resolve()
    evidence = EncryptedEvidenceStore(
        root / "evidence", store, EvidenceKeyManager(root / "keys")
    )
    service = ScenarioExecutionService(store, evidence)
    try:
        if args.scenario_action == "prepare":
            result = service.prepare(str(args.engagement_id), steps)
        else:
            approvals: dict[str, str] = {}
            for item in getattr(args, "approval", []) or []:
                step_id, separator, approval_id = str(item).partition("=")
                if not separator or not step_id.strip() or not approval_id.strip():
                    raise ScenarioRefused(
                        "--approval must be written STEP_ID=APPROVAL_ID"
                    )
                approvals[step_id.strip()] = approval_id.strip()
            result = service.execute(
                str(args.engagement_id),
                steps,
                approvals=approvals,
                concurrent_group=list(getattr(args, "concurrent", []) or []) or None,
                subclass_id=str(getattr(args, "subclass_id", "") or ""),
            )
    except ScenarioRefused as exc:
        _print_json({"error": "scenario refused", "reason": _safe_error(exc)})
        return 2
    except Exception as exc:  # noqa: BLE001 - structured refusal, no traceback
        _print_json({"error": "scenario failed", "detail": _safe_error(exc)})
        return 2
    _print_json(result)
    return 0


def _run_opencode_command(store: Store, args: argparse.Namespace) -> int:
    """JSON views used by the native OpenCode plugin and researcher automation."""
    from research_core import opencode_integration

    action = args.opencode_action
    if action == "invoke":
        from research_core.opencode_workflow import WorkflowError, dispatch_operation

        try:
            payload = json.loads(str(getattr(args, "payload", "{}") or "{}"))
            if not isinstance(payload, dict):
                raise WorkflowError("--payload must be a JSON object")
            result = dispatch_operation(
                store,
                args.data_dir,
                str(getattr(args, "action", "") or ""),
                payload,
                session_id=str(getattr(args, "session_id", "") or ""),
            )
        except (WorkflowError, KeyError, ValueError, PermissionError) as exc:
            message = str(exc) or type(exc).__name__
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        except Exception as exc:  # noqa: BLE001 - structured refusal, no traceback
            message = f"{type(exc).__name__}: {exc}"
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        _print_json(result)
        return 0
    if action == "status":
        _print_json(opencode_integration.status(store, args.data_dir))
        return 0
    if action == "bind":
        _print_json(
            opencode_integration.bind_session(
                store,
                args.engagement_id,
                session_id=str(getattr(args, "session_id", "") or ""),
            )
        )
        return 0
    if action == "bindings":
        _print_json(
            opencode_integration.list_bindings(store, args.engagement_id)
        )
        return 0
    if action == "session":
        _print_json(
            opencode_integration.session_binding_for(store, args.session_id)
        )
        return 0
    if action == "summary":
        _print_json(
            opencode_integration.summary(
                store, args.engagement_id, limit=int(args.limit)
            )
        )
        return 0
    if action == "models":
        _print_json(
            opencode_integration.model_catalogue_view(
                store,
                cursor=str(getattr(args, "cursor", "") or "").strip() or None,
                limit=int(getattr(args, "limit", 25)),
                provider=str(getattr(args, "provider", "") or "").strip() or None,
                search=str(getattr(args, "search", "") or "").strip() or None,
                detail_model=(
                    str(getattr(args, "detail_model", "") or "").strip() or None
                ),
            )
        )
        return 0
    if action == "assign-model":
        _print_json(
            opencode_integration.assign_model(
                store,
                args.specialist_id,
                model_id=args.model,
                assigned_by=args.by,
                rationale=args.rationale,
            )
        )
        return 0
    if action == "clear-model":
        _print_json(
            opencode_integration.clear_model(
                store,
                args.specialist_id,
                cleared_by=args.by,
                rationale=args.rationale,
            )
        )
        return 0
    return 2


def _run_environment_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.environment_discovery import (
        HostFacts,
        HostInterface,
        probe_environment,
    )

    if args.environment_action == "probe":
        # MCP servers are named, not connected to: no client is imported and no
        # handshake happens. The report proposes; it never registers.
        servers = tuple(
            {"name": name} for name in args.mcp_server
        )
        report = probe_environment(
            HostFacts(
                interface=HostInterface.CLI,
                available_binaries=tuple(args.binary),
                mcp_servers=servers,
                can_spawn_subprocess=True,
            )
        )
        _print_json(report.to_dict())
        return 0

    if args.environment_action == "doctor":
        from research_core.platform_health import platform_health_report

        host_servers: list[dict[str, object]] = []
        browser_name = str(getattr(args, "browser_server", "") or "").strip()
        if browser_name:
            host_servers.append(
                {
                    "name": browser_name,
                    "command": list(getattr(args, "browser_command", []) or []),
                }
            )
        report = platform_health_report(
            store,
            args.data_dir,
            host_browser_servers=host_servers,
        )
        _print_json(report)
        return 0

    from research_core.skill_assessment import (
        SkillAssessor,
        SkillDescriptor,
    )

    assessor = SkillAssessor(
        store, existing_techniques=list(args.existing_technique)
    )
    results = []
    for entry in args.skill:
        name, _, description = entry.partition("=")
        descriptor = SkillDescriptor(
            skill_id=f"skill:{name.strip()}",
            name=name.strip(),
            description=description.strip(),
            source="cli",
        )
        assessment = assessor.assess(descriptor)
        results.append(
            assessor.record(assessment) if args.record else assessment.to_dict()
        )
    _print_json(results)
    return 0


def _run_panel_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.review_panel import ReviewPanel, request_impact_clarification

    if args.panel_action == "ask-impact":
        try:
            _print_json(
                request_impact_clarification(
                    store,
                    finding_id=args.finding_id,
                    question=args.question,
                    requested_by=args.requested_by,
                )
            )
        except (KeyError, ValueError) as exc:
            message = str(exc)
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        return 0
    panel = ReviewPanel(store)
    try:
        result = panel.record(args.finding_id) if args.record else panel.review(
            args.finding_id
        )
    except KeyError as exc:
        message = str(exc)
        print(f"error: {message}", file=sys.stderr)
        _print_json({"error": message})
        return 2
    _print_json(result)
    return 0 if result["all_passed"] else 2


def _run_research_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.research_governance import (
        ResearchGovernance,
        ResearchRefused,
        SanitisationRefused,
        SourceTrust,
    )

    if args.research_action in {"needs", "proposals"}:
        system = build_mock_system(store, args.data_dir)
        if args.research_action == "needs":
            _print_json(system["research_workflow"].list_needs(args.engagement_id))
        else:
            _print_json(
                system["research_workflow"].list_proposals(args.engagement_id)
            )
        return 0
    governance = ResearchGovernance(
        store,
        deny_terms=(
            tuple(args.deny_term) if args.research_action == "sanitise" else ()
        ),
    )
    if args.research_action == "sources":
        _print_json(governance.list_sources(trust=args.trust))
        return 0
    if args.research_action == "register-source":
        if args.trust not in {item.value for item in SourceTrust}:
            message = f"unknown source trust {args.trust!r}"
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        _print_json(
            governance.register_source(
                name=args.name,
                source_type=args.type,
                trust=args.trust,
                provenance=args.provenance,
                freshness=args.freshness,
                restrictions=args.restrictions,
            )
        )
        return 0
    if args.research_action == "sanitise":
        try:
            _print_json(governance.gate.sanitise(args.text).to_dict())
        except SanitisationRefused as exc:
            message = str(exc)
            print(f"error: {message}", file=sys.stderr)
            _print_json({"error": message})
            return 2
        return 0
    if args.research_action == "knowledge":
        _print_json(governance.list_knowledge(stage=args.stage))
        return 0
    if args.research_action == "novelty":
        _print_json(
            governance.assess_novelty(
                title=args.title,
                mechanism=args.mechanism,
                technique_id=args.technique_id,
            )
        )
        return 0
    try:
        promoted = governance.promote(
            args.knowledge_id,
            to_stage=args.to,
            approver=args.approver,
            role=args.role,
            rationale=args.rationale,
        )
    except (ResearchRefused, ValueError) as exc:
        message = str(exc)
        print(f"error: {message}", file=sys.stderr)
        _print_json({"error": message})
        return 2
    _print_json(promoted)
    return 0


def _run_effect_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.effect_authorisation import (
        EffectAuthoriser,
        classify_and_authorise,
        classify_effect,
    )

    if args.effect_action == "classify":
        _print_json(
            classify_effect(
                method=args.method,
                resource=args.resource,
                declared_intent=args.intent,
                rollback_plan=args.rollback_plan,
            ).to_dict()
        )
        return 0
    if args.effect_action == "history":
        _print_json(store.list_effect_authorisations(args.engagement_id))
        return 0
    authorisation = classify_and_authorise(
        store,
        engagement_id=args.engagement_id,
        operation_fingerprint=args.fingerprint,
        method=args.method,
        resource=args.resource,
        declared_intent=args.intent,
        rollback_plan=args.rollback_plan,
        policy_permitted=not args.policy_refused,
        policy_reason=(
            "simulated policy refusal" if args.policy_refused else ""
        ),
    )
    EffectAuthoriser(store).record_authorisation(
        engagement_id=args.engagement_id,
        operation_id=args.fingerprint,
        authorisation=authorisation,
        request={"method": args.method, "resource": args.resource},
    )
    _print_json(authorisation.to_dict())
    # A refusal is a user-visible outcome, not a crash, so it exits non-zero
    # with the reason rather than returning success.
    return 0 if authorisation.permitted else 2


def _run_handoff_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    if args.handoff_action == "researcher":
        _print_json(system["researcher_handoff"].build(args.engagement_id))
        return 0
    _print_json(system["handoff"].list_handoffs(args.engagement_id))
    return 0


def _run_campaign_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    campaign = system["campaign"]
    loop = system["campaign_loop"]
    if args.campaign_action == "list":
        _print_json(campaign.list_campaigns(args.engagement_id))
    elif args.campaign_action == "show":
        _print_json(campaign.decisions(args.campaign_id))
    elif args.campaign_action == "loop-status":
        _print_json(
            {
                "loop": store.latest_campaign_loop(args.engagement_id),
                "campaigns": campaign.list_campaigns(args.engagement_id),
                "in_flight_operations": store.list_in_flight_operations(
                    args.engagement_id
                ),
            }
        )
    elif args.campaign_action == "loop-run":
        _print_json(
            loop.run(
                args.engagement_id,
                execute_read_only_plan=(
                    system["orchestrator"]._execute_campaign_plan
                ),
                max_rounds=args.max_rounds,
                max_actions=args.max_actions,
                total_action_budget=args.total_budget,
            )
        )
    elif args.campaign_action == "loop-pause":
        _print_json(
            loop.pause(args.engagement_id, reason="CLI researcher pause command.")
        )
    elif args.campaign_action == "loop-resume":
        _print_json(
            loop.resume(args.engagement_id, reason="CLI researcher resume command.")
        )
    elif args.campaign_action == "loop-stop":
        _print_json(
            loop.stop(args.engagement_id, reason="CLI researcher stop command.")
        )
    else:
        _print_json(
            campaign.run_round(
                args.engagement_id,
                execute_read_only_plan=(
                    system["orchestrator"]._execute_campaign_plan
                ),
                max_actions=args.max_actions,
                round_number=args.round_number,
            )
        )
    return 0


def _run_adapter_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    adapters = system["adapters"]
    if args.adapter_action == "health":
        _print_json(adapters.health())
    else:
        _print_json(adapters.assert_mock_only())
    return 0


def _run_identity_command(store: Store, args: argparse.Namespace) -> int:
    """Issue a local signed identity token.

    By default the token is written to an owner-only file so it does not leak
    through shell history or terminal scrollback. It is a local authentication
    credential, not an external SSO assertion.
    """
    import os

    system = build_mock_system(store, args.data_dir)
    authority = system["identity_authority"]
    if args.engagement_id is not None and store.get_engagement(
        args.engagement_id
    ) is None:
        _print_json({"error": "Engagement does not exist"})
        return 2
    output_value = args.output
    if output_value is None and not args.print_token:
        output_value = Path(args.data_dir).expanduser() / "identity.token"
    token = authority.issue(
        principal_id=args.principal,
        role=args.role,
        engagement_id=args.engagement_id,
        ttl_seconds=args.ttl_seconds,
    )
    if output_value is None:
        _print_json(
            {
                "status": "ISSUED",
                "principal_id": args.principal,
                "role": args.role,
                "engagement_id": args.engagement_id,
                "token": token,
                "note": (
                    "Token printed because --print-token was requested. It is a "
                    "local credential; prefer an owner-only file."
                ),
            }
        )
        return 0
    output = Path(output_value).expanduser()
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # O_EXCL-like intent without clobbering an unrelated file: refuse to
    # overwrite unless the caller asked, and never follow a symlink.
    if output.is_symlink():
        _print_json({"error": "Refusing to write a token through a symlink"})
        return 1
    if output.exists() and not args.force:
        _print_json(
            {
                "error": "Token file already exists; pass --force to replace it",
                "token_file": str(output),
            }
        )
        return 1
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(output, flags | nofollow, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(token + "\n")
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        output.unlink(missing_ok=True)
        raise
    # Enforce the mode even if the file pre-existed.
    os.chmod(output, 0o600)
    _print_json(
        {
            "status": "ISSUED",
            "principal_id": args.principal,
            "role": args.role,
            "engagement_id": args.engagement_id,
            "token_file": str(output),
            "note": "Token written to an owner-only file.",
        }
    )
    return 0


def _run_oast_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.oast import OastError, OastService

    action = str(getattr(args, "oast_action", "") or "")
    if action == "issue":
        try:
            token = OastService(store).issue_token(
                str(args.engagement_id),
                label=str(getattr(args, "label", "") or ""),
                ttl_seconds=int(getattr(args, "ttl_seconds", 3600)),
                base_url=str(getattr(args, "base_url", "") or ""),
            )
        except OastError as exc:
            print(f"error: {exc}", file=sys.stderr)
            _print_json({"error": str(exc)})
            return 2
        _print_json(token)
        return 0
    if action == "tokens":
        _print_json(OastService(store).list_tokens(str(args.engagement_id)))
        return 0
    if action == "callbacks":
        _print_json(
            OastService(store).list_callbacks(
                str(args.engagement_id),
                token_id=str(getattr(args, "token_id", "") or "") or None,
                limit=int(getattr(args, "limit", 100)),
            )
        )
        return 0
    if action == "serve":
        from research_core.evidence_crypto import (
            EncryptedEvidenceStore,
            EvidenceKeyManager,
        )

        resolved_root = args.data_dir.expanduser()
        evidence = EncryptedEvidenceStore(
            resolved_root / "evidence",
            store,
            EvidenceKeyManager(resolved_root / "keys"),
        )
        host = str(getattr(args, "host", "127.0.0.1") or "127.0.0.1")
        port = int(getattr(args, "port", 8888))
        if not 1 <= port <= 65535:
            print("error: OAST port must be between 1 and 65535", file=sys.stderr)
            _print_json({"error": "invalid OAST port"})
            return 2
        service = OastService(store, evidence_store=evidence)
        try:
            server = service.create_server(
                host=host,
                port=port,
                allow_non_loopback=bool(getattr(args, "allow_non_loopback", False)),
            )
        except OastError as exc:
            print(f"error: {exc}", file=sys.stderr)
            _print_json({"error": str(exc)})
            return 2
        bound_host, bound_port = server.server_address[:2]
        base = str(getattr(args, "base_url", "") or "").strip()
        if not base:
            display_host = "127.0.0.1" if bound_host in {"0.0.0.0", "::"} else bound_host
            base = f"http://{display_host}:{bound_port}"
        print(f"OAST callback receiver listening on {bound_host}:{bound_port}")
        print(f"Callback base URL: {base}/oast/<token>")
        print("Ctrl-C to stop.", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nstopped", flush=True)
        finally:
            server.server_close()
        return 0
    _print_json({"error": "unsupported oast action"})
    return 2


def _run_tools_command(store: Store, args: argparse.Namespace) -> int:
    """Inspect and call the shared tool/MCP catalog.

    A tool call here is the same central path a specialist or agent uses: the
    catalog authorizes, executes a local read-only tool, and audits. Authority
    comes from a signed identity token, never a caller-supplied permission list.
    External MCP stays disabled, so a denial is reported rather than converted
    to success.
    """
    from research_core.tool_catalog import ToolCall, ToolDenied, ToolDisabled

    system = build_mock_system(store, args.data_dir)
    catalog = system["tool_catalog"]
    authority = system["tool_authority"]
    if args.tools_action == "list":
        _print_json(catalog.catalog())
        return 0
    if args.tools_action == "boundary":
        _print_json(catalog.assert_mock_only())
        return 0
    arguments: dict[str, object] = {}
    for item in args.arguments or []:
        if "=" not in item:
            _print_json({"error": "arguments must be KEY=VALUE", "argument": item})
            return 2
        key, value = item.split("=", 1)
        arguments[key] = value
    identity_token = args.token_file.read_text(encoding="utf-8").strip()
    if args.tools_action == "grant":
        try:
            grant_id = catalog.issue_grant(
                identity_token=identity_token,
                engagement_id=args.engagement_id,
                tool_name=args.tool_name,
                arguments=arguments,
            )
        except ToolDisabled as exc:
            _print_json(
                {
                    "status": "DISABLED",
                    "tool_name": args.tool_name,
                    "reason": str(exc),
                    "external_effect": False,
                }
            )
            return 1
        except (ToolDenied, PermissionError) as exc:
            _print_json(
                {"status": "DENIED", "tool_name": args.tool_name, "reason": str(exc)}
            )
            return 1
        _print_json(
            {
                "status": "GRANTED",
                "tool_name": args.tool_name,
                "grant_id": grant_id,
                "pending_grants": authority.pending_count(),
            }
        )
        return 0
    granted = args.grant_id
    if not granted:
        # A CLI clean-run convenience: issue a scoped grant from the same signed
        # identity, then consume it immediately. The grant is still derived from
        # the role; it is not a caller-supplied permission set.
        try:
            granted = catalog.issue_grant(
                identity_token=identity_token,
                engagement_id=args.engagement_id,
                tool_name=args.tool_name,
                arguments=arguments,
            )
        except ToolDisabled as exc:
            _print_json(
                {
                    "status": "DISABLED",
                    "tool_name": args.tool_name,
                    "reason": str(exc),
                    "external_effect": False,
                }
            )
            return 1
        except (ToolDenied, PermissionError) as exc:
            _print_json(
                {"status": "DENIED", "tool_name": args.tool_name, "reason": str(exc)}
            )
            return 1
    try:
        result = catalog.call(
            ToolCall(
                engagement_id=args.engagement_id,
                tool_name=args.tool_name,
                purpose="researcher console tool call",
                authorization_reference="researcher-console",
                grant_id=granted,
                identity_token=identity_token,
                arguments=arguments,
            )
        )
    except ToolDisabled as exc:
        # Audit the denial shape, then report it. Never fabricate a result.
        _print_json(
            {
                "status": "DISABLED",
                "tool_name": args.tool_name,
                "reason": str(exc),
                "external_effect": False,
            }
        )
        return 1
    except ToolDenied as exc:
        _print_json({"status": "DENIED", "tool_name": args.tool_name, "reason": str(exc)})
        return 1
    _print_json(
        {
            "status": result.status,
            "tool_name": result.tool_name,
            "data": result.data,
            "external_effect": result.external_effect,
        }
    )
    return 0


def _run_mailbox_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    if args.mailbox_action == "list":
        _print_json(system["mailbox"].list_messages(args.engagement_id))
    elif args.mailbox_action == "aliases":
        _print_json(system["identities"].list_aliases(args.engagement_id))
    else:
        _print_json(system["test_accounts"].list_accounts(args.engagement_id))
    return 0


def _run_scheduler_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    scheduler = system["scheduler"]
    if args.scheduler_action == "status":
        _print_json(scheduler.status(args.engagement_id))
    elif args.scheduler_action == "enqueue":
        _print_json(
            scheduler.enqueue_campaign(
                args.engagement_id,
                max_rounds=args.max_rounds,
                max_actions=args.max_actions,
                total_action_budget=args.total_budget,
                dedup_key=args.dedup_key,
            )
        )
    elif args.scheduler_action == "cancel":
        _print_json(
            store.request_scheduler_job_cancellation(
                args.job_id,
                requested_by=args.by,
                reason=args.reason,
            )
        )
    else:
        _print_json(
            scheduler.run_once(
                owner_id=args.owner, lease_seconds=args.lease_seconds
            )
        )
    return 0


def _run_notification_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    if args.notification_action == "list":
        _print_json(
            system["notifications"].list(
                args.engagement_id,
                unacknowledged_only=args.unacknowledged,
            )
        )
    else:
        _print_json(
            system["notifications"].acknowledge(
                args.notification_id, acknowledged_by=args.by
            )
        )
    return 0


def _run_auth_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    auth = system["auth"]
    auth.ensure_seeded(args.engagement_id)
    if args.auth_action == "accounts":
        _print_json(auth.list_accounts(args.engagement_id))
    elif args.auth_action == "sessions":
        _print_json(auth.list_sessions(args.engagement_id))
    else:
        _print_json(auth.list_attempts(args.engagement_id))
    return 0


def _run_api_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    if args.api_action == "rest-matrix":
        _print_json(system["rest_api"].authorization_matrix(args.engagement_id))
    else:
        _print_json(system["graphql"].schema_summary())
    return 0


def _run_sensitive_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    if args.sensitive_action == "analyze":
        _print_json(system["sensitive_data"].analyze_context(args.engagement_id))
    else:
        _print_json(system["sensitive_data"].list_observations(args.engagement_id))
    return 0


def _run_stateful_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    stateful = system["stateful"]
    stateful.ensure_seeded(args.engagement_id)
    if args.stateful_action == "resources":
        _print_json(stateful.list_resources(args.engagement_id))
    elif args.stateful_action == "events":
        _print_json(stateful.list_workflow_events(args.engagement_id))
    elif args.stateful_action == "files":
        _print_json(stateful.list_files(args.engagement_id))
    else:
        _print_json(stateful.list_processing_jobs(args.engagement_id))
    return 0


def _run_coverage_registry_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    if args.coverage_action == "list":
        _print_json(system["coverage"].list_vectors())
        return 0
    if args.coverage_action == "show":
        _print_json(system["coverage"].get_vector(args.subclass_id))
        return 0
    if args.coverage_action == "links":
        _print_json(
            system["coverage"].evidence_links(
                args.subclass_id, engagement_id=args.engagement_id
            )
        )
        return 0
    _print_json(
        system["coverage"].update_capability(
            args.subclass_id,
            args.capability,
            args.status,
            provenance=args.provenance,
            rationale=args.rationale,
            updated_by=args.actor,
        )
    )
    return 0


def _run_playbooks_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    registry = system["playbooks"]
    if args.playbook_action == "list":
        _print_json(registry.list_playbooks())
        return 0
    if args.playbook_action == "sources":
        _print_json(registry.list_sources())
        return 0
    if args.playbook_action == "show":
        if args.version is None:
            _print_json(registry.latest_version(args.playbook_id))
        else:
            _print_json(registry.get_version(args.playbook_id, args.version))
        return 0
    if args.playbook_action == "transition":
        _print_json(
            registry.transition(
                args.playbook_id,
                args.version,
                args.target_status,
                actor=args.actor,
                role=args.role,
                rationale=args.rationale,
            )
        )
        return 0
    if args.playbook_action == "select":
        _print_json(
            registry.select(
                args.engagement_id,
                classification_ids=args.class_id + args.surface_id,
                technologies=args.technology,
                capabilities=args.capability,
            )
        )
        return 0
    _print_json(registry.list_overlays(args.engagement_id))
    return 0


def _run_methodology_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    agent = system["methodology_agent"]
    if args.methodology_action == "research":
        _print_json(
            agent.research(
                args.engagement_id,
                investigation_id=args.investigation,
                hypothesis_id=args.hypothesis,
                vulnerability_class=args.vulnerability_class,
            )
        )
        return 0
    if args.methodology_action == "hypotheses":
        _print_json(
            agent.propose_hypotheses(
                args.engagement_id,
                investigation_id=args.investigation,
            )
        )
        return 0
    _print_json(
        agent.suggest_test_plan_refinement(
            args.engagement_id, hypothesis_id=args.hypothesis
        )
    )
    return 0


def _run_knowledge_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.learning import LearningSystem

    if args.knowledge_action == "explain":
        item = store.get_knowledge_item(args.knowledge_id)
        if item is None:
            _print_json({"error": "Knowledge item does not exist"})
            return 2
        system = build_mock_system(store, args.data_dir)
        _print_json(system["learning_advisor"].explain(args.knowledge_id))
        return 0
    if args.knowledge_action == "recommend":
        system = build_mock_system(store, args.data_dir)
        _print_json(
            system["learning_advisor"].contextual_recommend(
                args.engagement_id,
                investigation_id=args.investigation,
                hypothesis_id=args.hypothesis,
                limit=args.limit,
            )
        )
        return 0
    if args.knowledge_action == "feedback":
        system = build_mock_system(store, args.data_dir)
        token = args.token_file.read_text(encoding="utf-8").strip()
        _print_json(
            system["intervention"].record_learning_feedback(
                args.engagement_id,
                token=token,
                knowledge_id=args.knowledge_id,
                decision=args.decision,
                reason=args.reason,
                investigation_id=args.investigation,
                hypothesis_id=args.hypothesis,
            )
        )
        return 0
    _print_json(
        LearningSystem(store).retrieve(
            args.engagement_id,
            args.query,
            layer=args.layer,
        )
    )
    return 0


def _run_full_demo(data_dir: Path) -> int:
    data_dir = data_dir.expanduser()
    store = Store(data_dir / "state.sqlite3")
    origin = "https://app.example.test"
    existing = store.list_engagements()
    if existing:
        engagement = existing[0]
    else:
        engagement = store.create_engagement(
            "Mock complete-system demonstration",
            [
                ScopeRule.from_origin(
                    origin,
                    path_prefix="/",
                    source_reference="deterministic local fixture; not a real authorization",
                )
            ],
        )
        store.activate_engagement(
            engagement.engagement_id,
            f"ACTIVATE {engagement.engagement_id}",
        )
        program = store.create_program(
            engagement.engagement_id,
            name="Local Mock Program",
            platform="local",
            source_reference="bundled deterministic fixture",
            roe={"mode": "mock-only", "allowed_origin": origin},
        )
        store.approve_program(str(program["program_id"]))

    system = build_mock_system(store, data_dir)
    orchestrator = system["orchestrator"]
    summary = orchestrator.run_mock_engagement(engagement.engagement_id)
    dashboard = system["dashboard"].summary(engagement.engagement_id)
    _print_json(
        {
            "engagement_id": engagement.engagement_id,
            "state": dashboard["engagement"]["state"],
            "counts": dashboard["counts"],
            "orchestration": {
                "investigations": summary.investigations,
                "hypotheses": summary.hypotheses,
                "test_attempts": summary.test_attempts,
                "findings": summary.findings,
                "reports": summary.reports,
                "awaiting_researcher": summary.awaiting_researcher,
                "notes": list(summary.notes),
            },
            "network_request_sent": False,
            "mode": "mock-only",
            "data_directory": str(data_dir.resolve()),
        }
    )
    return 0


def _public_operation_fields(operation: dict[str, object]) -> dict[str, object]:
    """Return minimized operation metadata; omit raw URL and Evidence content."""
    return {
        "operation_id": operation["operation_id"],
        "engagement_id": operation["engagement_id"],
        "method": operation["method"],
        "operation_class": operation["operation_class"],
        "execution_status": operation["execution_status"],
        "policy_outcome": operation["policy_outcome"],
        "evidence_id": operation["evidence_id"],
        "created_at": operation["created_at"],
        "last_transition_at": operation.get("last_transition_at"),
    }


def _print_json(value: object) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def _run_demo(data_dir: Path) -> int:
    data_dir = data_dir.expanduser()
    store = Store(data_dir / "state.sqlite3")
    rule = ScopeRule.from_origin(
        "https://app.example.test",
        source_reference="bundled synthetic fixture; not a real authorization",
    )
    engagement = store.create_engagement("Synthetic local demonstration", [rule])
    store.activate_engagement(
        engagement.engagement_id,
        f"ACTIVATE {engagement.engagement_id}",
    )

    policy = PolicyEngine(store)
    gateway = RequestPolicyGateway(store, policy)
    evidence_store = EvidenceStore(data_dir / "evidence", store)
    execution = ExecutionEngine(
        store=store,
        evidence_store=evidence_store,
        gateway=gateway,
        runtime=MockRuntime(),
    )
    result = execution.execute(
        OperationIntent(
            engagement_id=engagement.engagement_id,
            method="GET",
            url="https://app.example.test/health",
            operation_class=OperationClass.READ_ONLY,
            purpose="Demonstrate the local mock-only enforcement path.",
        )
    )
    print(
        json.dumps(
            {
                "engagement_id": engagement.engagement_id,
                "execution_status": result.status.value,
                "policy_outcome": result.policy_decision.outcome.value,
                "scope_status": result.policy_decision.scope_status.value,
                "evidence_id": result.evidence_id,
                "evidence_sha256": result.evidence_sha256,
                "network_request_sent": False,
                "data_directory": str(data_dir.resolve()),
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":  # pragma: no cover - process entry point
    # Without this guard, `python -m research_core.cli demo` imported the module,
    # called nothing, and exited 0: a silent no-op that looks like success. The
    # documented entry point is `python -m research_core` (see __main__.py), but
    # having the module runnable too removes the foot-gun.
    raise SystemExit(main())
