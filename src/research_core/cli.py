"""Small local CLI for the mock-only foundation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from research_core.domain import OperationClass, OperationIntent, ScopeRule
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

    class_coverage_parser = subparsers.add_parser(
        "class-coverage", help="drive every representable subclass through the runtime"
    )
    class_coverage_parser.add_argument("engagement_id")
    class_coverage_parser.add_argument(
        "--class-key", action="append", dest="class_keys"
    )
    _add_data_dir(class_coverage_parser)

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
    tools_call.add_argument("--permission", action="append", dest="permissions")
    tools_call.add_argument(
        "--argument", action="append", dest="arguments", default=[]
    )
    _add_data_dir(tools_call)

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
    web_serve.add_argument("--port", type=int, default=8765)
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
        from research_core.health import SystemHealthService
        from research_core.factory import build_mock_system

        system = build_mock_system(store, args.data_dir)
        _print_json(
            SystemHealthService(store, args.data_dir, system).summary()
        )
        return 0
    if args.command == "approvals":
        return _run_approvals_command(store, args)
    if args.command == "reports":
        return _run_reports_command(store, args)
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
    if args.command == "coverage":
        return _run_coverage_command(store, args)
    if args.command == "class-coverage":
        return _run_class_coverage_command(store, args)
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
    if args.command == "taxonomy":
        return _run_taxonomy_command(store, args)
    if args.command == "coverage-registry":
        return _run_coverage_registry_command(store, args)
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
        return _run_web_command(store, args)
    return 2


def _add_data_dir(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=Path.home() / ".local" / "share" / "zetsu",
        help="local state/evidence directory (default: ~/.local/share/zetsu)",
    )


def _run_engagement_command(store: Store, args: argparse.Namespace) -> int:
    action = args.engagement_action
    if action == "create":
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
        engagement = store.await_researcher(args.engagement_id, reason=args.reason)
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


def _run_reports_command(store: Store, args: argparse.Namespace) -> int:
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
    _print_json(service.inspect(args.checkpoint_id))
    return 0


def _run_assets_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.prioritization import AssetPrioritizer

    _print_json(AssetPrioritizer(store).rank(args.engagement_id))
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


def _run_web_command(store: Store, args: argparse.Namespace) -> int:
    from research_core.web_ui import WebControlCenter

    system = build_mock_system(store, args.data_dir)
    server = WebControlCenter(system, store).create_server(port=args.port)
    host, port = server.server_address
    print(f"Zetsu loopback control center: http://{host}:{port}/")
    print("Press Ctrl-C to stop. No external listener is opened.")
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
    _print_json(
        system["taxonomy"].classify_entity(
            args.engagement_id,
            entity_type=args.entity_type,
            entity_id=args.entity_id,
            entry_ids=args.entry_ids,
            provenance="cli-taxonomy-classification",
        )
    )
    return 0


def _run_handoff_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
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


def _run_tools_command(store: Store, args: argparse.Namespace) -> int:
    """Inspect and call the shared tool/MCP catalog.

    A tool call here is the same central path a specialist or agent uses: the
    catalog authorizes, executes a local read-only tool, and audits. External MCP
    stays disabled, so a denial is reported rather than converted to success.
    """
    from research_core.tool_catalog import ToolCall, ToolDenied, ToolDisabled

    system = build_mock_system(store, args.data_dir)
    catalog = system["tool_catalog"]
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
    try:
        result = catalog.call(
            ToolCall(
                engagement_id=args.engagement_id,
                tool_name=args.tool_name,
                purpose="researcher console tool call",
                authorization_reference="researcher-console",
                granted_permissions=frozenset(args.permissions or ()),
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


def _run_research_command(store: Store, args: argparse.Namespace) -> int:
    system = build_mock_system(store, args.data_dir)
    if args.research_action == "needs":
        _print_json(system["research_workflow"].list_needs(args.engagement_id))
    else:
        _print_json(system["research_workflow"].list_proposals(args.engagement_id))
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
