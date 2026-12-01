"""Small local CLI for the mock-only foundation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.execution import ExecutionEngine, MockRuntime
from research_core.policy import PolicyEngine, RequestPolicyGateway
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

    args = parser.parse_args(argv)

    if args.command == "demo":
        return _run_demo(args.data_dir)
    store = Store(args.data_dir / "state.sqlite3")
    if args.command == "engagement":
        return _run_engagement_command(store, args)
    if args.command == "control":
        return _run_control_command(store, args)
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
