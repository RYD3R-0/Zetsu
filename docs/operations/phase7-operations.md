# Phase 7 Operations

Zetsu is a local-first, Mock-Only application. Do not point it at a live target.

## Install and start

```sh
python3 --version          # 3.12+
./scripts/zetsu health --data-dir /tmp/zetsu-local
```

The launcher sets `PYTHONPATH=src` and invokes `python3 -m research_core`.
Data directories must be private (owner-only) and outside Git.

## Create and run a local Engagement

```sh
./scripts/zetsu engagement create \
  --name "Local review" \
  --scope-origin "https://app.example.test" \
  --source-reference "researcher-reviewed program scope" \
  --data-dir /tmp/zetsu-local
./scripts/zetsu engagement activate <engagement-id> --data-dir /tmp/zetsu-local
./scripts/zetsu full-demo --data-dir /tmp/zetsu-local
```

## Researcher interfaces

```sh
./scripts/zetsu dashboard summary <engagement-id> --data-dir /tmp/zetsu-local
./scripts/zetsu web serve --port 8765 --data-dir /tmp/zetsu-local
```

The web server binds loopback only, requires a durable researcher identity/session,
and enforces CSRF. It is not a multi-user public server.

## Scheduler

```sh
./scripts/zetsu scheduler enqueue <engagement-id> \
  --max-rounds 3 --max-actions 5 --total-budget 15 --data-dir /tmp/zetsu-local
./scripts/zetsu scheduler status <engagement-id> --data-dir /tmp/zetsu-local
./scripts/zetsu scheduler run-once --owner local-worker --data-dir /tmp/zetsu-local
./scripts/zetsu scheduler cancel <job-id> --by local-researcher --data-dir /tmp/zetsu-local
```

Jobs are persisted with leases and heartbeats. Use the `DurableSchedulerService.run_forever`
worker with an explicit stop event for a local service supervisor. No external
daemon is installed.

## Notifications

```sh
./scripts/zetsu notifications list <engagement-id> --unacknowledged --data-dir /tmp/zetsu-local
./scripts/zetsu notifications ack <notification-id> --by local-researcher --data-dir /tmp/zetsu-local
```

## Backup, restore, checkpoints

```sh
./scripts/zetsu checkpoints create <engagement-id> --data-dir /tmp/zetsu-local
./scripts/zetsu checkpoints inspect <checkpoint-id> --data-dir /tmp/zetsu-local
./scripts/zetsu recovery run <engagement-id> --data-dir /tmp/zetsu-local
```

Evidence backup/restore uses the encrypted local backup APIs. Checkpoint restore
never replays execution effects.

## Shutdown and health

- Stop the web process with Ctrl-C.
- Stop any scheduler worker through its stop event.
- `./scripts/zetsu health --data-dir <dir>` reports database/schema, Evidence root,
  Mock-Only adapter state, and live-adapter status.

## Disabled integrations

DNS, live browser, IMAP/mailbox, external account provider, external model
provider, external research, MCP, external Evidence storage, and report
submission remain disabled. Configuring one does not authorize live use.

## Playbooks

```sh
./scripts/zetsu playbooks sources --data-dir /tmp/zetsu-local
./scripts/zetsu playbooks list --data-dir /tmp/zetsu-local
./scripts/zetsu playbooks show <playbook-id> --data-dir /tmp/zetsu-local
./scripts/zetsu playbooks transition <playbook-id> <version> REVIEWED \
  --actor local-reviewer --role REVIEWER --rationale "reviewed" --data-dir /tmp/zetsu-local
./scripts/zetsu playbooks transition <playbook-id> <version> APPROVED \
  --actor local-approver --role APPROVER --rationale "approved" --data-dir /tmp/zetsu-local
./scripts/zetsu playbooks select <engagement-id> AZ-01 --data-dir /tmp/zetsu-local
```

Only an APPROVER may approve/deprecate. No Playbook is auto-approved. Source
content remains local-only; no external fetch is performed.
