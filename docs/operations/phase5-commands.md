# Phase 5 Operations Runbook

All commands are local and Mock-Only. Set `PYTHONPATH=src` and a private
`--data-dir` outside Git.

## Requirement registry

```sh
PYTHONPATH=src python3 scripts/architecture_registry.py --check
PYTHONPATH=src python3 scripts/architecture_registry.py --write
```

## Bounded campaign loop

```sh
python -m research_core campaign loop-status <engagement-id> --data-dir <dir>
python -m research_core campaign loop-run <engagement-id> \
  --max-rounds 3 --max-actions 5 --total-budget 15 --data-dir <dir>
python -m research_core campaign loop-pause <engagement-id> --data-dir <dir>
python -m research_core campaign loop-resume <engagement-id> --data-dir <dir>
python -m research_core campaign loop-stop <engagement-id> --data-dir <dir>
```

The loop stops on max rounds, action budget, kill switch, pause,
`AWAITING_RESEARCHER`, missing/stale handoff, pending approval, approval-required
plans, blocked rounds, or no progress. In-flight operations become
`RECOVERY_REQUIRED`; they are never replayed automatically.

## Adapter and Mock-Exit boundary

```sh
python -m research_core adapters health --data-dir <dir>
python -m research_core adapters boundary --data-dir <dir>
```

The default selections are mock adapters. Production adapters are
`REAL_ADAPTER_AVAILABLE_BUT_DISABLED` or `REAL_ADAPTER_CONFIGURED` and cannot
execute.

## Mailbox and controlled accounts

```sh
python -m research_core mailbox list <engagement-id> --data-dir <dir>
python -m research_core mailbox aliases <engagement-id> --data-dir <dir>
python -m research_core mailbox accounts <engagement-id> --data-dir <dir>
```

Listings show metadata and secret handles, never secret values or credential
hashes.

## Dashboard and web control center

```sh
python -m research_core dashboard summary <engagement-id> --data-dir <dir>
python -m research_core web serve --data-dir <dir>   # loopback only
```

Web commands include `campaign pause`, `campaign resume`, `campaign stop`, and
`reprioritize <hypothesis-id>`. They require an authenticated durable researcher
session and CSRF token.

## Recovery

```sh
python -m research_core checkpoints create <engagement-id> --data-dir <dir>
python -m research_core checkpoints inspect <checkpoint-id> --data-dir <dir>
python -m research_core recovery run <engagement-id> --data-dir <dir>
```

Checkpoint restoration verifies campaigns, handoffs, loops, tasks,
investigations, hypotheses, offsets, and Evidence availability. It does not
replay operations. Use the encrypted Evidence backup/restore path for missing
payload recovery.

## Phase 6 durable scheduler and notifications

```sh
python -m research_core scheduler enqueue <engagement-id> \
  --max-rounds 3 --max-actions 5 --total-budget 15 --data-dir <dir>
python -m research_core scheduler status <engagement-id> --data-dir <dir>
python -m research_core scheduler run-once --owner local-worker --data-dir <dir>
python -m research_core notifications list <engagement-id> --data-dir <dir>
python -m research_core notifications ack <notification-id> --by local-researcher --data-dir <dir>
```

Scheduler jobs are lease-based and persistent. A stale lease can be reclaimed;
completed jobs are not duplicated. Notifications are persistent and
acknowledgeable. `run-once` executes at most one claimed job; a future service
supervisor may invoke it or use `DurableSchedulerService.run_forever` with an
explicit stop event.
