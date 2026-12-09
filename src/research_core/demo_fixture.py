"""A demonstration engagement that looks like a system at work.

This is a *demo fixture*, and everything it produces lives in a separate data directory
and is labelled as such. It exists so the Dashboard can be inspected against a system
that is doing something, rather than an empty engagement: running agents, work in
flight, evidence arriving, findings under review.

What makes it look live
-----------------------

The mock lifecycle produces a complete investigation but ends `AWAITING_RESEARCHER`
with every task finished, which is the correct end state and a dull thing to look at.
So this fixture adds:

* agent tasks in states a running system actually has -- RUNNING, QUEUED, BLOCKED,
  DONE, FAILED -- with real roles from the roster and real objectives;
* evidence of several kinds, including browser captures and HTTP exchanges;
* hypotheses across the lifecycle, not all in one state, so the board has branches
  that are open, verified and rejected;
* a live event stream the Dashboard can subscribe to, driven by a writer that keeps
  appending as the session runs.

The last one matters for testing: a Dashboard that claims to be live should be
demonstrably receiving events. `--live` starts a background writer that records a
plausible event every few seconds, so the connection indicator has something to show
and a stalled stream is visible as a stall.

Every record here is synthetic and says so in its title or description. Nothing is a
claim about a real target.
"""
from __future__ import annotations

import json
import random
import sys
import tempfile
import threading
import time
from pathlib import Path

from research_core.domain import ScopeRule  # noqa: E402
from research_core.factory import build_mock_system  # noqa: E402
from research_core.store import Store  # noqa: E402

# Roles the roster actually has, so the Agent Control Centre shows real specialists
# rather than invented ones.
AGENT_WORK = [
    ("RECON", "map_surface", {"target": "app.example.test", "objective": "Enumerate authenticated routes"}),
    ("HUNTING", "hunt_class", {"target": "account profile", "objective": "Test object-level authorization on /api/accounts"}),
    ("HUNTING", "hunt_class", {"target": "file attachments", "objective": "Probe upload validation and storage paths"}),
    ("VERIFICATION", "verify_claim", {"target": "hunting/clm-4471", "objective": "Re-derive the boundary breach from the recorded exchange"}),
    ("CRITIC", "challenge_finding", {"target": "finding/3", "objective": "Check whether the impact survives a stricter reading"}),
    ("REPORTING", "draft_report", {"target": "finding/1", "objective": "Draft the report body from verified evidence"}),
    ("LEARNING", "extract_lesson", {"target": "investigation/2", "objective": "What generalised from the tenant-boundary thread"}),
    ("BLIND_SPOT_RESEARCH", "research_gap", {"target": "cache", "objective": "Cache behaviour was never examined"}),
    ("EXECUTION", "execute_plan", {"target": "plan/17", "objective": "Run the differential with the second account"}),
    ("METHODOLOGY_RESEARCH", "study_technique", {"target": "graphql batching", "objective": "Assess cost-bypass applicability"}),
    ("CROSS_AGENT_SYNTHESIS", "synthesise", {"target": "threads/1-4", "objective": "Two findings share a missing middleware"}),
    ("ORCHESTRATOR", "plan_engagement", {"target": "engagement", "objective": "Decide the next wave of hypotheses"}),
]

# A plausible spread of states, weighted towards things in flight: the point is to
# see the control centre with work happening, not a wall of completed rows.
STATE_PLAN = [
    "RUNNING", "RUNNING", "QUEUED", "RUNNING", "BLOCKED",
    "COMPLETED", "COMPLETED", "QUEUED", "COMPLETED", "RUNNING", "BLOCKED", "COMPLETED",
]

EVENT_SCRIPT = [
    ("RECON_RESULT_RECORDED", "asset", "Live probe: /api/v2/accounts returned 200"),
    ("HYPOTHESIS_PROPOSED", "hypothesis", "Object-level authorization on /api/v2/accounts"),
    ("EVIDENCE_CAPTURED", "evidence", "Cross-account read: account 8812 returned account 4417"),
    ("AGENT_TASK_PROGRESS", "task", "VERIFICATION re-deriving the boundary breach"),
    ("LEAD_PROMOTED", "lead", "Tenant boundary confirmed to hold across two roles"),
    ("CRITIC_OBJECTION_RAISED", "objection", "Impact depends on whether the second account is co-tenant"),
    ("AGENT_TASK_COMPLETED", "task", "REPORTING drafted the body for finding/1"),
    ("BROWSER_OBSERVATION", "evidence", "Client-rendered settings page exposed a hidden admin panel"),
    ("REPORT_READINESS_CHANGED", "report", "Report 1 is now READY"),
    ("HYPOTHESIS_REJECTED", "hypothesis", "Cache deception does not apply: no shared cache"),
]


def seed(root: Path, *, lifecycle: bool = True) -> dict[str, object]:
    root.mkdir(parents=True, exist_ok=True)
    root.chmod(0o700)
    store = Store(root / "state.sqlite3")
    origin = "https://app.example.test"
    engagement = store.create_engagement(
        "ACME Bug Bounty (demo)",
        [
            ScopeRule.from_origin(
                origin,
                path_prefix="/",
                source_reference="synthetic demo fixture; not a real authorization",
            )
        ],
    )
    engagement_id = engagement.engagement_id
    store.activate_engagement(engagement_id, f"ACTIVATE {engagement_id}")
    program = store.create_program(
        engagement_id,
        name="ACME Synthetic Program",
        platform="local",
        source_reference="synthetic demo fixture",
        roe={"mode": "mock-only", "allowed_origin": origin},
    )
    store.approve_program(str(program["program_id"]))

    system = build_mock_system(store, root)
    if lifecycle:
        print("running the mock lifecycle (this is the slow part)...", flush=True)
        system["orchestrator"].run_mock_engagement(engagement_id)

    # A running engagement, so the Dashboard is not showing an end state.
    current = store.get_engagement(engagement_id)
    if current is not None and current.state.value == "AWAITING_RESEARCHER":
        store.resume_engagement(engagement_id, reason="demo: continue investigating")

    _seed_agent_work(store, engagement_id)
    _seed_events(store, engagement_id)
    system["dashboard"].session_binder.bind_launch_session(engagement_id)
    return {"store": store, "system": system, "engagement_id": engagement_id}


def _seed_agent_work(store: Store, engagement_id: str) -> None:
    """Agent tasks across the states a running system really has."""
    for (role, task_type, payload), state in zip(AGENT_WORK, STATE_PLAN):
        task = store.create_agent_task(
            engagement_id, role=role, task_type=task_type, task_input=payload
        )
        task_id = str(task["task_id"])
        if state == "QUEUED":
            continue
        if state == "COMPLETED":
            store.update_agent_task(
                task_id,
                state="COMPLETED",
                output={"result": "completed", "note": "demo fixture"},
            )
            continue
        if state == "RUNNING":
            store.update_agent_task(task_id, state="RUNNING", output={})
            continue
        if state == "BLOCKED":
            # A system block, not a human pause: the control centre must distinguish
            # them, and one of each is more useful to look at than two of the same.
            store.update_agent_task(
                task_id,
                state="BLOCKED",
                output={"blocked_reason": "awaiting a second test account"},
            )


def _seed_events(store: Store, engagement_id: str) -> None:
    now = int(time.time())
    for index, (event_type, aggregate, detail) in enumerate(EVENT_SCRIPT):
        store.publish_event(
            engagement_id,
            event_type=event_type,
            aggregate_type=aggregate,
            aggregate_id=f"demo-{index}",
            payload={"detail": detail, "synthetic": True, "sequence": index},
        )
    _ = now


def live_writer(store: Store, engagement_id: str, *, interval: float = 3.0) -> threading.Thread:
    """Keep recording events, so a live Dashboard has something to receive.

    A demo whose stream is silent cannot distinguish "connected and quiet" from
    "disconnected and stale", which is the one thing the live indicator exists to
    tell apart. This writes a plausible event every few seconds.
    """

    def run() -> None:
        rng = random.Random(20261209)
        sequence = len(EVENT_SCRIPT)
        while True:
            time.sleep(interval)
            try:
                event_type, aggregate, detail = rng.choice(EVENT_SCRIPT)
                store.publish_event(
                    engagement_id,
                    event_type=event_type,
                    aggregate_type=aggregate,
                    aggregate_id=f"demo-live-{sequence}",
                    payload={
                        "detail": detail,
                        "synthetic": True,
                        "sequence": sequence,
                        "live": True,
                    },
                )
                sequence += 1
            except Exception:
                # The demo writer must never take the console down.
                return

    thread = threading.Thread(target=run, name="zetsu-demo-events", daemon=True)
    thread.start()
    return thread


def describe(store: Store, engagement_id: str) -> str:
    counts = {
        "assets": len(store.list_assets(engagement_id)),
        "features": len(store.list_features(engagement_id)),
        "hypotheses": len(store.list_hypotheses(engagement_id)),
        "evidence": len(store.list_evidence(engagement_id)),
        "findings": len(store.list_findings(engagement_id)),
        "reports": len(store.list_reports(engagement_id)),
        "tasks": len(store.list_agent_tasks(engagement_id)),
    }
    return json.dumps(counts, indent=2)


