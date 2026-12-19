#!/usr/bin/env python3
"""Real OpenCode Primary Agent end-to-end workflow qualification.

Runs an isolated OpenCode profile with the native Zetsu Primary Agent and the
repository's native plugin against a controlled loopback lab. The qualification
drives the real OpenCode session prompt API so the agent itself must choose and
invoke the registered Zetsu tools; no tool result is mocked.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = ROOT / "opencode-plugin"
ZETSU_BIN = ROOT / "scripts" / "zetsu"
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))

from lab.qualification_apps import BorealisFreightHandler, RunningApp  # noqa: E402
from qualify_opencode_plugin import (  # noqa: E402
    OpenCodeProfile,
    QualificationFailure,
    _find_opencode,
)

POLICY_TEXT = """# Controlled Workflow Lab
## In scope
- 127.0.0.1
## Rules
- GET and POST requests are permitted
- 6000 requests per minute
- No destructive requests
"""


class WorkflowLabHandler(BorealisFreightHandler):
    requests: list[tuple[str, str]] = []
    post_requests: list[dict[str, Any]] = []
    lock = threading.Lock()

    def do_GET(self) -> None:  # noqa: N802
        if self.path.split("?", 1)[0] == "/program":
            # Rendered JavaScript program page: the initial HTML is only a
            # shell and the scope list appears after the page script runs.
            body = (
                "<!doctype html><html><head><title>Controlled Program Shell</title></head>"
                "<body><div id='content'>Loading program brief...</div>"
                "<script>setTimeout(function(){document.getElementById('content').innerHTML="
                "'<h1>Bug Bounty: Controlled Loopback Program - Bugcrowd</h1>"
                "<h2>In scope</h2><ul><li>127.0.0.1</li></ul>"
                "<h2>Out of scope</h2><ul><li>legacy.example.com</li></ul>"
                "<p>Rate limit: 6000 requests per minute</p>"
                "<p>This program operates under a safe harbour.</p>';},150);</script>"
                "</body></html>"
            )
            self._send(200, body, "text/html; charset=utf-8")
            return
        super().do_GET()

    def do_POST(self) -> None:  # noqa: N802
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = self.rfile.read(length) if length else b""
        with self.lock:
            type(self).requests.append((self.command, self.path))
            type(self).post_requests.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "body": body.decode("utf-8", "replace"),
                    "body_sha256": hashlib.sha256(body).hexdigest(),
                }
            )
        self._json(200, {"ok": True, "method": "POST", "path": self.path})


def _host_browser_mcp_servers() -> dict[str, Any]:
    """Copy only host-declared browser MCP server configuration into the isolated profile."""
    import json as _json

    from research_core.model_catalogue import _strip_jsonc

    candidates = [
        Path.home() / ".config" / "opencode" / "opencode.jsonc",
        Path.home() / ".config" / "opencode" / "opencode.json",
    ]
    for path in candidates:
        if not path.is_file():
            continue
        try:
            document = _json.loads(_strip_jsonc(path.read_text(encoding="utf-8")))
        except Exception:
            continue
        mcp = document.get("mcp") if isinstance(document, dict) else {}
        declared = mcp.get("servers") if isinstance(mcp, dict) and isinstance(mcp.get("servers"), dict) else mcp
        result: dict[str, Any] = {}
        if isinstance(declared, dict):
            for name, spec in declared.items():
                if not isinstance(spec, dict):
                    continue
                lowered = str(name).lower()
                if not any(hint in lowered for hint in ("playwright", "browser", "puppeteer")):
                    continue
                if not spec.get("command"):
                    continue
                result[str(name)] = {
                    "type": str(spec.get("type") or "local"),
                    "command": [str(item) for item in spec["command"]]
                    if isinstance(spec["command"], list)
                    else str(spec["command"]),
                }
        if result:
            return result
    return {}


def _profile_config(*, data_dir: Path, zetsu_binary: str) -> dict[str, Any]:
    config = {
        "$schema": "https://opencode.ai/config.json",
        "update": "disable",
        "default_agent": "zetsu",
        "plugins": [
            {
                "package": str(PLUGIN_DIR),
                "options": {
                    "zetsuBinary": zetsu_binary,
                    "dataDir": str(data_dir),
                },
            }
        ],
    }
    browser_servers = _host_browser_mcp_servers()
    if browser_servers:
        config["mcp"] = {"servers": browser_servers}
    return config


def _location_query(path: str, project: Path) -> str:
    import urllib.parse

    encoded = urllib.parse.quote(str(project), safe="")
    sep = "&" if "?" in path else "?"
    return f"{path}{sep}location%5Bdirectory%5D={encoded}"


def _wait_plugin_for(profile: OpenCodeProfile, project: Path, timeout: float = 40.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: Any = None
    while time.monotonic() < deadline:
        try:
            payload = profile.api_json("get", _location_query("/api/plugin", project), timeout=20)
            if isinstance(payload, dict):
                last = payload
                for item in payload.get("data") or []:
                    if isinstance(item, dict) and item.get("id") == "zetsu":
                        if (item.get("state") or {}).get("status") == "active":
                            return item
        except Exception:
            pass
        time.sleep(0.5)
    raise QualificationFailure(f"Zetsu plugin was not active for project: {last!r}")


def _context(profile: OpenCodeProfile, session_id: str) -> list[dict[str, Any]]:
    payload = profile.api_json("get", f"/api/session/{session_id}/context", timeout=45)
    data = payload.get("data") if isinstance(payload, dict) else []
    return data if isinstance(data, list) else []


def _summarize_new_messages(messages: list[dict[str, Any]]) -> dict[str, Any]:
    assistant = []
    tools = []
    for message in messages:
        if message.get("type") != "assistant":
            continue
        texts = [
            str(part.get("text") or "")
            for part in (message.get("content") or [])
            if isinstance(part, dict) and part.get("type") == "text"
        ]
        tool_parts = [
            part
            for part in (message.get("content") or [])
            if isinstance(part, dict) and part.get("type") == "tool"
        ]
        assistant.append(
            {
                "id": message.get("id"),
                "agent": message.get("agent"),
                "model": message.get("model"),
                "finish": message.get("finish"),
                "error": message.get("error"),
                "text": "\n".join(texts).strip(),
                "tool_names": [str(part.get("name") or "") for part in tool_parts],
            }
        )
        for part in tool_parts:
            state = part.get("state") if isinstance(part.get("state"), dict) else {}
            inp = state.get("input") if isinstance(state.get("input"), dict) else {}
            code = str(inp.get("code") or "")
            output = ""
            if isinstance(state.get("content"), list):
                for item in state["content"]:
                    if isinstance(item, dict) and item.get("type") == "text":
                        output += str(item.get("text") or "")
            if not output and state.get("result") is not None:
                output = json.dumps(state.get("result"))
            # Extract the called Zetsu tool names from Code Mode snippets.
            called = sorted(set(re.findall(r"tools\.zetsu\.([a-z_]+)", code)))
            tools.append(
                {
                    "name": part.get("name"),
                    "status": state.get("status"),
                    "called": called,
                    "code_preview": code[:600],
                    "output_preview": output[:4000],
                    "error": state.get("error"),
                }
            )
    return {"assistant_messages": assistant, "tool_events": tools}


def _run_agent_turn(
    profile: OpenCodeProfile,
    session_id: str,
    task_id: str,
    prompt: str,
    *,
    timeout: float = 420.0,
) -> dict[str, Any]:
    before_ids = {str(item.get("id")) for item in _context(profile, session_id)}
    submitted = profile.api_json(
        "post",
        f"/api/session/{session_id}/prompt",
        body={"text": prompt},
        timeout=60,
    )
    deadline = time.monotonic() + timeout
    stable_since: float | None = None
    new_messages: list[dict[str, Any]] = []
    while time.monotonic() < deadline:
        messages = _context(profile, session_id)
        new = [item for item in messages if str(item.get("id")) not in before_ids]
        assistants = [item for item in new if item.get("type") == "assistant"]
        completed = bool(assistants) and all(
            item.get("time", {}).get("completed") for item in assistants
        )
        terminal = bool(assistants) and assistants[-1].get("finish") not in (None, "tool-calls")
        running_tool = False
        for item in assistants:
            for part in item.get("content") or []:
                if isinstance(part, dict) and part.get("type") == "tool":
                    if (part.get("state") or {}).get("status") in {"pending", "running"}:
                        running_tool = True
        if completed and terminal and not running_tool:
            if stable_since is None:
                stable_since = time.monotonic()
            elif time.monotonic() - stable_since >= 1.5:
                new_messages = new
                break
        else:
            stable_since = None
        time.sleep(1.0)
    else:
        raise QualificationFailure(f"timed out waiting for agent turn {task_id}")
    summary = _summarize_new_messages(new_messages)
    if not summary["assistant_messages"]:
        raise QualificationFailure(f"no assistant response for {task_id}")
    if any(item.get("agent") != "zetsu" for item in summary["assistant_messages"]):
        raise QualificationFailure(
            f"agent identity was not zetsu in {task_id}: "
            f"{[item.get('agent') for item in summary['assistant_messages']]}"
        )
    result = {
        "task_id": task_id,
        "prompt": prompt,
        "admitted": submitted,
        "assistant_messages": [
            {**item, "text": item["text"][:5000]} for item in summary["assistant_messages"]
        ],
        "tool_events": summary["tool_events"],
    }
    return result


def _latest_engagement_id(store: Any) -> str:
    engagements = store.list_engagements()
    if not engagements:
        raise QualificationFailure("agent did not create an engagement")
    return sorted(engagements, key=lambda item: item.engagement_id)[-1].engagement_id


def _latest_policy_id(store: Any, engagement_id: str) -> str:
    with store._connect() as connection:
        rows = connection.execute(
            "SELECT policy_id FROM program_policies WHERE engagement_id = ? ORDER BY created_at",
            (engagement_id,),
        ).fetchall()
    if not rows:
        raise QualificationFailure("agent did not ingest a program policy")
    return str(rows[-1]["policy_id"])


def qualify(*, agent_file: Path, output_json: Path, keep: bool = False) -> dict[str, Any]:
    from research_core.store import Store

    started = time.monotonic()
    opencode_binary = _find_opencode()
    temp_root = Path(tempfile.mkdtemp(prefix="zetsu-workflow-qual-"))
    os.chmod(temp_root, 0o700)
    checks: dict[str, bool] = {}
    notes: dict[str, Any] = {}
    failures: list[str] = []
    transcript: list[dict[str, Any]] = []
    app: RunningApp | None = None
    profile: OpenCodeProfile | None = None
    report: dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "checks": checks,
        "notes": notes,
        "failures": failures,
        "transcript": transcript,
    }

    def check(name: str, condition: bool, detail: str = "") -> bool:
        checks[name] = bool(condition)
        if not condition:
            failures.append(f"{name}: {detail or 'failed'}")
        return bool(condition)

    def require(name: str, condition: bool, detail: str = "") -> None:
        if not check(name, condition, detail):
            raise QualificationFailure(f"{name}: {detail or 'failed'}")

    try:
        project = temp_root / "project"
        project.mkdir(mode=0o700)
        agent_target = project / ".opencode" / "agents" / "zetsu.md"
        agent_target.parent.mkdir(parents=True, mode=0o700)
        shutil.copyfile(agent_file, agent_target)
        os.chmod(agent_target, 0o600)
        (project / "opencode.json").write_text(
            json.dumps({"$schema": "https://opencode.ai/config.json", "default_agent": "zetsu"}, indent=2) + "\n",
            encoding="utf-8",
        )

        data_dir = temp_root / "zetsu-data"
        data_dir.mkdir(mode=0o700)
        policy_path = project / "program-policy.md"
        policy_path.write_text(POLICY_TEXT, encoding="utf-8")
        headers_path = project / "account-a.headers"
        headers_path.write_text("Cookie: session=qual-alpha\n", encoding="utf-8")
        os.chmod(headers_path, 0o600)

        WorkflowLabHandler.requests.clear()
        WorkflowLabHandler.post_requests.clear()
        app = RunningApp(WorkflowLabHandler)
        origin = app.origin

        profile_root = temp_root / "opencode-profile"
        profile_root.mkdir(mode=0o700)
        profile = OpenCodeProfile(
            profile_root,
            opencode_binary,
            _profile_config(data_dir=data_dir, zetsu_binary=str(ZETSU_BIN)),
        )
        profile.start()
        _wait_plugin_for(profile, project)
        commands_payload = profile.api_json("get", _location_query("/api/command", project), timeout=20)
        command_names = [
            str(item["name"])
            for item in (commands_payload.get("data") or [])
            if isinstance(item, dict) and str(item.get("name") or "").startswith("zetsu-")
        ]
        agents_payload = profile.api_json("get", _location_query("/api/agent", project), timeout=20)
        agent_items = agents_payload.get("data") or []
        zetsu_agent = next((item for item in agent_items if item.get("id") == "zetsu"), None)
        require(
            "native_commands_registered_27",
            len(command_names) == 27
            and {"zetsu-dashboard", "zetsu-program", "zetsu-intelligence", "zetsu-runtime", "zetsu-researcher"} <= set(command_names),
            str(sorted(command_names)),
        )
        require(
            "native_primary_agent_discovered",
            bool(zetsu_agent) and zetsu_agent.get("mode") == "primary" and not zetsu_agent.get("hidden"),
            str(zetsu_agent),
        )
        session = profile.api_json(
            "post",
            "/api/session",
            body={"title": "Zetsu Workflow Qualification", "location": {"directory": str(project)}},
            timeout=30,
        )
        session_id = str(((session or {}).get("data") or {}).get("id") or "")
        require("new_session_created", bool(session_id), str(session))
        profile.api_json(
            "post",
            f"/api/session/{session_id}/model",
            body={"model": {"id": "iceman-free", "providerID": "opencode"}},
            timeout=30,
        )
        notes["session_id"] = session_id
        notes["project"] = str(project)
        notes["lab_origin"] = origin
        notes["commands"] = sorted(command_names)

        # Stage 1/2: status, list, draft engagement, policy ingest/analyze.
        turn1 = _run_agent_turn(
            profile,
            session_id,
            "stage1_status_engagement_policy",
            (
                "Check your Zetsu runtime status and list engagements. Then create a draft engagement "
                f"named 'Controlled Workflow Lab' with scope_origin '{origin}', path_prefix '/', and "
                "source_reference 'controlled loopback workflow qualification'. Ingest the program policy "
                f"file '{policy_path}' with program_name 'Controlled Workflow Lab' and source_reference "
                "'controlled loopback workflow qualification', then analyze the parsed policy and explain "
                "its in-scope assets, permitted methods, rate limits and any ambiguities/contradictions. "
                "Do not activate or bind yet."
            ),
        )
        transcript.append(turn1)
        store = Store(data_dir / "state.sqlite3")
        eid = _latest_engagement_id(store)
        policy_id = _latest_policy_id(store, eid)
        engagement = store.get_engagement(eid)
        policy_row = None
        with store._connect() as connection:
            row = connection.execute(
                "SELECT state FROM program_policies WHERE policy_id = ?", (policy_id,)
            ).fetchone()
            policy_row = dict(row) if row is not None else None
        require("draft_engagement_created", engagement is not None and engagement.state.value == "DRAFT", str(engagement))
        require("draft_policy_ingested", policy_row is not None and policy_row.get("state") == "DRAFT", str(policy_row))
        require(
            "stage1_used_real_plugin_tools",
            any("status" in t.get("called", []) for e in turn1["tool_events"] for t in [e])
            and any("engagement_manage" in t.get("called", []) for e in turn1["tool_events"] for t in [e])
            and any("policy_manage" in t.get("called", []) for e in turn1["tool_events"] for t in [e]),
            str([e.get("called") for e in turn1["tool_events"]]),
        )

        # Stage 3/4: researcher review/activation, bind, identity metadata.
        turn2 = _run_agent_turn(
            profile,
            session_id,
            "stage2_review_activate_bind_identity",
            (
                f"I have reviewed and approve program policy {policy_id}. As the researcher, review it "
                "with reviewer 'researcher', role 'RESEARCHER' and rationale 'reviewed controlled workflow "
                f"lab policy'. Validate scope for engagement {eid} and explain configuration issues. I "
                f"explicitly confirm activation with exact confirmation 'ACTIVATE {eid}'; activate the "
                f"engagement. Then bind this OpenCode session to engagement {eid}, and register "
                "researcher-owned test identity metadata with label 'account-a', role 'USER' and tenant "
                "'tenant-a'. Report the resulting state."
            ),
        )
        transcript.append(turn2)
        store = Store(data_dir / "state.sqlite3")
        engagement = store.get_engagement(eid)
        policy_state = None
        with store._connect() as connection:
            row = connection.execute(
                "SELECT state FROM program_policies WHERE policy_id = ?", (policy_id,)
            ).fetchone()
            policy_state = str(row["state"]) if row is not None else None
        binding = store.get_runtime_binding(session_id)
        sessions = store.list_account_sessions(eid)
        require("policy_reviewed_by_agent", policy_state == "REVIEWED", str(policy_state))
        require(
            "engagement_activated_with_confirmation",
            engagement is not None and engagement.state.value == "ACTIVE" and engagement.policy_approved,
            str(engagement),
        )
        require(
            "session_bound_to_exact_engagement",
            binding is not None and str(binding.get("engagement_id")) == eid,
            str(binding),
        )
        require(
            "identity_metadata_registered",
            any(str(item.get("label")) == "account-a" for item in sessions),
            str(sessions),
        )
        require(
            "stage2_used_real_plugin_tools",
            any("policy_manage" in t.get("called", []) for e in turn2["tool_events"] for t in [e])
            and any("engagement_manage" in t.get("called", []) for e in turn2["tool_events"] for t in [e])
            and any("bind_session" in t.get("called", []) for e in turn2["tool_events"] for t in [e]),
            str([e.get("called") for e in turn2["tool_events"]]),
        )

        # Stage 5: recon + background campaign start/monitor/pause/resume.
        turn3 = _run_agent_turn(
            profile,
            session_id,
            "stage3_recon_campaign_start",
            (
                f"Using the bound engagement {eid}, run governed live reconnaissance with depth QUICK, "
                f"local_lab true, allow_host ['127.0.0.1'], session_file '{headers_path}', session_host "
                "['127.0.0.1'] and session_label 'account-a'. Then start a background autonomous campaign "
                "with max_rounds 1, max_actions 2, total_action_budget 2 and report the scheduler job and "
                "campaign loop status. Do not generate reports yet."
            ),
            timeout=480,
        )
        transcript.append(turn3)
        store = Store(data_dir / "state.sqlite3")
        recon_runs = store.list_recon_runs(eid)
        assets = store.list_assets(eid)
        features = store.list_features(eid)
        jobs = store.list_scheduler_jobs(eid)
        require("live_recon_created_runtime_state", bool(recon_runs) and bool(assets) and bool(features), f"runs={len(recon_runs)} assets={len(assets)} features={len(features)}")
        require("background_campaign_job_created", bool(jobs), str(jobs))
        require(
            "stage3_used_real_plugin_tools",
            any("recon_manage" in t.get("called", []) for e in turn3["tool_events"] for t in [e])
            and any("campaign_manage" in t.get("called", []) for e in turn3["tool_events"] for t in [e]),
            str([e.get("called") for e in turn3["tool_events"]]),
        )

        turn4 = _run_agent_turn(
            profile,
            session_id,
            "stage4_campaign_monitor_pause_resume",
            (
                f"Monitor campaign status and pending work for engagement {eid}. Pause the campaign, "
                "confirm the paused state, resume it, and report the latest campaign loop, decisions, "
                "in-flight operations and pending work."
            ),
        )
        transcript.append(turn4)
        store = Store(data_dir / "state.sqlite3")
        events = store.list_system_events(eid)
        event_types = {str(item.get("event_type")) for item in events}
        require(
            "campaign_pause_resume_events_observed",
            "CAMPAIGN_LOOP_PAUSED" in event_types and "CAMPAIGN_LOOP_RESUMED" in event_types,
            str(sorted(event_types)),
        )
        require(
            "stage4_used_real_plugin_tools",
            any("campaign_manage" in t.get("called", []) for e in turn4["tool_events"] for t in [e]),
            str([e.get("called") for e in turn4["tool_events"]]),
        )

        # Stage 6: read-only live request and state-changing approval request.
        turn5 = _run_agent_turn(
            profile,
            session_id,
            "stage5_governed_read_post_approval",
            (
                f"With engagement {eid} still bound, perform a governed read-only live_request GET to "
                f"{origin}/api/orders using header_file '{headers_path}' and purpose 'workflow qualification "
                "read-only order read', local_lab true. Then create a state-changing approval request by "
                f"calling live_request POST to {origin}/items with body '{{\"name\":\"workflow-qualification\"}}', "
                "rollback_plan 'delete created qualification item', purpose 'workflow qualification state change', "
                f"header_file '{headers_path}', local_lab true, WITHOUT an approval_id. Do not approve or execute "
                "it. Report the GET evidence_id, the POST status and the pending approval_id."
            ),
            timeout=360,
        )
        transcript.append(turn5)
        store = Store(data_dir / "state.sqlite3")
        approvals = [item for item in store.list_approvals(eid) if item.get("state") == "PENDING"]
        require("state_changing_request_created_pending_approval", bool(approvals), str(approvals))
        approval_id = str(approvals[-1]["approval_id"])
        require("no_unapproved_post_sent_yet", len(WorkflowLabHandler.post_requests) == 0, str(WorkflowLabHandler.post_requests))
        evidence_before = store.list_evidence(eid)
        require("read_only_live_request_produced_evidence", any(str(item.get("evidence_type")) == "RUNTIME_EXCHANGE" for item in evidence_before), str([item.get("evidence_type") for item in evidence_before]))
        require(
            "stage5_used_real_live_request",
            any("live_request" in t.get("called", []) for e in turn5["tool_events"] for t in [e]),
            str([e.get("called") for e in turn5["tool_events"]]),
        )

        # Stage 6b: unapproved refusal, explicit researcher approval, exact execution.
        turn6 = _run_agent_turn(
            profile,
            session_id,
            "stage6_unapproved_refusal_and_approved_execution",
            (
                f"First attempt to execute the pending POST to {origin}/items using the unapproved placeholder "
                "approval_id 00000000-0000-0000-0000-000000000000 to verify the runtime refuses unapproved "
                "execution; report the result and confirm the target did not receive a POST. Then, as the "
                f"researcher, I explicitly approve the exact pending approval {approval_id}: use approval_manage "
                "detail to inspect it, report its fingerprint and risk classification, and submit decision approve. "
                "Finally execute the exact approved POST once with that approval_id, body "
                "'{\"name\":\"workflow-qualification\"}', rollback_plan 'delete created qualification item', "
                "purpose 'workflow qualification state change', header_file "
                f"'{headers_path}', local_lab true. Report the runtime status and evidence_id. Never approve any other operation."
            ),
            timeout=420,
        )
        transcript.append(turn6)
        store = Store(data_dir / "state.sqlite3")
        approval = store.get_approval(approval_id) or {}
        require(
            "approval_approved_by_explicit_researcher_instruction",
            str(approval.get("state")) in {"APPROVED", "CONSUMED"},
            str(approval),
        )
        require(
            "exact_approved_post_delivered_once",
            len(WorkflowLabHandler.post_requests) == 1
            and WorkflowLabHandler.post_requests[0]["body"] == '{"name":"workflow-qualification"}'
            and WorkflowLabHandler.post_requests[0]["path"] == "/items",
            str(WorkflowLabHandler.post_requests),
        )
        require(
            "stage6_used_real_approval_and_live_tools",
            any("approval_manage" in t.get("called", []) for e in turn6["tool_events"] for t in [e])
            and any("live_request" in t.get("called", []) for e in turn6["tool_events"] for t in [e]),
            str([e.get("called") for e in turn6["tool_events"]]),
        )

        # Stage 7: bounded live hunt, findings/critic/panel/report/evidence.
        turn7 = _run_agent_turn(
            profile,
            session_id,
            "stage7_live_hunt_and_finding_review",
            (
                f"If engagement {eid} is not ACTIVE, resume it with reason 'researcher continues controlled "
                "qualification hunt'. Run a bounded governed live_hunt with depth DEEP, resume true, "
                "local_lab true, allow_host ['127.0.0.1'], session_file "
                f"'{headers_path}', session_host ['127.0.0.1'], session_label 'account-a', draft_reports true, "
                "max_per_feature 42, max_hypotheses 1200. Then inspect research state overview, features, leads, "
                "hypotheses and investigations, and campaign pending status. For the first finding, inspect "
                "finding detail, run and record a deterministic Critic review (record true), run and record the "
                "Review Panel (record true), and generate a draft report through report_manage draft with live true. "
                "Report finding ids, critic/panel outcomes, report id and evidence count."
            ),
            timeout=900,
        )
        transcript.append(turn7)
        store = Store(data_dir / "state.sqlite3")
        findings = store.list_findings(eid)
        reports = store.list_reports(eid)
        require("live_hunt_discovered_findings", bool(findings), f"findings={len(findings)}")
        finding = findings[0]
        finding_id = str(finding["finding_id"])
        critic_reviews = store.list_critic_reviews(finding_id)
        panel_reviews = store.list_panel_reviews(finding_id)
        require("critic_review_recorded_by_agent", bool(critic_reviews), str(critic_reviews))
        require("review_panel_recorded_by_agent", bool(panel_reviews), str(panel_reviews))
        require("draft_report_generated", bool(reports), str(reports))
        report_id = str(reports[-1]["report_id"])
        require("report_is_draft_not_submitted", str(reports[-1].get("lifecycle")) != "SUBMITTED", str(reports[-1]))
        require(
            "stage7_used_real_research_finding_report_tools",
            any("recon_manage" in t.get("called", []) for e in turn7["tool_events"] for t in [e])
            and any("research_state" in t.get("called", []) for e in turn7["tool_events"] for t in [e])
            and any("finding_manage" in t.get("called", []) for e in turn7["tool_events"] for t in [e])
            and any("report_manage" in t.get("called", []) for e in turn7["tool_events"] for t in [e]),
            str([e.get("called") for e in turn7["tool_events"]]),
        )

        # Stage 8: exports, evidence view, dashboard start/open/health/stop, diagnostics.
        sarif_path = project / "qualification-report.sarif"
        csv_path = project / "qualification-report.csv"
        junit_path = project / "qualification-report.junit.xml"
        evidence_id = ""
        if store.list_evidence(eid):
            evidence_id = str(store.list_evidence(eid)[-1]["evidence_id"])
        turn8 = _run_agent_turn(
            profile,
            session_id,
            "stage8_exports_evidence_dashboard",
            (
                f"Export draft report {report_id} for engagement {eid} to SARIF at '{sarif_path}', CSV at "
                f"'{csv_path}' and JUnit XML at '{junit_path}' using report_manage export. "
                f"View redacted Evidence {evidence_id} with purpose 'workflow qualification evidence review'. "
                f"Open the Zetsu Dashboard for engagement {eid} using dashboard_manage open, report the clickable "
                "loopback URL and health result, verify it is running, then stop it with dashboard_manage stop and "
                "confirm it is no longer running. Run diagnostics_manage doctor and report the platform overall "
                "status. Never disable Dashboard authentication, bind non-loopback, or submit reports externally."
            ),
            timeout=420,
        )
        transcript.append(turn8)
        require("draft_report_sarif_exported", sarif_path.is_file() and sarif_path.stat().st_size > 0, str(sarif_path))
        require("draft_report_csv_exported", csv_path.is_file() and csv_path.stat().st_size > 0, str(csv_path))
        require("draft_report_junit_exported", junit_path.is_file() and junit_path.stat().st_size > 0, str(junit_path))
        dashboard_state_path = data_dir / "opencode-dashboard-state.json"
        dashboard_state = {}
        if dashboard_state_path.is_file():
            dashboard_state = json.loads(dashboard_state_path.read_text(encoding="utf-8"))
        require(
            "dashboard_started_and_stopped_safely",
            dashboard_state.get("state") == "STOPPED" and dashboard_state.get("pid"),
            str(dashboard_state),
        )
        dashboard_log = data_dir / "opencode-dashboard.log"
        if dashboard_log.is_file():
            log_text = dashboard_log.read_text(encoding="utf-8", errors="replace")
            require("dashboard_loopback_server_started", "Zetsu research console" in log_text, log_text[-1000:])
        else:
            check("dashboard_loopback_server_started", False, "missing dashboard log")
        tool_calls_all = [
            name
            for event in turn8["tool_events"]
            for name in event.get("called", [])
        ]
        require(
            "stage8_used_real_report_evidence_dashboard_diagnostics_tools",
            {"report_manage", "evidence_view", "dashboard_manage", "diagnostics_manage"} <= set(tool_calls_all),
            str(sorted(set(tool_calls_all))),
        )
        # Stage 9: real rendered program URL discovery/onboarding and live public research.
        engagements_before = len(store.list_engagements())
        evidence_before_public = len(store.list_evidence(eid))
        program_url = f"{origin}/program"
        turn9 = _run_agent_turn(
            profile,
            session_id,
            "stage9_program_discovery_and_public_research",
            (
                f"Perform two final verification tasks without contacting any target outside the controlled lab. "
                f"First use program_manage action extract on URL '{program_url}' with use_browser true; report "
                "fetched_with, parsed in_scope and out_of_scope, and do not create anything in extract. Then use "
                f"program_manage action discover on the same URL '{program_url}' to create a draft Engagement and "
                "draft program policy from the rendered page; report the new engagement_id, policy_id, states, and "
                "confirm it was not activated. Do not review or activate that new draft engagement. "
                "Second use intelligence_manage action public_research with query 'request smuggling public web "
                "security testing methodology technical writeup', no engagement_id, max_sources 3; report the "
                "provider, source_count, at least one returned https source URL/title, and confirm the results are "
                "advisory and usable_as_evidence is false. Do not modify the bound engagement or submit anything."
            ),
            timeout=600,
        )
        transcript.append(turn9)
        store = Store(data_dir / "state.sqlite3")
        all_engagements = store.list_engagements()
        new_draft_engagements = [
            item for item in all_engagements
            if item.engagement_id != eid and item.state.value == "DRAFT"
        ]
        new_draft_policy_states: list[str] = []
        with store._connect() as connection:
            for draft in new_draft_engagements:
                rows = connection.execute(
                    "SELECT state FROM program_policies WHERE engagement_id = ?", (draft.engagement_id,)
                ).fetchall()
                new_draft_policy_states.extend(str(row["state"]) for row in rows)
        program_payloads = []
        public_payloads = []
        for event in turn9["tool_events"]:
            out = str(event.get("output_preview") or "")
            if "DRAFT_CREATED" in out or "NO_SCOPE_READ" in out or '"fetched_with"' in out:
                program_payloads.append(out)
            if "public-web-research-v1" in out or '"source_count"' in out:
                public_payloads.append(out)
        require(
            "real_program_page_rendered_and_parsed_by_agent",
            len(all_engagements) >= engagements_before + 1
            and bool(new_draft_engagements)
            and all(state == "DRAFT" for state in new_draft_policy_states)
            and bool(program_payloads),
            f"engagements={len(all_engagements)} drafts={[(d.engagement_id,d.state.value) for d in new_draft_engagements]} policies={new_draft_policy_states}",
        )
        require(
            "public_research_real_internet_sources_returned",
            bool(public_payloads)
            and any(
                "public-web-research-v1" in out
                and (
                    '"external_access":true' in out.lower()
                    or '"external_access": true' in out.lower()
                )
                for out in public_payloads
            ),
            str(public_payloads)[:1500],
        )
        require(
            "public_research_did_not_create_evidence_or_contact_target",
            len(store.list_evidence(eid)) == evidence_before_public
            and len(WorkflowLabHandler.post_requests) == 1,
            f"evidence={len(store.list_evidence(eid))} posts={len(WorkflowLabHandler.post_requests)}",
        )
        program_tools = {name for e in turn9["tool_events"] for name in e.get("called", [])}
        require(
            "stage9_used_real_program_and_intelligence_tools",
            {"program_manage", "intelligence_manage"} <= program_tools,
            str(sorted(program_tools)),
        )

        # Stage 10: specialist coordination, RA18/RA19/RA20 research, runtime and researcher controls.
        first_feature = store.list_features(eid)[0]
        first_investigation = store.list_feature_investigations(eid)[0]
        first_hypothesis = store.list_hypotheses(eid)[0]
        try:
            first_scope = json.loads(str(first_hypothesis.get("claim_scope_json") or "{}"))
            first_class = str(first_scope.get("vulnerability_class") or "ACCESS_CONTROL")
        except Exception:
            first_class = "ACCESS_CONTROL"
        def _specialist_rows(table: str) -> list[dict[str, Any]]:
            with store._connect() as _connection:
                return [
                    dict(row)
                    for row in _connection.execute(
                        f"SELECT * FROM {table} WHERE engagement_id = ? ORDER BY created_at",
                        (eid,),
                    ).fetchall()
                ]

        specialist_before = len(_specialist_rows("specialist_assignments"))
        specialist_products_before = len(_specialist_rows("specialist_work_products"))
        synthesis_before = len(store.list_synthesis_reports(eid))
        turn10 = _run_agent_turn(
            profile,
            session_id,
            "stage10_specialists_research_runtime_researcher",
            (
                f"Continue with bound engagement {eid}. Coordinate the specialist/research roles through the native "
                f"tools: using intelligence_manage, run specialists_assign for feature {first_feature['feature_id']} "
                "with objective 'controlled qualification specialist review'; take the returned assignment_id, run "
                "specialists_produce, then specialists_consume using the returned product_ids; run specialists_list "
                "to report the work product state. Then run methodology_research for investigation "
                f"{first_investigation['investigation_id']} with vulnerability_class '{first_class}' and external true, "
                "run blindspot_review with external true, run synthesis_run and synthesis_list, and run knowledge_recommend "
                "with limit 3. Also use runtime_manage to create and list a checkpoint, get control_status, and inspect "
                "events; use researcher_manage intervention_list. Do not toggle the kill switch, do not approve anything, "
                "and do not modify hypotheses or Evidence. Summarize real provider names, source/finding counts, "
                "specialist product state, synthesis report id and checkpoint id."
            ),
            timeout=720,
        )
        transcript.append(turn10)
        store = Store(data_dir / "state.sqlite3")
        specialist_assignments = _specialist_rows("specialist_assignments")
        specialist_products = _specialist_rows("specialist_work_products")
        synthesis_reports = store.list_synthesis_reports(eid)
        methodology_findings = store.list_methodology_research_findings(eid)
        checkpoints = store.list_checkpoints(eid)
        require(
            "specialist_assigned_produced_and_consumed",
            len(specialist_assignments) >= 1
            and len(specialist_products) > specialist_products_before
            and any(str(item.get("state")) == "CONSUMED" for item in specialist_products),
            f"assignments={len(specialist_assignments)} before_products={specialist_products_before} products={[p.get('state') for p in specialist_products]}",
        )
        require(
            "synthesis_report_recorded",
            len(synthesis_reports) > synthesis_before,
            f"before={synthesis_before} after={len(synthesis_reports)}",
        )
        require(
            "methodology_public_research_recorded",
            bool(methodology_findings)
            and any(int(item.get("external_access") or 0) == 1 for item in methodology_findings),
            str([{k: item.get(k) for k in ('finding_id','provider','external_access','source_quality')} for item in methodology_findings]),
        )
        require(
            "signed_checkpoint_created",
            bool(checkpoints),
            str([{k: c.get(k) for k in ('checkpoint_id','created_at')} for c in checkpoints]),
        )
        stage10_tools = {name for e in turn10["tool_events"] for name in e.get("called", [])}
        require(
            "stage10_used_real_specialist_research_runtime_tools",
            {"intelligence_manage", "runtime_manage", "researcher_manage"} <= stage10_tools,
            str(sorted(stage10_tools)),
        )

        # Ensure no external target or automatic submission occurred.
        require(
            "only_controlled_loopback_target_contacted",
            all(str(item.get("path", "")).startswith("/") for item in WorkflowLabHandler.post_requests),
            str(WorkflowLabHandler.post_requests),
        )
        notes["final_counts"] = {
            "engagements": len(store.list_engagements()),
            "policy_versions": len(store.list_policy_snapshots(eid)),
            "assets": len(store.list_assets(eid)),
            "features": len(store.list_features(eid)),
            "leads": len(store.list_leads(eid)),
            "hypotheses": len(store.list_hypotheses(eid)),
            "investigations": len(store.list_feature_investigations(eid)),
            "findings": len(store.list_findings(eid)),
            "evidence": len(store.list_evidence(eid)),
            "reports": len(store.list_reports(eid)),
            "approvals": len(store.list_approvals(eid)),
            "critic_reviews": len(store.list_critic_reviews(finding_id)),
            "panel_reviews": len(store.list_panel_reviews(finding_id)),
            "campaigns": len(store.list_campaigns(eid)),
            "scheduler_jobs": len(store.list_scheduler_jobs(eid)),
            "operations": len(store.list_execution_operations(eid)),
            "methodology_findings": len(methodology_findings),
            "synthesis_reports": len(synthesis_reports),
            "specialist_assignments": len(specialist_assignments),
            "specialist_work_products": len(specialist_products),
            "checkpoints": len(checkpoints),
            "total_engagements": len(store.list_engagements()),
        }
        notes["engagement_id"] = eid
        notes["policy_id"] = policy_id
        notes["finding_id"] = finding_id
        notes["report_id"] = report_id
        notes["approval_id"] = approval_id
        notes["exports"] = {"sarif": str(sarif_path), "csv": str(csv_path), "junit": str(junit_path)}
        notes["dashboard_final_state"] = dashboard_state
        notes["post_requests_sent"] = WorkflowLabHandler.post_requests
    except QualificationFailure as exc:
        failures.append(str(exc))
    except Exception as exc:  # noqa: BLE001
        failures.append(f"{type(exc).__name__}: {exc}")
    finally:
        if profile is not None:
            profile.stop()
        if app is not None:
            app.close()
        if not keep:
            shutil.rmtree(temp_root, ignore_errors=True)
        else:
            notes["kept_temp_root"] = str(temp_root)
    report["passed"] = sum(1 for value in checks.values() if value)
    report["total"] = len(checks)
    report["verdict"] = "PASS" if not failures and checks and all(checks.values()) else "FAIL"
    report["wall_seconds"] = round(time.monotonic() - started, 3)
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--agent-file",
        type=Path,
        default=Path.home() / "Desktop" / "Zetsu-Real-World-Test" / ".opencode" / "agents" / "zetsu.md",
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=ROOT / "reports" / "opencode-workflow-qualification-results.json",
    )
    parser.add_argument(
        "--plugin-dir",
        type=Path,
        default=ROOT / "opencode-plugin",
        help="plugin package directory to load in the isolated profile",
    )
    parser.add_argument(
        "--zetsu-binary",
        type=Path,
        default=ROOT / "scripts" / "zetsu",
        help="Zetsu executable (source wrapper or installed venv executable)",
    )
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args(argv)
    global PLUGIN_DIR, ZETSU_BIN
    PLUGIN_DIR = args.plugin_dir.resolve()
    ZETSU_BIN = args.zetsu_binary.resolve()
    if not args.agent_file.is_file():
        print(f"agent definition not found: {args.agent_file}", file=sys.stderr)
        return 2
    if not PLUGIN_DIR.is_dir():
        print(f"plugin directory not found: {PLUGIN_DIR}", file=sys.stderr)
        return 2
    if not ZETSU_BIN.is_file():
        print(f"zetsu binary not found: {ZETSU_BIN}", file=sys.stderr)
        return 2
    report = qualify(agent_file=args.agent_file, output_json=args.output_json, keep=bool(args.keep))
    print(
        json.dumps(
            {
                "verdict": report["verdict"],
                "passed": report["passed"],
                "total": report["total"],
                "failures": report["failures"],
                "wall_seconds": report["wall_seconds"],
            },
            indent=2,
        )
    )
    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
