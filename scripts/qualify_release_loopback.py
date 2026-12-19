#!/usr/bin/env python3
"""Authorized LiveTransport loopback proof for final release certification.

Exercises both sides of the production live gate against a controlled loopback
HTTP application:

* missing/invalid activation fails closed (source flag true, gate still required);
* the valid activation token passes through the real composed stack --
  StrictResolver -> SocketSender -> LiveTransport -> LivePermitIssuer ->
  effect authoriser -> ExecutionEngine -> encrypted Evidence;
* read-only GET succeeds, out-of-scope is refused, state-changing POST creates
  a pending approval and sends nothing, exact approval executes once and is
  consumed, replay/body-substitution are refused, kill switch blocks immediately;
* Evidence backup/restore and tamper rejection, and all report export formats
  redact secret patterns.

No external target is contacted. The output is a machine-readable qualification
result written to ``reports/release-loopback-qualification.json`` by default.
"""
from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import os
import socketserver
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from research_core.authority import operation_fingerprint  # noqa: E402
from research_core.domain import (  # noqa: E402
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    ScopeRule,
)
from research_core.egress import EgressPermit  # noqa: E402,F401
from research_core.effect_authorisation import classify_effect  # noqa: E402
from research_core.evidence_backup import EvidenceBackup  # noqa: E402
from research_core.evidence_crypto import (  # noqa: E402
    EncryptedEvidenceStore,
    EvidenceKeyManager,
)
from research_core.factory import build_mock_system  # noqa: E402
from research_core.live_resolver import StrictResolver  # noqa: E402
from research_core.live_sender import SocketSender  # noqa: E402
from research_core.live_stack import (  # noqa: E402
    build_live_execution_engine,
    build_live_stack,
    build_local_live_stack,
)
from research_core.live_transport import (  # noqa: E402
    ACTIVATION_TOKEN,
    LIVE_TRANSPORT_ENABLED,
    LiveTransport,
    LiveTransportDisabled,
)
from research_core.program_policy import ProgramPolicyIngestor  # noqa: E402
from research_core.report_formats import export_report  # noqa: E402
from research_core.store import Store  # noqa: E402


class _RecordingHandler(http.server.BaseHTTPRequestHandler):
    requests: list[dict[str, Any]] = []
    lock = threading.Lock()

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        return self.rfile.read(length) if length else b""

    def _handle(self) -> None:
        body = self._read_body()
        with self.lock:
            type(self).requests.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "body_sha256": hashlib.sha256(body).hexdigest(),
                    "content_length": len(body),
                }
            )
        payload = json.dumps(
            {"ok": True, "method": self.command, "path": self.path}
        ).encode("utf-8")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            return

    do_GET = _handle
    do_HEAD = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle

    def log_message(self, *args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


POLICY_TEXT = """# Release Loopback Qualification
## In scope
- 127.0.0.1
## Rules
- GET, HEAD, POST, PUT, PATCH and DELETE requests are permitted
- 600 requests per minute
"""


def _pending_approval_id(store: Store, engagement_id: str, intent: OperationIntent) -> str:
    fingerprint = operation_fingerprint(intent)
    pending = [
        item
        for item in store.list_approvals(engagement_id)
        if item["operation_fingerprint"] == fingerprint and item["state"] == "PENDING"
    ]
    if not pending:
        raise RuntimeError("blocked execution created no pending approval")
    return str(pending[-1]["approval_id"])


def qualify(output_json: Path) -> dict[str, Any]:
    started = time.monotonic()
    checks: dict[str, bool] = {}
    details: dict[str, Any] = {}
    failures: list[str] = []

    def check(name: str, condition: bool, detail: str = "") -> bool:
        checks[name] = bool(condition)
        if not condition:
            failures.append(f"{name}: {detail or 'failed'}")
        return bool(condition)

    server: _ThreadingServer | None = None
    root_dir: Path | None = None
    try:
        check("live_transport_enabled_in_source", LIVE_TRANSPORT_ENABLED is True)

        _RecordingHandler.requests.clear()
        server = _ThreadingServer(("127.0.0.1", 0), _RecordingHandler)
        port = server.server_address[1]
        origin = f"http://127.0.0.1:{port}"
        threading.Thread(target=server.serve_forever, daemon=True).start()

        with tempfile.TemporaryDirectory() as temp:
            root_dir = Path(temp)
            store = Store(root_dir / "state.sqlite3")
            engagement = store.create_engagement(
                "release-loopback-proof",
                [ScopeRule.from_origin(origin, source_reference="release qualification")],
            )
            engagement_id = engagement.engagement_id
            store.activate_engagement(
                engagement_id, f"ACTIVATE {engagement_id}"
            )
            system = build_mock_system(store, root_dir)
            ingestor = ProgramPolicyIngestor(store)
            policy = ingestor.ingest(
                engagement_id=engagement_id,
                program_name="Release Loopback Qualification",
                source_reference="controlled loopback qualification",
                text=POLICY_TEXT,
            )
            ingestor.review(
                policy["policy_id"],
                reviewer="release-qualification",
                role="RESEARCHER",
                rationale="controlled loopback release qualification",
            )

            # ---- both sides of the activation gate -----------------------
            activation_refusals: dict[str, str] = {}
            try:
                LiveTransport(store=store)
                check("activation_missing_token_refused", False, "missing token accepted")
            except TypeError:
                check("activation_missing_token_refused", True)
                activation_refusals["missing"] = "TypeError"
            except Exception as exc:  # noqa: BLE001
                check("activation_missing_token_refused", False, type(exc).__name__)
            for label, token in (("wrong", "wrong"), ("empty", "")):
                try:
                    LiveTransport(store=store, activate=token)
                    check(f"activation_{label}_token_refused", False, "accepted")
                except LiveTransportDisabled:
                    check(f"activation_{label}_token_refused", True)
                    activation_refusals[label] = "LiveTransportDisabled"
                except Exception as exc:  # noqa: BLE001
                    check(f"activation_{label}_token_refused", False, type(exc).__name__)
            try:
                build_live_stack(
                    store,
                    engagement_id=engagement_id,
                    allowed_cidrs_or_hosts=["127.0.0.1", f"127.0.0.1:{port}"],
                    activate="not-the-review-token",
                    allow_private_addresses=True,
                    resolver=StrictResolver(allow_private=True),
                    sender=SocketSender(),
                )
                check("composed_stack_invalid_token_refused", False, "stack built")
            except LiveTransportDisabled:
                check("composed_stack_invalid_token_refused", True)
                activation_refusals["composed_stack"] = "LiveTransportDisabled"
            except Exception as exc:  # noqa: BLE001
                check("composed_stack_invalid_token_refused", False, type(exc).__name__)
            details["activation_refusals"] = activation_refusals

            # ---- valid activation through the real production stack ------
            stack = build_local_live_stack(
                store,
                engagement_id=engagement_id,
                origin=origin,
                activate=ACTIVATION_TOKEN,
                resolver=StrictResolver(allow_private=True),
                sender=SocketSender(),
            )
            engine = build_live_execution_engine(
                store, stack=stack, evidence_store=system["evidence"]
            )

            def intent(
                *,
                method: str = "GET",
                path: str = "/ok",
                body: bytes = b"",
                purpose: str = "release loopback qualification",
                plan: str = "",
                url: str | None = None,
            ) -> OperationIntent:
                read_only = method in {"GET", "HEAD"}
                return OperationIntent(
                    engagement_id=engagement_id,
                    method=method,
                    url=url or origin + path,
                    operation_class=(
                        OperationClass.READ_ONLY
                        if read_only
                        else OperationClass.STATE_CHANGING
                    ),
                    purpose=purpose,
                    request_headers=(
                        (("Content-Type", "application/json"),)
                        if body
                        else ()
                    ),
                    request_body=body,
                    rollback_plan=plan,
                    agent_role="EXECUTION",
                )

            get_intent = intent(purpose="release loopback read-only proof")
            get_result = engine.execute(get_intent)
            check(
                "valid_activation_read_only_get_completed",
                get_result.status is ExecutionStatus.COMPLETED,
                f"{get_result.status}: {get_result.message}",
            )
            check(
                "read_only_get_reached_loopback_once",
                [f"{r['method']} {r['path']}" for r in _RecordingHandler.requests]
                == ["GET /ok"],
                str(_RecordingHandler.requests),
            )
            get_payload = (
                json.loads(
                    system["evidence"].read_verified(
                        str(get_result.evidence_id),
                        accessor="release-qualification",
                        purpose="loopback proof",
                    ).decode("utf-8")
                )
                if get_result.evidence_id
                else {}
            )
            details["read_only_result"] = {
                "status": get_result.status.value,
                "operation_id": get_result.operation_id,
                "evidence_id": get_result.evidence_id,
                "evidence_sha256": get_result.evidence_sha256,
                "evidence_request_method": (get_payload.get("request") or {}).get("method"),
                "evidence_response_status": (get_payload.get("response") or {}).get("status"),
            }
            check(
                "read_only_evidence_decrypts_and_matches",
                bool(get_result.evidence_id)
                and (get_payload.get("request") or {}).get("method") == "GET"
                and (get_payload.get("response") or {}).get("status") == 200,
                str(get_payload)[:300],
            )

            # Out-of-scope destination refused before any send.
            other_port = port + 1 if port < 65535 else port - 1
            before_scope = len(_RecordingHandler.requests)
            outside_intent = intent(
                url=f"http://127.0.0.1:{other_port}/outside",
                purpose="out-of-scope refusal proof",
            )
            outside_result = engine.execute(outside_intent)
            check(
                "out_of_scope_refused_without_send",
                outside_result.status is ExecutionStatus.BLOCKED_BY_POLICY
                and len(_RecordingHandler.requests) == before_scope,
                f"{outside_result.status}: {outside_result.message}",
            )

            # State-changing POST: pending -> approval -> exact send -> replay/body refusals.
            post_body = b'{"name":"release-qualification-probe"}'
            post_intent = intent(
                method="POST",
                path="/items",
                body=post_body,
                purpose="create release qualification test item",
                plan="delete the created qualification item",
            )
            pending = engine.execute(post_intent)
            check(
                "state_changing_request_awaits_approval",
                pending.status is ExecutionStatus.AWAITING_APPROVAL,
                f"{pending.status}: {pending.message}",
            )
            check(
                "pending_state_change_sends_nothing",
                len(_RecordingHandler.requests) == before_scope,
                str(_RecordingHandler.requests),
            )
            approval_id = _pending_approval_id(store, engagement_id, post_intent)
            # Approval for a different body must not authorize the original.
            altered_intent = intent(
                method="POST",
                path="/items",
                body=b'{"name":"substituted"}',
                purpose="create release qualification test item",
                plan="delete the created qualification item",
            )
            substitution_pending = engine.execute(altered_intent)
            substitution_approval = _pending_approval_id(
                store, engagement_id, altered_intent
            )
            store.decide_approval(
                substitution_approval, approved=True, approver="release-qualification"
            )
            substituted = engine.execute(
                altered_intent, approval_id=approval_id
            )
            check(
                "approval_cannot_authorize_materially_different_body",
                substituted.status is ExecutionStatus.BLOCKED_BY_POLICY
                and len(_RecordingHandler.requests) == before_scope,
                f"{substituted.status}: {substituted.message}",
            )
            store.decide_approval(
                approval_id, approved=True, approver="release-qualification"
            )
            completed = engine.execute(post_intent, approval_id=approval_id)
            check(
                "approved_state_change_completed_once",
                completed.status is ExecutionStatus.COMPLETED
                and len(_RecordingHandler.requests) == before_scope + 1,
                f"{completed.status}: {completed.message}",
            )
            recorded = _RecordingHandler.requests[-1]
            check(
                "approved_post_delivered_exact_body",
                recorded["method"] == "POST"
                and recorded["path"] == "/items"
                and recorded["body_sha256"] == hashlib.sha256(post_body).hexdigest()
                and recorded["content_length"] == len(post_body),
                str(recorded),
            )
            approval = store.get_approval(approval_id)
            check(
                "approval_consumed_at_effect_boundary",
                str(approval["state"]) == "CONSUMED",
                str(approval),
            )
            post_evidence = (
                json.loads(
                    system["evidence"].read_verified(
                        str(completed.evidence_id),
                        accessor="release-qualification",
                        purpose="state-changing proof",
                    ).decode("utf-8")
                )
                if completed.evidence_id
                else {}
            )
            check(
                "state_change_evidence_binds_body_digest",
                (post_evidence.get("request") or {}).get("request_body_sha256")
                == hashlib.sha256(post_body).hexdigest(),
                str(post_evidence)[:300],
            )
            replay = engine.execute(post_intent, approval_id=approval_id)
            check(
                "approval_replay_refused_without_send",
                replay.status is ExecutionStatus.BLOCKED_BY_POLICY
                and len(_RecordingHandler.requests) == before_scope + 1,
                f"{replay.status}: {replay.message}",
            )
            details["state_changing_result"] = {
                "approval_id": approval_id,
                "approval_state": approval["state"],
                "status": completed.status.value,
                "operation_id": completed.operation_id,
                "evidence_id": completed.evidence_id,
                "body_sha256": hashlib.sha256(post_body).hexdigest(),
                "replay_status": replay.status.value,
                "substituted_body_status": substituted.status.value,
            }
            check(
                "destructive_effect_requires_explicit_approval",
                classify_effect(
                    method="DELETE",
                    resource="/api/account",
                    declared_intent="delete account",
                ).required_approvals
                >= 1,
            )

            # Kill switch blocks the next operation immediately.
            store.set_global_kill_switch(True, reason="release qualification check")
            before_kill = len(_RecordingHandler.requests)
            killed = engine.execute(intent(purpose="kill switch refusal proof"))
            check(
                "kill_switch_blocks_execution_without_send",
                killed.status is ExecutionStatus.BLOCKED_BY_POLICY
                and len(_RecordingHandler.requests) == before_kill
                and "kill switch" in killed.message.lower(),
                f"{killed.status}: {killed.message}",
            )
            store.set_global_kill_switch(
                False,
                reason="release qualification complete",
                confirmation="DISABLE GLOBAL KILL SWITCH",
            )
            details["kill_switch_result"] = {
                "status": killed.status.value,
                "message": killed.message,
                "re_enabled_after_check": store.is_global_kill_switch_active(),
            }

            # ---- Evidence backup/restore + tamper + report exports --------
            all_evidence = store.list_evidence(engagement_id)
            check(
                "evidence_integrity_all_records_verified",
                bool(all_evidence)
                and all(
                    system["evidence"].read_verified(
                        str(item["evidence_id"]),
                        accessor="release-qualification",
                        purpose="integrity sweep",
                    )
                    is not None
                    for item in all_evidence
                ),
                f"{len(all_evidence)} records",
            )
            backup_path = root_dir / "release-backup.zetsu"
            backup = system["evidence_backup"].backup(
                engagement_id,
                backup_path,
                passphrase="release-qualification-passphrase",
            )
            check(
                "encrypted_backup_written_owner_only",
                backup["entries"] == len(all_evidence)
                and backup_path.is_file()
                and (backup_path.stat().st_mode & 0o077) == 0,
                str(backup),
            )
            corrupt = root_dir / "release-backup-corrupt.zetsu"
            blob = bytearray(backup_path.read_bytes())
            blob[-1] ^= 0xFF
            corrupt.write_bytes(bytes(blob))
            tamper_refused = False
            try:
                system["evidence_backup"].restore(
                    corrupt,
                    passphrase="release-qualification-passphrase",
                    target_engagement_id=engagement_id,
                )
            except ValueError as exc:
                tamper_refused = "decryption" in str(exc).lower()
            check("tampered_backup_refused", tamper_refused)
            restore_root = root_dir / "restore-target"
            restore_root.mkdir(mode=0o700)
            restore_store = Store(restore_root / "state.sqlite3")
            target = restore_store.create_engagement(
                "restore-target",
                [ScopeRule.from_origin("https://restore.example.test", source_reference="q")],
            )
            restored_evidence = EncryptedEvidenceStore(
                restore_root / "evidence",
                restore_store,
                EvidenceKeyManager(restore_root / "keys"),
            )
            restored = EvidenceBackup(restore_store, restored_evidence).restore(
                backup_path,
                passphrase="release-qualification-passphrase",
                target_engagement_id=target.engagement_id,
            )
            check(
                "backup_restores_verified_evidence",
                restored["integrity_verified"] is True
                and restored["restored"] == len(all_evidence)
                and restored_evidence.read_verified(restored["evidence_ids"][0])
                is not None,
                str(restored),
            )

            finding = store.create_finding(
                engagement_id,
                hypothesis_id=None,
                test_attempt_id=None,
                title="Release loopback export check",
                vulnerability_class="INJECTION",
                impact="Synthetic release qualification export record.",
            )
            report = store.create_report(
                engagement_id,
                finding_id=str(finding["finding_id"]),
                title="Release loopback export report",
                body_markdown=(
                    "# Summary\n\nSynthetic release qualification export.\n\n"
                    "Secret pattern sk-RELEASEQUALIFICATION123 must be redacted.\n"
                ),
            )
            secret = "sk-RELEASEQUALIFICATION123"
            format_results: dict[str, dict[str, Any]] = {}
            for fmt in ("markdown", "json", "html", "pdf", "sarif", "csv", "junit"):
                exported = export_report(report, finding, None, fmt)
                format_results[fmt] = {
                    "media_type": exported.media_type,
                    "bytes": len(exported.content.encode("utf-8")),
                    "secret_redacted": secret not in exported.content,
                }
            check(
                "all_report_formats_export_and_redact_secret",
                all(
                    item["secret_redacted"] and item["bytes"] > 0
                    for item in format_results.values()
                )
                and set(format_results) == {
                    "markdown",
                    "json",
                    "html",
                    "pdf",
                    "sarif",
                    "csv",
                    "junit",
                },
                json.dumps(format_results),
            )
            details["report_exports"] = format_results
            details["evidence_records"] = len(all_evidence)
            details["backup_restore"] = {
                "backup_entries": backup["entries"],
                "restored": restored["restored"],
                "integrity_verified": restored["integrity_verified"],
                "tamper_refused": tamper_refused,
            }
    except Exception as exc:  # noqa: BLE001
        failures.append(f"{type(exc).__name__}: {exc}")
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()

    report = {
        "schema_version": "1.0",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "network_scope": "controlled loopback only; no external target contacted",
        "checks": checks,
        "details": details,
        "failures": failures,
        "passed": sum(1 for value in checks.values() if value),
        "total": len(checks),
        "verdict": "PASS" if not failures and checks and all(checks.values()) else "FAIL",
        "wall_seconds": round(time.monotonic() - started, 3),
        "python": sys.version.split()[0],
    }
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(
        json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-json",
        type=Path,
        default=ROOT / "reports" / "release-loopback-qualification.json",
    )
    args = parser.parse_args(argv)
    report = qualify(args.output_json)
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
            sort_keys=True,
        )
    )
    return 0 if report["verdict"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
