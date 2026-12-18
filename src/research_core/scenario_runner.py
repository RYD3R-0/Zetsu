"""Governed loopback scenario runner for stateful and concurrent operations.

The synthetic StatefulMockDomain and LabEffectExecutor proved the control-plane
contract for state changes. This service connects multi-step business-logic and
concurrency probes to the real governed live request path, while keeping the
release's scope deliberately narrow:

* loopback-lab only; every step must share one origin and pass the active scope,
  reviewed program policy and live transport checks from ``execute_live_request``;
* every state-changing step requires its own exact researcher approval bound to
  that step's operation fingerprint. A scenario ``prepare`` call creates pending
  approvals without sending any request; ``execute`` refuses before sending if
  any required approval is missing;
* each step carries a non-secret ``X-Zetsu-Scenario-Step`` header in its prepared
  fingerprint, so two concurrent requests with the same body are two exact
  approved operations -- not one approval replayed twice;
* concurrent steps run only from an explicit ``concurrent_group`` of at most four
  identical operation steps. No automatic retry occurs; an uncertain
  state-changing outcome or refusal stops later steps and returns a recovery
  marker for human reconciliation;
* the deterministic class verifier reads the encrypted Evidence exchanges; the
  runner never manufactures a finding from a status code alone.
"""
from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from research_core.class_verifiers import verify as verify_class
from research_core.domain import EngagementState, parse_target_url
from research_core.live_request import execute_live_request
from research_core.origin_policy import is_loopback_origin
from research_core.store import EvidenceStore, Store

_MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_READ_ONLY = frozenset({"GET", "HEAD"})
_STEP_HEADER = "X-Zetsu-Scenario-Step"


class ScenarioRefused(ValueError):
    """A scenario step was refused before it could be dispatched."""


def _as_body(value: object) -> bytes:
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    raise ScenarioRefused("scenario body must be bytes or text")


def _normalise_headers(value: object) -> tuple[tuple[str, str], ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise ScenarioRefused("scenario headers must be a sequence of pairs")
    headers: list[tuple[str, str]] = []
    for item in value:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ScenarioRefused("each scenario header must be a name/value pair")
        name = str(item[0]).strip()
        text = str(item[1])
        if not name or any(ch in text for ch in ("\r", "\n")):
            raise ScenarioRefused("scenario header is malformed")
        if name.lower() == _STEP_HEADER.lower():
            continue
        if name.lower() in {"host", "content-length", "transfer-encoding", "connection"}:
            raise ScenarioRefused("scenario steps may not set framing or Host headers")
        headers.append((name, text))
    return tuple(headers)


class ScenarioStep:
    """A validated scenario step."""

    def __init__(
        self,
        step_id: str,
        *,
        method: str,
        url: str,
        purpose: str,
        body: bytes = b"",
        headers: tuple[tuple[str, str], ...] = (),
        rollback_plan: str = "",
    ):
        clean_id = str(step_id or "").strip()
        if not clean_id or not all(
            ch.isalnum() or ch in "_-" for ch in clean_id
        ) or len(clean_id) > 40:
            raise ScenarioRefused("scenario step id must be simple and bounded")
        clean_method = str(method or "").strip().upper()
        if clean_method not in _MUTATING | _READ_ONLY:
            raise ScenarioRefused("scenario step method must be GET, HEAD, POST, PUT, PATCH or DELETE")
        if not str(purpose or "").strip():
            raise ScenarioRefused("each scenario step requires a purpose")
        parsed = parse_target_url(str(url or ""))
        if not is_loopback_origin(str(url)):
            raise ScenarioRefused("scenario runner is loopback-lab only in this release")
        if parsed.scheme not in {"http", "https"}:
            raise ScenarioRefused("scenario step URL must be http(s)")
        if clean_method in _READ_ONLY and body:
            raise ScenarioRefused("read-only scenario steps must not carry a body")
        if clean_method in _MUTATING and not str(rollback_plan or "").strip():
            raise ScenarioRefused("state-changing scenario steps require a recovery plan")
        self.step_id = clean_id
        self.method = clean_method
        self.url = str(url)
        self.purpose = str(purpose)
        self.body = body
        self.rollback_plan = str(rollback_plan or "")
        self.headers = _normalise_headers(headers) + ((_STEP_HEADER, clean_id),)

    def to_dict(self) -> dict[str, object]:
        return {
            "step_id": self.step_id,
            "method": self.method,
            "url": self.url,
            "purpose": self.purpose,
            "rollback_plan": self.rollback_plan,
            "state_changing": self.method in _MUTATING,
        }


class ScenarioExecutionService:
    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def _validate_environment(self, engagement_id: str) -> None:
        engagement = self.store.get_engagement(str(engagement_id))
        if engagement is None or engagement.state is not EngagementState.ACTIVE:
            raise ScenarioRefused("an ACTIVE Engagement is required")
        if not engagement.policy_approved:
            raise ScenarioRefused("an approved Engagement policy is required")
        if self.store.is_global_kill_switch_active():
            raise ScenarioRefused("the global kill switch is active")

    def _build_steps(
        self, steps: list[dict[str, object]] | list[ScenarioStep]
    ) -> list[ScenarioStep]:
        if not isinstance(steps, (list, tuple)) or not steps or len(steps) > 20:
            raise ScenarioRefused("a scenario requires between 1 and 20 steps")
        built: list[ScenarioStep] = []
        seen: set[str] = set()
        origins: set[str] = set()
        for index, raw in enumerate(steps):
            if isinstance(raw, ScenarioStep):
                step = raw
            elif isinstance(raw, dict):
                step = ScenarioStep(
                    str(raw.get("step_id") or raw.get("id") or f"step-{index + 1}"),
                    method=str(raw.get("method") or "GET"),
                    url=str(raw.get("url") or ""),
                    purpose=str(raw.get("purpose") or ""),
                    body=_as_body(raw.get("body")),
                    headers=_normalise_headers(raw.get("headers")),
                    rollback_plan=str(raw.get("rollback_plan") or ""),
                )
            else:
                raise ScenarioRefused("scenario steps must be objects or ScenarioStep")
            if step.step_id in seen:
                raise ScenarioRefused(f"duplicate scenario step id {step.step_id!r}")
            seen.add(step.step_id)
            parts = urlsplit(step.url)
            origins.add(f"{parts.scheme}://{parts.netloc}")
            built.append(step)
        if len(origins) != 1:
            raise ScenarioRefused("all scenario steps must share one origin")
        return built

    def prepare(
        self, engagement_id: str, steps: list[dict[str, object]]
    ) -> dict[str, object]:
        """Create exact pending approvals for state-changing steps; send nothing."""
        self._validate_environment(str(engagement_id))
        built = self._build_steps(steps)
        pending: dict[str, str] = {}
        for step in built:
            if step.method not in _MUTATING:
                continue
            result = execute_live_request(
                store=self.store,
                evidence_store=self.evidence_store,
                engagement_id=str(engagement_id),
                method=step.method,
                url=step.url,
                purpose=step.purpose,
                headers=step.headers,
                body=step.body,
                rollback_plan=step.rollback_plan,
                local_lab=True,
            )
            if result.get("status") != "AWAITING_APPROVAL" or not result.get("approval_id"):
                raise ScenarioRefused(
                    f"step {step.step_id} could not be prepared: "
                    f"{result.get('status')} {result.get('message')}"
                )
            pending[step.step_id] = str(result["approval_id"])
        return {
            "status": "PREPARED",
            "approvals": pending,
            "steps": [step.to_dict() for step in built],
            "network_request_sent": False,
        }

    def execute(
        self,
        engagement_id: str,
        steps: list[dict[str, object]],
        *,
        approvals: dict[str, str] | None = None,
        concurrent_group: list[str] | None = None,
        subclass_id: str = "",
    ) -> dict[str, object]:
        """Execute a sequence or one bounded concurrent group through live requests."""
        self._validate_environment(str(engagement_id))
        built = self._build_steps(steps)
        by_id = {step.step_id: step for step in built}
        approvals = {str(k): str(v) for k, v in (approvals or {}).items()}
        group_ids = list(concurrent_group or [])
        if group_ids:
            if len(group_ids) < 2 or len(group_ids) > 4:
                raise ScenarioRefused("concurrent_group must contain 2 to 4 step ids")
            if len(set(group_ids)) != len(group_ids):
                raise ScenarioRefused("concurrent_group step ids must be distinct")
            if any(step_id not in by_id for step_id in group_ids):
                raise ScenarioRefused("concurrent_group references an unknown step")
            group_steps = [by_id[step_id] for step_id in group_ids]
            signatures = {(step.method, step.url, step.body) for step in group_steps}
            if len(signatures) != 1:
                raise ScenarioRefused(
                    "concurrent steps must be identical operations (method, URL and body)"
                )
            if any(step.method not in _MUTATING for step in group_steps):
                raise ScenarioRefused(
                    "concurrent stateful race steps must use a state-changing method"
                )
        for step in built:
            if step.method in _MUTATING and not approvals.get(step.step_id):
                raise ScenarioRefused(
                    f"step {step.step_id} requires an exact researcher approval_id"
                )

        results: list[dict[str, object]] = []
        evidence_ids: list[str] = []
        recovery_required = False
        stopped = False

        def run_step(step: ScenarioStep) -> dict[str, object]:
            return execute_live_request(
                store=self.store,
                evidence_store=self.evidence_store,
                engagement_id=str(engagement_id),
                method=step.method,
                url=step.url,
                purpose=step.purpose,
                headers=step.headers,
                body=step.body,
                rollback_plan=step.rollback_plan,
                approval_id=approvals.get(step.step_id),
                local_lab=True,
            )

        def _record(step: ScenarioStep, result: dict[str, object]) -> bool:
            nonlocal recovery_required, stopped
            results.append(
                {
                    "step_id": step.step_id,
                    "method": step.method,
                    "url": step.url,
                    "status": result.get("status"),
                    "operation_id": result.get("operation_id"),
                    "evidence_id": result.get("evidence_id"),
                    "message": result.get("message"),
                }
            )
            if result.get("evidence_id"):
                evidence_ids.append(str(result["evidence_id"]))
            status = str(result.get("status") or "")
            if status in {"RECOVERY_REQUIRED", "EXECUTION_ERROR"}:
                recovery_required = True
            if status != "COMPLETED":
                stopped = True
                return False
            return True

        executed_ids: set[str] = set()
        if group_ids:
            group_steps = [by_id[step_id] for step_id in group_ids]
            with ThreadPoolExecutor(max_workers=len(group_steps)) as pool:
                futures = [(step, pool.submit(run_step, step)) for step in group_steps]
                grouped_results = []
                for step, future in futures:
                    try:
                        grouped_results.append((step, future.result()))
                    except Exception as exc:  # noqa: BLE001 - uncertain effect stops
                        recovery_required = True
                        results.append(
                            {
                                "step_id": step.step_id,
                                "status": "RECOVERY_REQUIRED",
                                "message": type(exc).__name__,
                            }
                        )
                        grouped_results.append((step, None))
                for step, result in grouped_results:
                    executed_ids.add(step.step_id)
                    if result is not None:
                        _record(step, result)
        for step in built:
            if step.step_id in executed_ids:
                continue
            if recovery_required:
                break
            try:
                result = run_step(step)
            except Exception as exc:  # noqa: BLE001 - fail closed, no retry
                results.append(
                    {
                        "step_id": step.step_id,
                        "status": "RECOVERY_REQUIRED",
                        "message": type(exc).__name__,
                    }
                )
                recovery_required = True
                break
            if not _record(step, result):
                break

        verdict = None
        if subclass_id:
            verdict = self._verify(evidence_ids, subclass_id)
        return {
            "status": (
                "RECOVERY_REQUIRED"
                if recovery_required
                else "INCOMPLETE"
                if stopped
                else "COMPLETED"
            ),
            "recovery_required": recovery_required,
            "results": results,
            "evidence_ids": evidence_ids,
            "verdict": verdict,
        }

    def _verify(self, evidence_ids: list[str], subclass_id: str) -> dict[str, object]:
        payloads: list[dict[str, object]] = []
        for evidence_id in evidence_ids:
            try:
                raw = self.evidence_store.read_verified(
                    evidence_id,
                    accessor="scenario-verifier",
                    purpose="governed scenario class verification",
                )
                payload = json.loads(raw)
            except Exception:
                continue
            if isinstance(payload, dict):
                payloads.append(payload)
        verdict = verify_class(
            str(subclass_id).strip().upper(),
            {"dimensions": {"subclass_id": str(subclass_id).strip().upper()}},
            {"mapped": [{"_payload": payload} for payload in payloads]},
        )
        if verdict is None:
            return {
                "subclass": str(subclass_id).strip().upper(),
                "verdict": "INCONCLUSIVE",
                "confirms": False,
                "reason": "no deterministic verifier is registered for this subclass",
            }
        return verdict.to_dict()


__all__ = ["ScenarioExecutionService", "ScenarioRefused", "ScenarioStep"]
