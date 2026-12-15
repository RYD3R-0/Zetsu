"""Lab-only approval-bound state-change execution (P5 foundation).

This module exists to prove the *control plane* for a state-changing class before
any live effect is implemented: an operation cannot run without a researcher
approval bound to its exact fingerprint, a second attempt at the same operation is
not replayed, a kill switch stops it, and whatever it changed is reset and re-read
to show zero residual state.

It executes only against :class:`StatefulMockDomain`, the deterministic synthetic
workflow. There is no HTTP client, no egress permit, no target and no live
transport here. The live transport remains read-only by construction; enabling a
state-changing live class requires the separate safety review described in
``AGENTS.md`` and the readiness plan.

What "rollback" means here
--------------------------

The synthetic fixture's recovery plan is ``reset_engagement``: it deletes the
synthetic workflow/file state and reseeds the deterministic fixture. The executor
hashes the affected resource before the effect, applies the action, hashes it
again, resets the fixture, and hashes it a third time. Restoration is claimed only
when the third hash equals the first and the effect was actually observed. This
proves the executor's ordering and verification; it is not a claim that a real
target's state can be restored, which is why the live capability stays blocked.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any
from urllib.parse import urlsplit

from research_core.domain import EngagementState, OperationClass, OperationIntent
from research_core.origin_policy import is_loopback_origin
from research_core.stateful_mock import StatefulMockDomain
from research_core.store import Store


class EffectExecutionRefused(RuntimeError):
    """Raised before any synthetic state is touched."""

    def __init__(self, reason: str, *, execution: dict[str, Any] | None = None):
        super().__init__(reason)
        self.reason = reason
        self.execution = execution

    def to_dict(self) -> dict[str, Any]:
        return {
            "refused": True,
            "reason": self.reason,
            "execution": self.execution,
        }


def _resource_hash(resource: dict[str, Any] | None) -> str:
    """Hash the semantic resource state, not fixture timestamps.

    A reset reseeds the fixture, so ``created_at``/``updated_at`` legitimately
    change. Restoration is about the state, version and data the effect touched.
    """
    if resource is None:
        return ""
    semantic = {
        key: resource.get(key)
        for key in (
            "resource_id",
            "resource_type",
            "owner_context",
            "tenant",
            "state",
            "data",
            "version",
        )
    }
    payload = json.dumps(
        semantic, sort_keys=True, separators=(",", ":"), default=str
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _status(result: object) -> int:
    if not isinstance(result, dict):
        return 0
    try:
        return int(result.get("status") or 0)
    except (TypeError, ValueError):
        return 0


class LabEffectExecutor:
    """One approved synthetic state change, with reset and re-read verification."""

    def __init__(
        self, store: Store, domain: StatefulMockDomain | None = None
    ) -> None:
        if domain is None:
            domain = StatefulMockDomain(store)
        if not isinstance(domain, StatefulMockDomain):
            raise TypeError(
                "The lab effect executor requires a StatefulMockDomain; it must "
                "never run against a network, browser or live-backed domain"
            )
        if getattr(domain, "store", None) is not store:
            raise TypeError(
                "The synthetic domain must be bound to the executor's store"
            )
        self.store = store
        self.domain = domain

    def execute(
        self,
        *,
        engagement_id: str,
        approval_id: str,
        operation_fingerprint: str,
        action: str,
        resource_id: str,
        action_url: str,
        account_context: str = "account-a",
    ) -> dict[str, Any]:
        if self.store.is_global_kill_switch_active():
            raise EffectExecutionRefused(
                "The global kill switch is active; no state change may run."
            )
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise EffectExecutionRefused("The Engagement does not exist.")
        if engagement.state != EngagementState.ACTIVE:
            raise EffectExecutionRefused(
                "The Engagement is not ACTIVE; state-changing work is refused."
            )
        prior = self.store.get_effect_execution_by_fingerprint(
            engagement_id, operation_fingerprint
        )
        if prior is not None:
            raise EffectExecutionRefused(
                "This operation was already executed "
                f"(state: {prior['state']}); it is not replayed.",
                execution=prior,
            )
        approval = self.store.get_approval(approval_id)
        if approval is None:
            raise EffectExecutionRefused("The approval does not exist.")
        if approval["engagement_id"] != engagement_id:
            raise EffectExecutionRefused(
                "The approval belongs to another Engagement."
            )
        if approval["state"] != "APPROVED":
            raise EffectExecutionRefused(
                "The operation requires an APPROVED researcher approval."
            )
        if approval["operation_fingerprint"] != operation_fingerprint:
            raise EffectExecutionRefused(
                "The approval is bound to a different operation fingerprint."
            )
        if not self._approval_matches(approval, action, resource_id):
            raise EffectExecutionRefused(
                "The approval is bound to a different action or resource."
            )
        if not self._url_matches(action_url, action, resource_id):
            raise EffectExecutionRefused(
                "The action URL does not match the declared action and resource."
            )

        self.domain.ensure_seeded(engagement_id)
        try:
            before = self.domain.get_resource(engagement_id, resource_id)
        except Exception as exc:  # noqa: BLE001 - a read failure is a refusal
            raise EffectExecutionRefused(
                f"The synthetic state could not be read ({type(exc).__name__})."
            ) from exc
        if before is None:
            raise EffectExecutionRefused(
                "The synthetic resource does not exist; nothing was executed."
            )
        before_hash = _resource_hash(before)

        try:
            execution = self.store.begin_effect_execution(
                engagement_id,
                approval_id=approval_id,
                operation_fingerprint=operation_fingerprint,
                policy_version=int(engagement.policy_version),
                action=action,
                resource_id=resource_id,
                before_hash=before_hash,
            )
        except EffectExecutionRefused:
            raise
        except Exception as exc:  # noqa: BLE001 - a store failure is a refusal
            raise EffectExecutionRefused(
                f"The execution could not be recorded ({type(exc).__name__}): {exc}"
            ) from exc
        execution_id = str(execution["execution_id"])

        try:
            result = self.domain.apply_workflow(
                OperationIntent(
                    engagement_id,
                    "POST",
                    action_url,
                    OperationClass.STATE_CHANGING,
                    "lab effect execution",
                    account_context=account_context,
                ),
                secure=True,
            )
            after = self.domain.get_resource(engagement_id, resource_id)
            after_hash = _resource_hash(after)
            mutated = after is None or after_hash != before_hash
            restored, restored_hash, reset_reason = self._reset_and_read(
                engagement_id, resource_id, before_hash
            )
            status = _status(result)
            reason = (
                f"status_{status}"
                if mutated
                else f"effect_not_observed:status_{status}"
            )
            if not restored:
                reason = f"{reason};{reset_reason}"
            return self.store.finish_effect_execution(
                execution_id,
                state=(
                    "ROLLED_BACK"
                    if mutated and restored
                    else "NO_EFFECT"
                    if not mutated and restored
                    else "RECOVERY_REQUIRED"
                ),
                effect_observed=mutated,
                restored=restored,
                after_hash=after_hash,
                restored_hash=restored_hash,
                reason=reason,
            )
        except Exception as exc:  # noqa: BLE001 - the state must be recorded
            self._recover(
                execution_id,
                engagement_id,
                resource_id,
                before_hash,
                reason=f"effect_raised:{type(exc).__name__}",
            )
            return self.store.get_effect_execution(execution_id) or {}

    @staticmethod
    def _approval_matches(
        approval: dict[str, Any], action: str, resource_id: str
    ) -> bool:
        try:
            request = json.loads(str(approval.get("request_json") or "{}"))
        except (TypeError, ValueError):
            return False
        if not isinstance(request, dict):
            return False
        bound_action = request.get("action")
        bound_resource = request.get("resource")
        if bound_action in (None, "") or bound_resource in (None, ""):
            # The executor requires an approval that names both, so a fingerprint
            # alone cannot authorise an arbitrary action on an arbitrary resource.
            return False
        return str(bound_action) == action and str(bound_resource) == resource_id

    @staticmethod
    def _url_matches(action_url: str, action: str, resource_id: str) -> bool:
        try:
            split = urlsplit(action_url.split("#", 1)[0])
        except ValueError:
            return False
        if not is_loopback_origin(f"{split.scheme}://{split.netloc}"):
            return False
        path = split.path.rstrip("/")
        segments = [segment for segment in path.split("/") if segment]
        if action not in segments:
            return False
        if resource_id not in segments:
            return False
        return segments[-1] == action

    def _reset_and_read(
        self, engagement_id: str, resource_id: str, before_hash: str
    ) -> tuple[bool, str, str]:
        try:
            self.domain.reset_engagement(engagement_id)
            restored = self.domain.get_resource(engagement_id, resource_id)
        except Exception as exc:  # noqa: BLE001 - a failed reset is the finding
            return False, "", f"reset_failed:{type(exc).__name__}"
        restored_hash = _resource_hash(restored)
        return (
            bool(before_hash) and restored_hash == before_hash,
            restored_hash,
            "reset_verified",
        )

    def _recover(
        self,
        execution_id: str,
        engagement_id: str,
        resource_id: str,
        before_hash: str,
        *,
        reason: str,
    ) -> None:
        observed = False
        try:
            current = self.domain.get_resource(engagement_id, resource_id)
            observed = current is None or _resource_hash(current) != before_hash
        except Exception:  # noqa: BLE001 - an unreadable state is not "no effect"
            observed = False
        restored, restored_hash, reset_reason = self._reset_and_read(
            engagement_id, resource_id, before_hash
        )
        try:
            self.store.finish_effect_execution(
                execution_id,
                state="RECOVERY_REQUIRED",
                effect_observed=observed,
                restored=restored,
                restored_hash=restored_hash,
                reason=reason if restored else f"{reason};{reset_reason}",
            )
        except (KeyError, ValueError):
            # The row may already have been finished or never started. It stays
            # visible for a human rather than being retried.
            return


__all__ = ["EffectExecutionRefused", "LabEffectExecutor"]
