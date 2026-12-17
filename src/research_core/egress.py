"""Mandatory local Egress Broker for mock-only execution.

The broker is a second, independent gate after the Policy Gateway. It:
- refuses anything that is not a reserved/local mock destination;
- re-checks current scope rules, including exclusions;
- issues a single-use, operation-bound permit;
- records authorization, denial, dispatch, and completion events.

It makes no network call. Its purpose is to keep a defense-in-depth boundary
that a future live transport must pass through.
"""
from __future__ import annotations

import ipaddress
import time
import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit

from research_core.authority import operation_fingerprint
from research_core.domain import OperationIntent, PolicyDecision, PolicyOutcome, parse_target_url
from research_core.store import Store

_ALLOWED_METHODS = {"GET", "HEAD", "POST"}


@dataclass(frozen=True)
class EgressPermit:
    permit_id: str
    operation_id: str
    engagement_id: str
    method: str
    destination: str
    issued_at: float
    ttl_seconds: float
    fingerprint: str = ""
    effect_tier: str = ""
    approval_id: str = ""


class EgressDenied(RuntimeError):
    pass


def is_local_mock_destination(url: str) -> bool:
    """True when *url* addresses a reserved or private destination.

    Direction matters, and it differs per caller:

    - The mock broker uses this as an **allow** gate: only these destinations
      may be dispatched, and it makes no network call.
    - The live transport uses it as a **refuse** gate: anything matching is
      rejected as belonging to the mock broker rather than the live path.

    Because the live transport refuses what this returns True for, an
    over-broad answer here fails *closed* on the live path. This function does
    return True for every private literal, including link-local metadata
    addresses such as ``169.254.169.254``; on the mock broker that is harmless
    (nothing is sent), and on the live path it causes a refusal, which is the
    safe direction. Do not narrow this to "loopback only" without deciding what
    should happen to a private-range target on the live path — narrowing it
    would make those addresses *eligible* for the live transport.
    """
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    if host.endswith(".test"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private and not address.is_global


class LocalEgressBroker:
    """Single-process, mock-only implementation of the Egress Broker contract."""

    def __init__(self, store: Store, *, permit_ttl_seconds: float = 30.0):
        if permit_ttl_seconds <= 0:
            raise ValueError("Egress permit TTL must be positive")
        self.store = store
        self.permit_ttl_seconds = permit_ttl_seconds
        self._permits: dict[str, EgressPermit] = {}
        self._consumed: set[str] = set()

    def authorize(
        self,
        operation_id: str,
        intent: OperationIntent,
        decision: PolicyDecision,
    ) -> EgressPermit:
        if decision.outcome is not PolicyOutcome.ALLOW:
            self._deny(operation_id, intent, "Policy decision is not ALLOW")
        method = intent.method.upper()
        if method not in _ALLOWED_METHODS:
            self._deny(operation_id, intent, f"Method {method} is not allowed for mock egress")
        if not is_local_mock_destination(intent.url):
            self._deny(
                operation_id,
                intent,
                "Destination is not a reserved local mock destination",
            )
        try:
            target = parse_target_url(intent.url)
        except ValueError as exc:
            self._deny(operation_id, intent, f"Destination is malformed: {exc}")
        rules = self.store.get_scope_rules(intent.engagement_id)
        if not rules:
            self._deny(operation_id, intent, "No current scope rules exist")
        if any(rule.excluded and rule.matches(target) for rule in rules):
            self._deny(operation_id, intent, "Destination is explicitly excluded")
        if not any(not rule.excluded and rule.matches(target) for rule in rules):
            self._deny(operation_id, intent, "Destination is outside current scope")
        # DDR-07: classify the operation's actual effect before issuing a permit.
        #
        # Scope answers "may we touch this destination"; this answers "may we do
        # this to it", which an HTTP-method allow-list cannot. Two different
        # requirements follow from the classification, and this broker is subject
        # to only the first of them:
        #
        # - The effect must be *establishable*. An operation whose effect cannot
        #   be determined is refused, because "we could not tell" must never read
        #   as "safe".
        # - Approval tiers bind *real* effects. This broker makes no network call
        #   (`network_request_sent` is always false), so a state-changing
        #   classification here describes what a live send would have done. It is
        #   recorded as a rehearsal finding, not enforced as a consent
        #   requirement -- refusing to dispatch a no-op because no human approved
        #   the no-op would be ceremony, and it would break the mock pipeline
        #   without preventing any harm. The live transport, if ever enabled, is
        #   where the tiers are enforced.
        from research_core.effect_authorisation import classify_effect

        assessment = classify_effect(
            method=method,
            resource=target.path,
            declared_intent=intent.purpose,
        )
        if assessment.confidence.value == "UNKNOWN":
            self._deny(
                operation_id,
                intent,
                "Effect could not be established for this operation: "
                + "; ".join(assessment.reasons),
            )
        permit = EgressPermit(
            permit_id=str(uuid.uuid4()),
            operation_id=operation_id,
            engagement_id=intent.engagement_id,
            method=method,
            destination=f"{target.scheme}://{target.host}:{target.port}",
            issued_at=time.monotonic(),
            ttl_seconds=self.permit_ttl_seconds,
            fingerprint=operation_fingerprint(intent),
            effect_tier=assessment.tier.value,
        )
        self._permits[permit.permit_id] = permit
        self.store.record_egress_event(
            intent.engagement_id,
            operation_id=operation_id,
            method=method,
            destination_origin=permit.destination,
            outcome="AUTHORIZED",
            reason="Broker authorized a local mock destination",
        )
        return permit

    def consume(self, permit: EgressPermit, intent: OperationIntent) -> None:
        if permit.permit_id in self._consumed:
            self._deny(permit.operation_id, intent, "Egress permit already consumed")
        issued = self._permits.get(permit.permit_id)
        if issued != permit:
            self._deny(permit.operation_id, intent, "Unknown or altered egress permit")
        if permit.operation_id == "" or permit.engagement_id != intent.engagement_id:
            self._deny(permit.operation_id, intent, "Permit does not match the operation")
        if permit.fingerprint != operation_fingerprint(intent):
            self._deny(
                permit.operation_id,
                intent,
                "Permit fingerprint does not match the operation intent",
            )
        if time.monotonic() - permit.issued_at > permit.ttl_seconds:
            self._deny(permit.operation_id, intent, "Egress permit expired")
        self._consumed.add(permit.permit_id)
        self.store.record_egress_event(
            intent.engagement_id,
            operation_id=permit.operation_id,
            method=permit.method,
            destination_origin=permit.destination,
            outcome="DISPATCHED",
            reason="Permit consumed for local mock dispatch",
        )

    def record_result(
        self,
        permit: EgressPermit,
        intent: OperationIntent,
        *,
        outcome: str,
        evidence_id: str | None,
    ) -> None:
        self.store.record_egress_event(
            intent.engagement_id,
            operation_id=permit.operation_id,
            method=permit.method,
            destination_origin=permit.destination,
            outcome=outcome,
            reason=f"Local mock dispatch result; evidence={evidence_id}",
        )

    def _deny(self, operation_id: str, intent: OperationIntent, reason: str) -> None:
        try:
            destination = f"{urlsplit(intent.url).scheme}://{urlsplit(intent.url).netloc}"
        except ValueError:
            destination = "[invalid]"
        if self.store.get_engagement(intent.engagement_id) is not None:
            self.store.record_egress_event(
                intent.engagement_id,
                operation_id=operation_id,
                method=intent.method.upper()[:16],
                destination_origin=destination,
                outcome="DENIED",
                reason=reason,
            )
        raise EgressDenied(reason)

    def list_events(self, engagement_id: str) -> list[dict[str, object]]:
        return self.store.list_egress_events(engagement_id)
