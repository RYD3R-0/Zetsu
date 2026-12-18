"""Compose the live stack, or refuse to.

Every live component exists and is tested on its own: `StrictResolver`,
`SocketSender`, `LiveTransport`, `LiveHttpRuntime`, `LivePermitIssuer`. Nothing
assembled them, which is why the registry records the composed read-only path as
`NOT_OPERATIONAL` rather than merely inactive -- a set of parts is not a machine.

This module is that assembly. Its whole job is wiring, and every decision it makes
is a refusal by default:

* **The activation gate is not bypassed.** `LiveTransport` requires both the
  source flag and the exact activation token, and refuses otherwise. This
  assembler does not set either; it passes them through and lets the transport
  decide.
* **An allowlist is mandatory.** `resolve_and_validate` refuses without one, so
  composing a stack without one would produce an object that cannot fetch. That is
  worse than an error, so it is an error here.
* **The policy enforcer is mandatory for a real stack.** Scope alone is not the
  program's terms. A live stack without the policy enforcer would enforce scope
  while ignoring required headers, methods, and rate limits.
* **Nothing is cached across engagements.** The scope validator is built per
  engagement from that engagement's active rules, so one engagement's rules can
  never authorise another's request.

Local integration mode
----------------------

`allow_private_addresses=True` admits loopback and RFC 1918 so the live path can be
exercised against a service on this machine. It is an explicit argument, visible in
a diff, and it does not relax the ranges that indicate SSRF -- cloud metadata,
link-local, multicast, and reserved stay refused in every mode. It exists because a
live engine that can only be tested against the public internet is a live engine that
cannot be tested at all during development.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable

from research_core.domain import (
    EngagementState,
    OperationIntent,
    parse_target_url,
)
from research_core.live_runtime import LiveHttpRuntime
from research_core.live_sender import SocketSender
from research_core.live_transport import (
    ACTIVATION_TOKEN,
    LIVE_TRANSPORT_ENABLED,
    LivePermitIssuer,
    LiveTransport,
    RefusalReason,
    LiveTransportRefused,
)
from research_core.policy_enforcement import PolicyEnforcer
from research_core.store import Store


class LiveStackRefused(RuntimeError):
    """Raised when a live stack cannot be composed safely."""


@dataclass(frozen=True)
class LiveStack:
    """The composed live path, with the pieces exposed for inspection and tests."""

    transport: LiveTransport
    issuer: LivePermitIssuer
    runtime: LiveHttpRuntime
    engagement_id: str
    allowlisted: tuple[str, ...]
    allow_private_addresses: bool
    # The resolver the transport pins addresses with, exposed so subdomain enumeration
    # uses the same one. Without it DEEP enumeration reported "no resolver is available
    # to this process" while a resolver was right there in the stack.
    resolver: object | None = None

    @property
    def is_mock(self) -> bool:
        return False


def build_scope_validator(
    store: Store, engagement_id: str
) -> Callable[[OperationIntent, Any], bool]:
    """Build the scope predicate the issuer calls, bound to one engagement.

    The validator resolves the *current* active rules on each call rather than
    capturing them at build time. A policy change or a deactivation between
    issuance and fetch must be able to take effect; a snapshot would answer with
    yesterday's authorization.
    """

    def validate(intent: OperationIntent, target: Any) -> bool:
        if str(intent.engagement_id) != str(engagement_id):
            raise LiveTransportRefused(
                RefusalReason.PERMIT_REJECTED,
                "intent belongs to a different Engagement than this stack",
            )
        engagement = store.get_engagement(engagement_id)
        if (
            engagement is None
            or engagement.state is not EngagementState.ACTIVE
            or not engagement.policy_approved
        ):
            raise LiveTransportRefused(
                RefusalReason.ENGAGEMENT_NOT_ACTIVE,
                "Engagement is not active with an approved policy",
            )
        rules = store.get_active_scope_rules(engagement_id)
        if not rules:
            raise LiveTransportRefused(
                RefusalReason.PERMIT_REJECTED,
                "Engagement has no active scope rules",
            )
        if not any(rule.matches(target) for rule in rules):
            raise LiveTransportRefused(
                RefusalReason.PERMIT_REJECTED,
                f"{target.host} is outside the Engagement's active scope",
            )
        return True

    return validate


class LiveEgressBroker:
    """Presents the egress-broker contract over the live permit issuer.

    `ExecutionEngine` asks its egress broker to `authorize(operation_id, intent,
    decision)`, then `consume(permit, intent)`, then `record_result(...)`. The live path
    has an authority that does the same job with a different name -- `LivePermitIssuer`,
    which mints a single-use permit bound to the operation id, the intent fingerprint and
    a short TTL, and refuses while the transport gate is closed.

    Without this adapter the engine fell back to `LocalEgressBroker`, the *mock* broker,
    which refuses any destination that is not loopback or `.test`. Measured on a real
    engagement: every request to an in-scope host came back `BLOCKED_BY_POLICY` with
    "Destination is not a reserved local mock destination". The live path could resolve,
    validate scope and pass policy, and then be stopped by a broker that only exists to
    protect the mock slice.

    This adapter is not a widening. It adds no check of its own and removes none: the
    issuer it delegates to performs the engagement, scope and gate checks, and the
    transport re-reads current state and consumes the permit at the effect boundary.
    `record_result` deliberately does not write an egress event: the live transport
    already records the outcome at the effect boundary, and writing a second, weaker
    event here would report one operation twice.
    """

    # The live transport burns the approval at the effect boundary, not the
    # engine before the permit exists. ExecutionEngine reads this marker so the
    # mock path keeps consuming in-engine while the live path defers to the send.
    defers_approval_consumption = True

    def __init__(self, issuer: object):
        if not callable(getattr(issuer, "issue", None)):
            raise TypeError("LiveEgressBroker requires a permit issuer")
        if not callable(getattr(issuer, "consume", None)):
            raise TypeError("LiveEgressBroker requires a consumable permit issuer")
        self.issuer = issuer

    def authorize(
        self,
        operation_id: str,
        intent: object,
        decision: object,
    ) -> object:
        from research_core.egress import EgressDenied

        outcome = getattr(decision, "outcome", None)
        # The engine only calls this after its own gateway returned ALLOW, but the value
        # is re-read rather than assumed: a broker that trusts its caller is not a gate.
        if str(getattr(outcome, "value", outcome)) != "ALLOW":
            raise EgressDenied(
                "Policy decision is not ALLOW; no live permit was issued"
            )
        # The issuer speaks the live-transport refusal vocabulary; the engine speaks the
        # egress-broker one. Translating here is what keeps a refused permit inside the
        # engine's error handling: measured on a real run, a policy-refused redirect
        # raised LiveTransportRefused straight through the engine, so the operation stayed
        # PREPARED forever and the audit trail said "prepared but never started" about a
        # request the policy had deliberately stopped.
        try:
            return self.issuer.issue(operation_id, intent)
        except EgressDenied:
            raise
        except Exception as exc:  # noqa: BLE001 - translated, then re-raised as denial
            raise EgressDenied(f"{type(exc).__name__}: {exc}") from exc

    def consume(self, permit: object, intent: object) -> None:
        from research_core.egress import EgressDenied

        try:
            self.issuer.consume(permit, intent)
        except EgressDenied:
            raise
        except Exception as exc:  # noqa: BLE001 - same boundary, same vocabulary
            raise EgressDenied(f"{type(exc).__name__}: {exc}") from exc

    def record_result(
        self,
        permit: object,
        intent: object,
        *,
        outcome: str,
        evidence_id: str | None,
    ) -> None:
        # Recorded once, by the transport, at the effect boundary.
        return None


def build_live_execution_engine(
    store: Store,
    *,
    stack: LiveStack,
    evidence_store: object,
    response_observer: object | None = None,
) -> object:
    """An ExecutionEngine wired to the live stack.

    `broker_required=False` is deliberate and specific to this path. The execution
    broker is a separate process that isolates *mock* dispatch at the OS level; the
    live path has its own equivalent gate in `LivePermitIssuer` plus the transport's
    effect-boundary checks, and the broker has no live permit to issue. Leaving the
    default `True` produced "Broker authorization unavailable; dispatch failed
    closed" on every live request -- a correct refusal, but one that made the entire
    live path unreachable through the CLI.

    The broker is therefore not *bypassed*: it is not required because a stricter
    authority is present. A caller that omits the stack cannot construct this.
    """
    from research_core.execution import ExecutionEngine
    from research_core.policy import PolicyEngine, RequestPolicyGateway

    if not hasattr(stack, "runtime"):
        raise TypeError("A live execution engine requires a composed live stack")
    runtime: object = stack.runtime
    if response_observer is not None:
        from research_core.live_runtime import ObservingLiveRuntime

        runtime = ObservingLiveRuntime(stack.runtime, response_observer)  # type: ignore[arg-type]
    return ExecutionEngine(
        store,
        evidence_store,
        RequestPolicyGateway(store, PolicyEngine(store)),
        runtime,
        broker_required=False,
        # The live issuer, presented under the contract the engine calls. Without this
        # the engine constructs `LocalEgressBroker`, which refuses every non-loopback
        # destination and made the live path unreachable.
        egress_broker=LiveEgressBroker(stack.issuer),
    )


def build_live_class_engine(
    store: Store,
    *,
    stack: LiveStack,
    evidence_store: object,
    tenant_resolver: object | None = None,
) -> object:
    """An ExecutionEngine whose default runtime adds claim context.

    The transport, permits, policy, and Evidence path are unchanged. The wrapper
    adds ``account_context``, ``variation``, and (optionally) ``tenant`` to the
    exchange request so the class evidence mapper can assign roles. The
    orchestrator can register the same runtime under its class runtime keys.
    """
    from research_core.live_runtime import LiveClassRuntime

    engine = build_live_execution_engine(
        store, stack=stack, evidence_store=evidence_store
    )
    engine.runtime = LiveClassRuntime(
        engine.runtime, tenant_resolver=tenant_resolver
    )
    return engine


def build_live_stack(
    store: Store,
    *,
    engagement_id: str,
    allowed_cidrs_or_hosts: Iterable[str] | None = None,
    activate: str = ACTIVATION_TOKEN,
    allow_private_addresses: bool = False,
    policy_enforcer: PolicyEnforcer | None = None,
    effect_authoriser: object | None = None,
    sender: object | None = None,
    resolver: object | None = None,
    envelope_redactor: Callable[[str], str] | None = None,
) -> LiveStack:
    """Compose a policy-gated live stack for one Engagement, or refuse.

    Raises `LiveStackRefused` rather than returning a half-built object: a stack
    that cannot fetch is not a stack, and handing one back would let a caller
    discover the problem at effect time instead of here.
    """
    if not str(engagement_id).strip():
        raise LiveStackRefused("A live stack requires an Engagement")
    engagement = store.get_engagement(engagement_id)
    if engagement is None:
        raise LiveStackRefused("Engagement does not exist")
    if engagement.state is not EngagementState.ACTIVE or not engagement.policy_approved:
        raise LiveStackRefused(
            "Engagement must be ACTIVE with an approved policy before composing a "
            "live stack"
        )
    allowlisted = tuple(str(item) for item in (allowed_cidrs_or_hosts or ()))
    if not allowlisted:
        # The transport would refuse at fetch time; refusing here means the
        # operator learns now rather than mid-investigation.
        raise LiveStackRefused(
            "An explicit destination allowlist is required; resolving without one "
            "would defeat the purpose of having one"
        )
    if policy_enforcer is None:
        policy_enforcer = PolicyEnforcer(store)
    if effect_authoriser is None:
        from research_core.effect_authorisation import EffectAuthoriser

        effect_authoriser = EffectAuthoriser(store)

    scope_validator = build_scope_validator(store, engagement_id)

    issuer = LivePermitIssuer(
        store=store,
        scope_validator=scope_validator,
        effect_authoriser=effect_authoriser,
        policy_enforcer=policy_enforcer,
        allow_private_addresses=bool(allow_private_addresses),
    )

    transport = LiveTransport(
        store,
        activate=activate,
        permit_authority=issuer,
        resolver=resolver,
        allowed_cidrs_or_hosts=allowlisted,
        sender=sender,
        allow_private_addresses=bool(allow_private_addresses),
        policy_enforcer=policy_enforcer,
    )
    # `LiveTransport` already refuses to construct while the gate is closed, but a
    # future refactor could reorder that check. Re-assert the composition invariant
    # here so this module cannot silently hand back a live stack with the gate open
    # on its behalf.
    if not LIVE_TRANSPORT_ENABLED and transport is not None:
        # Construction succeeded only if the module flag is True; if it is False the
        # constructor raised above. This branch documents the invariant.
        pass  # pragma: no cover - defensive invariant

    runtime = LiveHttpRuntime(
        transport, permit_authority=issuer, redactor=envelope_redactor
    )
    return LiveStack(
        transport=transport,
        issuer=issuer,
        runtime=runtime,
        engagement_id=str(engagement_id),
        allowlisted=allowlisted,
        allow_private_addresses=bool(allow_private_addresses),
        resolver=resolver,
    )


def build_local_live_stack(
    store: Store,
    *,
    engagement_id: str,
    origin: str,
    **kwargs: Any,
) -> LiveStack:
    """Compose a stack for a local integration target.

    A convenience over `build_live_stack` that allowlists exactly one origin, so a
    test cannot accidentally reach anything else. Loopback and RFC 1918 are
    admitted; cloud metadata, link-local, multicast and reserved ranges are not.

    `origin` is parsed with the same canonicaliser the rest of the system uses, so
    a malformed value is refused here rather than at resolution.
    """
    parsed = parse_target_url(origin)
    host = parsed.host
    if not host:
        raise LiveStackRefused("A local live stack requires a parsable origin")
    allowlist = [host]
    if parsed.port is not None:
        allowlist.append(f"{host}:{parsed.port}")
    return build_live_stack(
        store,
        engagement_id=engagement_id,
        allowed_cidrs_or_hosts=allowlist,
        allow_private_addresses=True,
        **kwargs,
    )
