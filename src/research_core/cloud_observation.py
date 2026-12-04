"""Deterministic local cloud/storage configuration observations (CLS-CLOUD).

The approved MIS-03 semantics are "storage or cloud permissions are over-broad".
Real bucket policy can only be attested by a live provider control plane, which
the Strict Mock-Only phase forbids. What *is* representable locally, and is what
this module implements, is the observation layer that a future live adapter would
feed: parse a captured, synthetic storage-policy document and decide
deterministically whether it grants public access.

This is deliberately NOT a fake live adapter:

- the only input is a local, synthetic policy document supplied by the caller;
- no provider client, credential, DNS name, or network call exists;
- the observation is what a live adapter would return, so live collection keeps
  the same consumer;
- ``MIS-03`` stays ``OBSERVATION_ONLY`` with an explicit reason: the *observation*
  is mock-representable, the *live collection* is not.

No finding or conclusion is produced here. It emits an observation record that
callers attach as Evidence; the normal claim/verification path decides.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from research_core.store import Store

# A policy statement that makes the bucket readable by anonymous principals.
PUBLIC_PRINCIPALS = {"*", "allusers", "authenticatedusers"}


@dataclass(frozen=True)
class StoragePolicyObservation:
    bucket: str
    public_read: bool
    public_write: bool
    anonymous_principals: tuple[str, ...]
    statement_count: int
    digest: str

    def as_dict(self) -> dict[str, object]:
        return {
            "bucket": self.bucket,
            "public_read": self.public_read,
            "public_write": self.public_write,
            "anonymous_principals": list(self.anonymous_principals),
            "statement_count": self.statement_count,
            "live_provider_contacted": False,
            "digest": self.digest,
        }


def _normalise_principals(statement: dict[str, object]) -> list[str]:
    principal = statement.get("Principal")
    if isinstance(principal, str):
        return [principal]
    if isinstance(principal, dict):
        values = principal.get("AWS") or principal.get("GCP") or principal.get("Azure")
        if isinstance(values, str):
            return [values]
        if isinstance(values, list):
            return [str(item) for item in values]
    if isinstance(principal, list):
        return [str(item) for item in principal]
    return []


def _actions(statement: dict[str, object]) -> list[str]:
    action = statement.get("Action") or statement.get("action")
    if isinstance(action, str):
        return [action]
    if isinstance(action, list):
        return [str(item) for item in action]
    return []


def observe_storage_policy(
    policy_document: dict[str, object], *, bucket: str
) -> StoragePolicyObservation:
    """Deterministically evaluate a *synthetic* storage policy document.

    The evaluator only reasons about declared public principals and actions. It
    does not resolve identities, call a provider, or verify that the document is
    the currently deployed policy; that is the live adapter's job.
    """
    if not bucket.strip():
        raise ValueError("Storage policy observation requires a bucket name")
    statements = policy_document.get("Statement") or policy_document.get("statements")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        raise ValueError("Storage policy document has no statement list")
    anonymous: list[str] = []
    public_read = False
    public_write = False
    for statement in statements:
        if not isinstance(statement, dict):
            continue
        if str(statement.get("Effect", "")).lower() != "allow":
            continue
        principals = [
            principal
            for principal in _normalise_principals(statement)
            if principal.lower() in PUBLIC_PRINCIPALS
        ]
        if not principals:
            continue
        anonymous.extend(principals)
        for action in _actions(statement):
            lowered = action.lower()
            if lowered.endswith("getobject") or lowered in {"s3:getobject", "*"} or lowered == "get":
                public_read = True
            if lowered.endswith("putobject") or lowered in {"s3:putobject", "*"} or lowered == "put":
                public_write = True
    digest = hashlib.sha256(
        json.dumps(policy_document, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()
    return StoragePolicyObservation(
        bucket=bucket,
        public_read=public_read,
        public_write=public_write,
        anonymous_principals=tuple(sorted(set(anonymous))),
        statement_count=len(statements),
        digest=digest,
    )


class CloudObservationService:
    """Record local storage-policy observations as Evidence; never contact a provider."""

    def __init__(self, store: Store, evidence_store: object):
        self.store = store
        self.evidence_store = evidence_store

    def record(
        self,
        engagement_id: str,
        *,
        bucket: str,
        policy_document: dict[str, object],
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Cloud observation requires an existing Engagement")
        observation = observe_storage_policy(policy_document, bucket=bucket)
        payload = {
            "observation_type": "STORAGE_POLICY",
            "source": "synthetic-local-policy-document",
            "observation": observation.as_dict(),
            "live_provider_contacted": False,
            "network_request_sent": False,
        }
        evidence_id, digest = self.evidence_store.save(
            engagement_id=engagement_id,
            evidence_type="MOCK_CLOUD_OBSERVATION",
            raw_bytes=json.dumps(payload, sort_keys=True).encode("utf-8"),
            metadata={
                "bucket": bucket,
                "observation_type": "STORAGE_POLICY",
                "live_provider_contacted": False,
            },
        )
        self.store.record_event(
            engagement_id,
            "CLOUD_OBSERVATION_RECORDED",
            {
                "evidence_id": evidence_id,
                "bucket": bucket,
                "public_read": observation.public_read,
                "public_write": observation.public_write,
                "network_request_sent": False,
            },
        )
        return {
            "evidence_id": evidence_id,
            "digest": digest,
            "observation": observation.as_dict(),
            "readiness": "OBSERVATION_ONLY",
            "live_collection": "BLOCKED_BY_ENVIRONMENT",
        }

    def live_inventory(self, engagement_id: str) -> dict[str, object]:
        """Live cloud inventory is not implemented; it fails closed by design.

        No provider adapter is registered for cloud inventory, and none may be
        added in this phase. Refusing here keeps the boundary in one place instead
        of letting a caller believe a live collection path exists.
        """
        from research_core.adapters import AdapterDisabled

        raise AdapterDisabled(
            "Live cloud inventory requires an authorized provider adapter, which "
            "does not exist in the Strict Mock-Only phase; only local synthetic "
            "policy observation is available"
        )


__all__ = [
    "CloudObservationService",
    "StoragePolicyObservation",
    "observe_storage_policy",
]