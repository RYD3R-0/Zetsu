"""Local principal registry and protected Evidence access.

This is an application-level authorization gate with an append-only access
audit. It is not an OS-enforced viewer. Principals are local records; no network
identity provider is contacted.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from research_core.store import EvidenceStore, Store


@dataclass(frozen=True)
class Principal:
    principal_id: str
    kind: str
    roles: frozenset[str]
    engagement_ids: frozenset[str] = field(default_factory=frozenset)

    def may_read_evidence(self, engagement_id: str) -> bool:
        if "EVIDENCE_READ" not in self.roles:
            return False
        return not self.engagement_ids or engagement_id in self.engagement_ids


class PrincipalRegistry:
    def __init__(self):
        self._principals: dict[str, Principal] = {}

    def register(
        self,
        principal_id: str,
        *,
        kind: str,
        roles: set[str] | frozenset[str],
        engagement_ids: set[str] | frozenset[str] | None = None,
    ) -> Principal:
        if not principal_id.strip():
            raise ValueError("Principal identifier is required")
        if kind not in {"RESEARCHER", "AGENT", "SYSTEM"}:
            raise ValueError("Unsupported principal kind")
        if not roles:
            raise ValueError("At least one role is required")
        principal = Principal(
            principal_id=principal_id.strip(),
            kind=kind,
            roles=frozenset(roles),
            engagement_ids=frozenset(engagement_ids or ()),
        )
        self._principals[principal.principal_id] = principal
        return principal

    def get(self, principal_id: str) -> Principal | None:
        return self._principals.get(principal_id)


class EvidenceAccessController:
    def __init__(self, store: Store, evidence_store: EvidenceStore, registry: PrincipalRegistry):
        self.store = store
        self.evidence_store = evidence_store
        self.registry = registry

    def read(
        self,
        *,
        principal_id: str,
        evidence_id: str,
        purpose: str,
    ) -> bytes:
        if not purpose.strip():
            raise ValueError("Evidence access purpose is required")
        principal = self.registry.get(principal_id)
        if principal is None:
            raise PermissionError("Unknown Evidence principal")
        record = self.store.get_evidence(evidence_id)
        if record is None:
            raise KeyError("Evidence record does not exist")
        if not principal.may_read_evidence(str(record["engagement_id"])):
            self.store.record_evidence_access(
                evidence_id,
                accessor=principal_id,
                purpose=purpose,
                outcome="DENIED",
            )
            raise PermissionError("Principal is not authorized to read this Evidence")
        return self.evidence_store.read_verified(
            evidence_id,
            accessor=principal_id,
            purpose=purpose,
        )
