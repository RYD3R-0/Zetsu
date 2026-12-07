"""Adaptive taxonomy intelligence: observe, propose, and gate taxonomy change.

Governance (DDR-02, decided)

    Subclass IDs are a permanent public identity. An existing ID is never
    silently repurposed, because historical findings, Evidence and coverage
    records must stay interpretable across versions. Change happens through a
    versioned, append-only transition that only an APPROVER may authorise, and
    deprecation retires an ID without erasing it: a retired ID still resolves
    for history but cannot receive new classifications.

Intelligence

    The registry must not be treated as an unquestionable boundary. This module
    watches what investigations actually produce and notices when the taxonomy
    stops fitting:

    - an observed behavior that maps to no subclass at all;
    - repeated classification of the same shape into several subclasses, which
      usually means one of them is redundant or the split is wrong;
    - a subclass that keeps being reached only through an alias, which suggests
      the canonical ID is not the one people think in.

    Those signals become *proposals* with reasoning, supporting Evidence and a
    computed impact assessment. A proposal is a recommendation, never an effect.
    Nothing here changes the taxonomy; approval does, and approval is a separate
    authorised act.

Why the split matters

    Discovery is cheap and should be continuous. Applying a change rewrites what
    historical numbers mean, so it must be deliberate, attributable, and
    reversible in intent. Keeping those two in one function is how a system ends
    up silently redefining its own past.
"""
from __future__ import annotations

import json
import uuid
from collections import Counter, defaultdict
from typing import Any

from research_core.store import Store
from research_core.taxonomy import CLASSES, TAXONOMY_VERSION, TaxonomyRegistry

PROPOSAL_KINDS = frozenset(
    {
        "NEW_SUBCLASS",        # an observed shape has no subclass
        "MERGE_SUBCLASSES",    # two or more subclasses keep being confused
        "ALIAS",               # one ID is genuinely the same thing as another
        "DEPRECATE",           # an ID no longer earns its place
        "RECLASSIFY",          # an existing classification looks wrong
    }
)

PROPOSAL_STATUSES = frozenset(
    {"PROPOSED", "APPROVED", "REJECTED", "SUPERSEDED", "APPLIED"}
)

# A subclass reached only through an alias this many times is a hint that the
# canonical ID is not the one being used in practice.
_ALIAS_PRESSURE_THRESHOLD = 3
# The same entity classified into this many subclasses suggests an unclear split.
_OVERLAP_THRESHOLD = 3


class TaxonomyGovernanceError(ValueError):
    """Raised when a taxonomy change is not permitted."""


class TaxonomyIntelligence:
    """Detects taxonomy gaps and drafts proposals. Never applies them."""

    def __init__(self, store: Store):
        self.store = store
        self.registry = TaxonomyRegistry(store)

    # -- observation -------------------------------------------------------
    def observe(
        self,
        engagement_id: str,
        *,
        entity_type: str,
        entity_id: str,
        observed_subclass_id: str,
        notes: str = "",
    ) -> dict[str, Any]:
        """Record what an investigation actually encountered.

        This is the raw input to taxonomy learning. It is deliberately separate
        from classification: a classifier assigns an existing entry, an
        observation states what was seen. When those disagree, the taxonomy is
        worth examining.
        """
        if not entity_type.strip() or not entity_id.strip():
            raise ValueError("Observation requires an entity type and id")
        known = {entry[0] for entry in CLASSES}
        resolved = self.registry.resolve_entry(observed_subclass_id)
        coverage_gap = 0
        if resolved is None:
            # Not in the taxonomy at all. That is the strongest signal there is,
            # so it is recorded as a gap rather than silently dropped.
            if observed_subclass_id not in known:
                coverage_gap = 1
        observation_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            if connection.execute(
                "SELECT 1 FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone() is None:
                raise ValueError("Observation Engagement does not exist")
            connection.execute(
                """
                INSERT INTO taxonomy_observations
                    (observation_id, engagement_id, entity_type, entity_id,
                     observed_subclass_id, coverage_gap, notes, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id, entity_type, entity_id) DO UPDATE SET
                    observed_subclass_id = excluded.observed_subclass_id,
                    coverage_gap = excluded.coverage_gap,
                    notes = excluded.notes,
                    created_at = excluded.created_at
                """,
                (
                    observation_id,
                    engagement_id,
                    entity_type.strip(),
                    entity_id.strip(),
                    observed_subclass_id.strip(),
                    coverage_gap,
                    notes.strip(),
                    self._now(),
                ),
            )
        return {
            "observation_id": observation_id,
            "coverage_gap": bool(coverage_gap),
            "resolved": resolved is not None,
        }

    # -- detection ---------------------------------------------------------
    def detect_gaps(self) -> list[dict[str, Any]]:
        """Signals that the taxonomy does not currently fit observation.

        Returns structured findings, not proposals: the caller decides which are
        worth drafting. Deterministic and order-stable so repeated runs agree.
        """
        signals: list[dict[str, Any]] = []
        with self.store._connect() as connection:
            gaps = connection.execute(
                "SELECT observed_subclass_id, COUNT(*) AS n FROM "
                "taxonomy_observations WHERE coverage_gap = 1 "
                "GROUP BY observed_subclass_id ORDER BY n DESC, "
                "observed_subclass_id"
            ).fetchall()
            for row in gaps:
                signals.append(
                    {
                        "kind": "UNMAPPED_OBSERVATION",
                        "observed_subclass_id": str(row["observed_subclass_id"]),
                        "occurrences": int(row["n"]),
                        "reason": (
                            "observed behavior maps to no taxonomy subclass"
                        ),
                    }
                )
            overlaps = connection.execute(
                "SELECT entity_type, entity_id, COUNT(DISTINCT entry_id) AS n "
                "FROM entity_taxonomy GROUP BY entity_type, entity_id "
                "HAVING COUNT(DISTINCT entry_id) > 0 "
                "ORDER BY n DESC, entity_id"
            ).fetchall()
            for row in overlaps:
                if int(row["n"]) < _OVERLAP_THRESHOLD:
                    continue
                entries = connection.execute(
                    "SELECT DISTINCT entry_id FROM entity_taxonomy "
                    "WHERE entity_type = ? AND entity_id = ? "
                    "ORDER BY entry_id",
                    (row["entity_type"], row["entity_id"]),
                ).fetchall()
                signals.append(
                    {
                        "kind": "OVERLAPPING_CLASSIFICATION",
                        "entity_type": str(row["entity_type"]),
                        "entity_id": str(row["entity_id"]),
                        "count": int(row["n"]),
                        "entry_ids": [str(item["entry_id"]) for item in entries],
                        "reason": (
                            "one entity is classified into several subclasses, "
                            "so the split between them may be unclear"
                        ),
                    }
                )
            # Alias pressure: an ID is reached mainly through migrations, which
            # means callers still think in the old identifier.
            pressure = connection.execute(
                "SELECT old_id, COUNT(*) AS n FROM taxonomy_migrations "
                "GROUP BY old_id HAVING COUNT(*) >= ? "
                "ORDER BY n DESC, old_id",
                (_ALIAS_PRESSURE_THRESHOLD,),
            ).fetchall()
            for row in pressure:
                signals.append(
                    {
                        "kind": "ALIAS_PRESSURE",
                        "old_id": str(row["old_id"]),
                        "occurrences": int(row["n"]),
                        "reason": (
                            "this identifier is still being used; consider "
                            "whether it names the canonical class"
                        ),
                    }
                )
        return signals

    def draft_proposal(
        self,
        *,
        proposal_kind: str,
        reasoning: str,
        payload: dict[str, Any] | None = None,
        engagement_id: str | None = None,
        evidence_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        """Record a proposal with its reasoning and a computed impact.

        The impact assessment is not decoration: it is what an approver reads to
        decide whether a change is worth what it costs elsewhere.
        """
        if proposal_kind not in PROPOSAL_KINDS:
            raise TaxonomyGovernanceError(
                f"Unknown taxonomy proposal kind {proposal_kind!r}"
            )
        if proposal_kind == "DEPRECATE":
            # A deprecation without a replacement strands every historical
            # classification that cites the retired id: the entry stays
            # resolvable only to itself, and new classifications citing it are
            # refused with no canonical alternative to point at. Requiring the
            # target here is what keeps "retired" different from "deleted".
            payload = dict(payload or {})
            if not str(payload.get("replacement_id") or "").strip():
                raise TaxonomyGovernanceError(
                    "A DEPRECATE proposal requires replacement_id: a retired "
                    "subclass must name the canonical entry its history resolves to"
                )
        if not str(reasoning).strip():
            raise TaxonomyGovernanceError(
                "A taxonomy proposal requires reasoning"
            )
        impact = self.assess_impact(proposal_kind, payload or {})
        proposal_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            if engagement_id is not None and connection.execute(
                "SELECT 1 FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone() is None:
                raise ValueError("Proposal Engagement does not exist")
            connection.execute(
                """
                INSERT INTO taxonomy_proposals
                    (proposal_id, engagement_id, proposal_kind, payload_json,
                     reasoning, evidence_ids_json, impact_json, status,
                     created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'PROPOSED', ?)
                """,
                (
                    proposal_id,
                    engagement_id,
                    proposal_kind,
                    json.dumps(payload or {}, sort_keys=True),
                    str(reasoning).strip(),
                    json.dumps(list(evidence_ids or []), sort_keys=True),
                    json.dumps(impact, sort_keys=True),
                    self._now(),
                ),
            )
        return self.get_proposal(proposal_id)  # type: ignore[return-value]

    def draft_from_signal(
        self, signal: dict[str, Any], *, engagement_id: str | None = None
    ) -> dict[str, Any] | None:
        """Turn a detected gap into a proposal, or None when it is not actionable."""
        kind = signal.get("kind")
        if kind == "UNMAPPED_OBSERVATION":
            return self.draft_proposal(
                proposal_kind="NEW_SUBCLASS",
                engagement_id=engagement_id,
                payload={
                    "observed_id": signal["observed_subclass_id"],
                    "occurrences": signal["occurrences"],
                },
                reasoning=(
                    "Observed "
                    f"{signal['occurrences']} time(s) without a matching "
                    "subclass. The taxonomy may be missing a class, or the "
                    "observation may be misdescribed. Review before creating."
                ),
            )
        if kind == "OVERLAPPING_CLASSIFICATION":
            return self.draft_proposal(
                proposal_kind="MERGE_SUBCLASSES",
                engagement_id=engagement_id,
                payload={
                    "entity_type": signal["entity_type"],
                    "entity_id": signal["entity_id"],
                    "entry_ids": signal["entry_ids"],
                },
                reasoning=(
                    "One entity is classified into "
                    f"{signal['count']} subclasses. Either the classes overlap "
                    "or the entity genuinely spans them; only the first is a "
                    "taxonomy defect."
                ),
            )
        if kind == "ALIAS_PRESSURE":
            return self.draft_proposal(
                proposal_kind="ALIAS",
                engagement_id=engagement_id,
                payload={"old_id": signal["old_id"]},
                reasoning=(
                    f"{signal['old_id']} is still used "
                    f"{signal['occurrences']} time(s) through migration. "
                    "Consider whether an alias or a rename expresses the "
                    "intended equivalence."
                ),
            )
        return None

    def assess_impact(
        self, proposal_kind: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        """What would be touched by applying this change.

        Counts, not prose, because an approver needs to see the blast radius.
        """
        with self.store._connect() as connection:
            classifications = connection.execute(
                "SELECT COUNT(*) FROM entity_taxonomy"
            ).fetchone()[0]
            current_entries = len(CLASSES)
            affected_entries: list[str] = []
            if proposal_kind in {"MERGE_SUBCLASSES", "ALIAS", "DEPRECATE"}:
                affected_entries = [
                    str(item)
                    for item in payload.get("entry_ids", [])
                    or ([payload["old_id"]] if payload.get("old_id") else [])
                ]
            affected_classifications = 0
            if affected_entries:
                placeholders = ",".join("?" for _ in affected_entries)
                affected_classifications = connection.execute(
                    "SELECT COUNT(*) FROM entity_taxonomy WHERE entry_id IN ("
                    + placeholders
                    + ")",
                    affected_entries,
                ).fetchone()[0]
            findings = connection.execute(
                "SELECT COUNT(*) FROM findings"
            ).fetchone()[0]
            evidence_links = connection.execute(
                "SELECT COUNT(*) FROM coverage_evidence_links"
            ).fetchone()[0]
        return {
            "taxonomy_version": TAXONOMY_VERSION,
            "existing_subclasses": current_entries,
            "existing_classifications": int(classifications),
            "affected_entries": affected_entries,
            "affected_classifications": int(affected_classifications),
            "findings_that_could_cite_this": int(findings),
            "coverage_evidence_links": int(evidence_links),
            "requires_new_version": proposal_kind
            in {"NEW_SUBCLASS", "MERGE_SUBCLASSES", "DEPRECATE"},
            "historical_meaning_preserved": True,
        }

    # -- governance --------------------------------------------------------
    def decide(
        self,
        proposal_id: str,
        *,
        approved: bool,
        approver: str,
        role: str,
        rationale: str,
    ) -> dict[str, Any]:
        """Approve or reject a proposal. APPROVER only, always attributed."""
        if role != "APPROVER":
            raise TaxonomyGovernanceError(
                "Only an APPROVER may decide a taxonomy proposal"
            )
        if not approver.strip() or not rationale.strip():
            raise TaxonomyGovernanceError(
                "A taxonomy decision requires an approver and a rationale"
            )
        with self.store._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT status FROM taxonomy_proposals WHERE proposal_id = ?",
                (proposal_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Taxonomy proposal does not exist")
            if str(row["status"]) != "PROPOSED":
                raise TaxonomyGovernanceError(
                    f"Taxonomy proposal is already {row['status']}"
                )
            connection.execute(
                "UPDATE taxonomy_proposals SET status = ?, decided_at = ?, "
                "decided_by = ?, decision_rationale = ? WHERE proposal_id = ?",
                (
                    "APPROVED" if approved else "REJECTED",
                    self._now(),
                    approver.strip(),
                    rationale.strip(),
                    proposal_id,
                ),
            )
        return self.get_proposal(proposal_id)  # type: ignore[return-value]

    def apply(self, proposal_id: str, *, role: str, actor: str) -> dict[str, Any]:
        """Record an approved structural change against a new taxonomy version.

        Applying does not rewrite history. The new version carries the change
        and older versions keep their meaning; classifications recorded under an
        older version stay attached to it.
        """
        if role != "APPROVER":
            raise TaxonomyGovernanceError(
                "Only an APPROVER may apply a taxonomy change"
            )
        with self.store._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM taxonomy_proposals WHERE proposal_id = ?",
                (proposal_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Taxonomy proposal does not exist")
            if str(row["status"]) != "APPROVED":
                raise TaxonomyGovernanceError(
                    "A taxonomy proposal must be APPROVED before it is applied; "
                    f"found {row['status']}"
                )
            payload = json.loads(str(row["payload_json"] or "{}"))
            kind = str(row["proposal_kind"])
            reasoning = str(row["reasoning"])
            connection.execute(
                "UPDATE taxonomy_proposals SET status = 'APPLIED', "
                "applied_version = ? WHERE proposal_id = ?",
                (TAXONOMY_VERSION, proposal_id),
            )
        # Migrations are written after this transaction closes: `add_migration`
        # opens its own immediate transaction, and nesting one inside another on
        # the same file deadlocks the connection.
        if kind == "DEPRECATE":
            retired = str(payload.get("entry_id") or payload.get("old_id") or "")
            replacement = str(payload.get("replacement_id") or "")
            if retired and replacement:
                self._alias_to(retired, replacement, reasoning)
        elif kind in {"MERGE_SUBCLASSES", "ALIAS"}:
            targets = [str(item) for item in payload.get("entry_ids", [])]
            old_id = str(payload.get("old_id", ""))
            if old_id and targets:
                self._alias_to(old_id, targets[0], reasoning)
            elif len(targets) >= 2:
                # Keep the first as canonical and point the rest at it.
                for candidate in targets[1:]:
                    self._alias_to(candidate, targets[0], reasoning)
        return self.get_proposal(proposal_id)  # type: ignore[return-value]

    def _alias_to(self, retired_id: str, canonical_id: str, reasoning: str) -> None:
        """Retire *retired_id* in favour of *canonical_id*.

        Both the entry's own `alias_of` and a migration row are written, because
        they answer different questions. `alias_of` tells a reader what a stored
        entry means; the migration tells `resolve_entry` where a citation that
        predates the change should go. Writing only the migration would leave an
        active entry that still looked canonical.
        """
        self.registry.add_migration(retired_id, canonical_id, reason=reasoning)
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE taxonomy_entries SET alias_of = ?, "
                "lifecycle_status = 'DEPRECATED' WHERE entry_id = ?",
                (canonical_id, retired_id),
            )

    def get_proposal(self, proposal_id: str) -> dict[str, Any] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM taxonomy_proposals WHERE proposal_id = ?",
                (proposal_id,),
            ).fetchone()
        return self._decode(row) if row is not None else None

    def list_proposals(
        self, *, status: str | None = None
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM taxonomy_proposals"
        arguments: tuple = ()
        if status is not None:
            if status not in PROPOSAL_STATUSES:
                raise TaxonomyGovernanceError(f"Unknown proposal status {status!r}")
            query += " WHERE status = ?"
            arguments = (status,)
        query += " ORDER BY created_at, proposal_id"
        with self.store._connect() as connection:
            rows = connection.execute(query, arguments).fetchall()
        return [self._decode(row) for row in rows]

    @staticmethod
    def _decode(row: Any) -> dict[str, Any]:
        decoded = dict(row)
        decoded["payload"] = json.loads(str(decoded.pop("payload_json") or "{}"))
        decoded["evidence_ids"] = json.loads(
            str(decoded.pop("evidence_ids_json") or "[]")
        )
        decoded["impact"] = json.loads(str(decoded.pop("impact_json") or "{}"))
        return decoded

    @staticmethod
    def _now() -> str:
        from datetime import datetime, timezone

        return datetime.now(timezone.utc).isoformat()


def classify_with_governance(
    store: Store, engagement_id: str, *, entity_type: str, entity_id: str,
    entry_ids: list[str], provenance: str,
) -> list[dict[str, object]]:
    """Classify an entity, refusing IDs that are retired for new work.

    A deprecated entry stays resolvable for history, but a *new* classification
    citing it would extend a meaning the taxonomy has withdrawn. This is the
    enforcement half of "deprecated IDs remain available for historical
    interpretation but cannot receive new classifications".
    """
    registry = TaxonomyRegistry(store)
    for entry_id in entry_ids:
        resolved = registry.resolve_entry(entry_id)
        if resolved is not None and str(
            resolved.get("lifecycle_status", "ACTIVE")
        ) != "ACTIVE":
            raise TaxonomyGovernanceError(
                f"Taxonomy entry {entry_id} is {resolved.get('lifecycle_status')}; "
                "it cannot receive new classifications"
            )
    return registry.classify_entity(
        engagement_id,
        entity_type=entity_type,
        entity_id=entity_id,
        entry_ids=entry_ids,
        provenance=provenance,
    )
