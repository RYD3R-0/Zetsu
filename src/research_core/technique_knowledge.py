"""Reusable technique knowledge derived from stored Playbook versions.

A Playbook is authored methodology. This module turns the latest stored version
of each Playbook into deterministic *technique cards*: one card per
(vulnerability class, attack surface) pair the Playbook claims to address. A card
carries the objective, indicators, hypothesis patterns, methodology, evidence
requirements, disconfirmation checks, conditions, capabilities, stop conditions,
and source-review provenance that a candidate generator can reuse.

Important honesty boundary: a card is authored knowledge, not a finding and not
execution authority. ``source_review`` reports what the stored review states
prove. A card whose sources are not reviewed must never be presented as
validated. This module performs no I/O beyond the local store, never contacts a
network, and never executes anything.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

TECHNIQUE_ID_PREFIX = "TECH-"

_COVERAGE_NOTE = (
    "Technique cards are authored knowledge derived from stored playbooks; they "
    "are candidate generators, not verified findings or execution authority. "
    "classes_with_reviewed_technique counts source review only, not execution "
    "approval; use classes_with_trusted_technique for approved coverage."
)


def make_technique_id(
    playbook_id: str,
    version: int,
    class_id: str,
    surface_id: str,
) -> str:
    """Deterministic technique identifier bound to its content coordinates."""
    material = f"{playbook_id}:{version}:{class_id}:{surface_id}"
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return TECHNIQUE_ID_PREFIX + digest[:20]


def _text(value: object) -> str:
    """String field normalization; missing/None becomes empty, never 'None'."""
    if value is None:
        return ""
    return str(value)


def _string_tuple(value: object) -> tuple[str, ...]:
    """Normalize a list-ish field, dropping empty and non-string entries.

    A bare string is treated as a single entry (a common malformed shape), while
    any other non-sequence value degrades to empty. Order is preserved.
    """
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    if not isinstance(value, (list, tuple)):
        return ()
    items: list[str] = []
    for item in value:
        if not isinstance(item, str):
            continue
        if not item.strip():
            continue
        items.append(item)
    return tuple(items)


def _mapping(value: object) -> dict[str, object]:
    return dict(value) if isinstance(value, dict) else {}


def _integer(value: object) -> int:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def _is_trusted(value: object) -> bool:
    """Trust only a literal boolean True; anything else is untrusted."""
    return value is True


@dataclass(frozen=True)
class TechniqueCard:
    technique_id: str
    playbook_id: str
    version: int
    status: str
    integrity_ok: bool
    content_hash: str
    class_id: str
    surface_id: str
    title: str
    objective: str
    applicability: dict[str, object]
    indicators: tuple[str, ...]
    hypothesis_patterns: tuple[str, ...]
    methodology: tuple[str, ...]
    evidence_requirements: tuple[str, ...]
    disconfirmation: tuple[str, ...]
    invalid_conditions: tuple[str, ...]
    positive_condition: dict[str, object]
    negative_condition: dict[str, object]
    required_capabilities: tuple[str, ...]
    stop_conditions: tuple[str, ...]
    source_review: str
    source_ids: tuple[str, ...]

    def as_dict(self) -> dict[str, object]:
        return {
            "technique_id": self.technique_id,
            "playbook_id": self.playbook_id,
            "version": self.version,
            "status": self.status,
            "integrity_ok": self.integrity_ok,
            "content_hash": self.content_hash,
            "class_id": self.class_id,
            "surface_id": self.surface_id,
            "title": self.title,
            "objective": self.objective,
            "applicability": dict(self.applicability),
            "indicators": list(self.indicators),
            "hypothesis_patterns": list(self.hypothesis_patterns),
            "methodology": list(self.methodology),
            "evidence_requirements": list(self.evidence_requirements),
            "disconfirmation": list(self.disconfirmation),
            "invalid_conditions": list(self.invalid_conditions),
            "positive_condition": dict(self.positive_condition),
            "negative_condition": dict(self.negative_condition),
            "required_capabilities": list(self.required_capabilities),
            "stop_conditions": list(self.stop_conditions),
            "source_review": self.source_review,
            "source_ids": list(self.source_ids),
        }


def _aggregate_review(states: list[str]) -> str:
    """Collapse per-source review states into one honest card-level label."""
    if not states:
        return "NONE"
    normalized = [state.strip().upper() for state in states]
    if any(state == "REJECTED" for state in normalized):
        return "MIXED"
    if all(state == "REVIEWED" for state in normalized):
        return "REVIEWED"
    if all(state == "UNREVIEWED" for state in normalized):
        return "UNREVIEWED"
    return "MIXED"


class TechniqueKnowledgeService:
    def __init__(self, store, playbooks):
        self.store = store
        self.playbooks = playbooks
        self.last_diagnostics: dict[str, object] = {}

    def _live_snapshot_reviews(
        self, snapshot_ids: set[str]
    ) -> tuple[dict[str, str], bool]:
        """One bulk lookup of authoritative snapshot review states.

        Returns ``(mapping, available)``. ``available`` is True only when the
        lookup actually ran, including the legitimate "no snapshot ids" case
        (``({}, True)``). Any exception yields ``({}, False)`` so callers can
        fail closed: a stored review state must never be presented as live
        truth when the live table is unavailable.
        """
        if not snapshot_ids:
            return {}, True
        if self.store is None:
            # Snapshot ids exist but no store can answer for them.
            return {}, False
        ordered = sorted(snapshot_ids)
        placeholders = ", ".join("?" for _ in ordered)
        try:
            with self.store._connect() as connection:
                rows = connection.execute(
                    "SELECT snapshot_id, review_state "
                    "FROM playbook_source_snapshots "
                    f"WHERE snapshot_id IN ({placeholders})",
                    tuple(ordered),
                ).fetchall()
            result: dict[str, str] = {}
            for row in rows:
                result[str(row["snapshot_id"])] = str(row["review_state"])
            return result, True
        except Exception:
            return {}, False

    @staticmethod
    def _sources(version: dict[str, object]) -> list[dict[str, object]]:
        raw = version.get("sources")
        if not isinstance(raw, (list, tuple)):
            return []
        return [item for item in raw if isinstance(item, dict)]

    @staticmethod
    def _review_and_ids(
        version: dict[str, object],
        live_reviews: dict[str, str],
        live_available: bool,
    ) -> tuple[str, tuple[str, ...]]:
        states: list[str] = []
        source_ids: set[str] = set()
        for entry in TechniqueKnowledgeService._sources(version):
            source_id = entry.get("source_id")
            if source_id is not None:
                normalized_id = str(source_id)
                if normalized_id.strip():
                    source_ids.add(normalized_id)
            raw_snapshot_id = entry.get("snapshot_id")
            snapshot_id = None if raw_snapshot_id is None else str(raw_snapshot_id)
            live_state: str | None = None
            if snapshot_id:
                live_state = live_reviews.get(snapshot_id)
            if live_state is not None and live_state != "":
                states.append(live_state)
                continue
            if snapshot_id and not live_available:
                # Fail closed: the live table could not be consulted, so the
                # stored state may be stale and cannot be reported as current.
                states.append("UNREVIEWED")
                continue
            stored = entry.get("source_review_state")
            if isinstance(stored, str) and stored.strip():
                states.append(stored)
            else:
                states.append("UNREVIEWED")
        return _aggregate_review(states), tuple(sorted(source_ids))

    @staticmethod
    def _pairs(
        version: dict[str, object],
    ) -> list[tuple[str, str]]:
        class_ids = _string_tuple(version.get("vulnerability_class_ids"))
        surface_ids = _string_tuple(version.get("attack_surface_ids"))
        if not class_ids and not surface_ids:
            return []
        pairs: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        if not surface_ids:
            for class_id in class_ids:
                pair = (class_id, "")
                if pair not in seen:
                    seen.add(pair)
                    pairs.append(pair)
            return pairs
        if not class_ids:
            for surface_id in surface_ids:
                pair = ("", surface_id)
                if pair not in seen:
                    seen.add(pair)
                    pairs.append(pair)
            return pairs
        for class_id in class_ids:
            for surface_id in surface_ids:
                pair = (class_id, surface_id)
                if pair not in seen:
                    seen.add(pair)
                    pairs.append(pair)
        return pairs

    def cards(
        self,
        *,
        statuses: tuple[str, ...] = ("APPROVED", "DRAFT", "REVIEWED", "PROPOSED"),
        include_untrusted: bool = True,
    ) -> list[TechniqueCard]:
        self.last_diagnostics = {
            "registry_ok": False,
            "snapshot_lookup_ok": False,
            "playbook_failures": [],
            "cards_built": 0,
        }
        registry = self.playbooks
        if registry is None or not hasattr(registry, "list_playbooks"):
            return []
        try:
            raw_versions = registry.list_playbooks()
        except Exception:
            return []
        if not isinstance(raw_versions, list):
            return []
        self.last_diagnostics["registry_ok"] = True

        versions = [item for item in raw_versions if isinstance(item, dict)]

        allowed_statuses = {_text(status) for status in statuses}
        selected: list[tuple[dict[str, object], list[tuple[str, str]]]] = []
        for version in versions:
            status = _text(version.get("status"))
            if status not in allowed_statuses:
                continue
            if not include_untrusted and version.get("integrity_ok") is not True:
                continue
            pairs = self._pairs(version)
            if not pairs:
                continue
            selected.append((version, pairs))

        snapshot_ids: set[str] = set()
        for version, _pairs_ in selected:
            for entry in self._sources(version):
                raw_snapshot_id = entry.get("snapshot_id")
                if raw_snapshot_id is not None:
                    snapshot_id = str(raw_snapshot_id)
                    if snapshot_id:
                        snapshot_ids.add(snapshot_id)
        live_reviews, live_available = self._live_snapshot_reviews(snapshot_ids)
        self.last_diagnostics["snapshot_lookup_ok"] = live_available

        cards: list[TechniqueCard] = []
        for version, pairs in selected:
            try:
                cards.extend(
                    self._cards_for_playbook(
                        version, pairs, live_reviews, live_available
                    )
                )
            except Exception as exc:
                self.last_diagnostics["playbook_failures"].append(
                    {
                        "playbook_id": _text(version.get("playbook_id")),
                        "error_class": type(exc).__name__,
                    }
                )
        cards.sort(
            key=lambda card: (
                card.class_id,
                card.surface_id,
                card.playbook_id,
                card.version,
            )
        )
        self.last_diagnostics["cards_built"] = len(cards)
        return cards

    @staticmethod
    def _cards_for_playbook(
        version: dict[str, object],
        pairs: list[tuple[str, str]],
        live_reviews: dict[str, str],
        live_available: bool,
    ) -> list[TechniqueCard]:
        playbook_id = _text(version.get("playbook_id"))
        version_number = _integer(version.get("version"))
        status = _text(version.get("status"))
        integrity_ok = _is_trusted(version.get("integrity_ok"))
        content_hash = _text(version.get("content_hash"))
        source_review, source_ids = TechniqueKnowledgeService._review_and_ids(
            version, live_reviews, live_available
        )
        cards: list[TechniqueCard] = []
        for class_id, surface_id in pairs:
            cards.append(
                TechniqueCard(
                    technique_id=make_technique_id(
                        playbook_id, version_number, class_id, surface_id
                    ),
                    playbook_id=playbook_id,
                    version=version_number,
                    status=status,
                    integrity_ok=integrity_ok,
                    content_hash=content_hash,
                    class_id=class_id,
                    surface_id=surface_id,
                    title=_text(version.get("title")),
                    objective=_text(version.get("security_objective")),
                    applicability=_mapping(version.get("applicability")),
                    indicators=_string_tuple(version.get("indicators")),
                    hypothesis_patterns=_string_tuple(
                        version.get("hypothesis_patterns")
                    ),
                    methodology=_string_tuple(version.get("methodology")),
                    evidence_requirements=_string_tuple(
                        version.get("evidence_requirements")
                    ),
                    disconfirmation=_string_tuple(
                        version.get("false_positive_checks")
                    ),
                    invalid_conditions=_string_tuple(
                        version.get("invalid_conditions")
                    ),
                    positive_condition=_mapping(
                        version.get("positive_conditions")
                    ),
                    negative_condition=_mapping(
                        version.get("negative_conditions")
                    ),
                    required_capabilities=_string_tuple(
                        version.get("required_capabilities")
                    ),
                    stop_conditions=_string_tuple(
                        version.get("stop_conditions")
                    ),
                    source_review=source_review,
                    source_ids=source_ids,
                )
            )
        return cards

    def diagnostics(self) -> dict[str, object]:
        """Return a copy of the most recent ``cards()`` diagnostics.

        The default (before any call) is fail-closed: nothing was verified.
        """
        if not self.last_diagnostics:
            return {
                "registry_ok": False,
                "snapshot_lookup_ok": False,
                "playbook_failures": [],
                "cards_built": 0,
            }
        result = dict(self.last_diagnostics)
        result["playbook_failures"] = [
            dict(item)
            for item in result.get("playbook_failures", [])
            if isinstance(item, dict)
        ]
        return result

    def for_class(self, class_id: str) -> list[TechniqueCard]:
        return [card for card in self.cards() if card.class_id == class_id]

    def for_surface(self, surface_id: str) -> list[TechniqueCard]:
        return [card for card in self.cards() if card.surface_id == surface_id]

    def coverage(
        self,
        *,
        taxonomy_classes: list[tuple[str, str, str, str]] | None = None,
    ) -> dict[str, object]:
        if taxonomy_classes is None:
            from research_core.taxonomy import CLASSES

            taxonomy_classes = list(CLASSES)
        cards = self.cards()

        taxonomy_ids: list[str] = []
        for entry in taxonomy_classes:
            if isinstance(entry, (list, tuple)) and entry:
                taxonomy_ids.append(_text(entry[0]))
            elif isinstance(entry, str):
                taxonomy_ids.append(entry)
        taxonomy_id_set = set(taxonomy_ids)

        covered = {card.class_id for card in cards if card.class_id}
        reviewed_classes = {
            card.class_id
            for card in cards
            if card.class_id and card.source_review == "REVIEWED"
        }
        # Execution trust is a separate dimension from source review: a DRAFT
        # card with reviewed sources is not approved coverage.
        trusted_classes = {
            card.class_id
            for card in cards
            if card.class_id
            and card.status == "APPROVED"
            and card.integrity_ok is True
        }
        unknown_class_id_count = sum(
            1
            for card in cards
            if card.class_id == "" or card.class_id not in taxonomy_id_set
        )

        by_surface: dict[str, int] = {}
        for card in cards:
            by_surface[card.surface_id] = by_surface.get(card.surface_id, 0) + 1

        by_review = {"REVIEWED": 0, "UNREVIEWED": 0, "MIXED": 0, "NONE": 0}
        for card in cards:
            if card.source_review in by_review:
                by_review[card.source_review] += 1

        return {
            "total_classes": len(taxonomy_classes),
            "classes_with_technique": len(taxonomy_id_set & covered),
            "classes_without_technique": sorted(taxonomy_id_set - covered),
            "classes_with_reviewed_technique": len(
                taxonomy_id_set & reviewed_classes
            ),
            "classes_unreviewed_only": sorted(
                (taxonomy_id_set & covered) - reviewed_classes
            ),
            "techniques_total": len(cards),
            "techniques_total_label": "technique_cards",
            "techniques_trusted": sum(
                1
                for card in cards
                if card.status == "APPROVED" and card.integrity_ok is True
            ),
            "classes_with_trusted_technique": len(
                taxonomy_id_set & trusted_classes
            ),
            "classes_with_unknown_class_id": unknown_class_id_count,
            "by_surface": dict(sorted(by_surface.items())),
            "by_review": by_review,
            "diagnostics": self.diagnostics(),
            "note": _COVERAGE_NOTE,
        }
