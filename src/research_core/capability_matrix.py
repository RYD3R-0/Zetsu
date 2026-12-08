"""Honest per-vulnerability-class capability matrix (no name-only claims).

A taxonomy entry, a fixture, and a verified investigation path are three
different things. This module reports them separately so a reader cannot mistake
"registered" for "we can investigate this class effectively".

Capability levels, from weakest to strongest:

- ``REGISTERED`` — a taxonomy entry exists. No investigative method is bound.
- ``FIXTURE_ONLY`` — a synthetic marker fixture exercises the control plane, but
  the outcome is produced by a fixed payload/flag, not by modelling the real
  security semantics.
- ``SHARED_RUNTIME_ONLY`` — exercised through another mock runtime; depth is
  per-runtime and must be read from the runtime, not assumed.
- ``OBSERVATION_ONLY`` — a local observation is recorded; the control decision is
  not executed.
- ``NOT_REPRESENTABLE`` — declared unsupported in mock mode with a reason.

These are **not** live coverage. No class is reported as lab-validated or
live-capable, because no such capability exists in the Mock-Only phase.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from research_core.store import Store


class CapabilityLevel:
    REGISTERED = "REGISTERED"
    FIXTURE_ONLY = "FIXTURE_ONLY"
    SHARED_RUNTIME_ONLY = "SHARED_RUNTIME_ONLY"
    OBSERVATION_ONLY = "OBSERVATION_ONLY"
    VERIFIER_BACKED = "VERIFIER_BACKED"
    NOT_REPRESENTABLE = "NOT_REPRESENTABLE"


# Numerical ordering is used only for sorting/reporting, never as a completeness
# score to be averaged.
_LEVEL_ORDER = {
    CapabilityLevel.NOT_REPRESENTABLE: 0,
    CapabilityLevel.REGISTERED: 1,
    CapabilityLevel.OBSERVATION_ONLY: 2,
    CapabilityLevel.SHARED_RUNTIME_ONLY: 3,
    CapabilityLevel.FIXTURE_ONLY: 4,
    # A verifier outranks a fixture: the verdict is derived from the exchange rather
    # than configured in advance, so it is closer to an executable class capability.
    CapabilityLevel.VERIFIER_BACKED: 5,
}


@dataclass(frozen=True)
class ClassCapability:
    subclass_id: str
    family: str
    name: str
    level: str
    playbook_ids: tuple[str, ...]
    playbook_gap: bool
    runtime_kind: str
    reason: str
    detail: dict[str, Any]

    def as_dict(self) -> dict[str, Any]:
        return {
            "subclass_id": self.subclass_id,
            "family": self.family,
            "name": self.name,
            "level": self.level,
            "is_live_capable": False,
            "playbook_ids": list(self.playbook_ids),
            "playbook_gap": self.playbook_gap,
            "approved_playbook_ids": list(self.detail.get("approved_playbook_ids", [])),
            "draft_playbook_ids": list(self.detail.get("draft_playbook_ids", [])),
            "playbook_source_review": self.detail.get("playbook_source_review", "NONE"),
            "runtime_kind": self.runtime_kind,
            "reason": self.reason,
            "detail": self.detail,
        }


class CapabilityMatrixService:
    def __init__(self, store: Store, *, playbooks: object | None = None):
        self.store = store
        self.playbooks = playbooks

    def build(self) -> dict[str, Any]:
        from research_core.class_mock import CLASS_FIXTURES
        from research_core.class_readiness import (
            FIXTURE_SUBCLASSES,
            NOT_MOCK_REPRESENTABLE,
            _SUPPORTED,
            _SUPPORTED_VIA_SHARED_RUNTIME,
        )
        from research_core.taxonomy import CLASSES

        playbook_index = self._playbook_index()
        rows: list[ClassCapability] = []
        for subclass_id, family, name, _description in CLASSES:
            level, runtime_kind, reason = self._classify(
                subclass_id,
                fixture_subclasses=FIXTURE_SUBCLASSES,
                shared=_SUPPORTED_VIA_SHARED_RUNTIME,
                not_representable=NOT_MOCK_REPRESENTABLE,
                supported=_SUPPORTED,
            )
            entry = playbook_index.get(
                subclass_id, {"approved": (), "draft": (), "review": "NONE"}
            )
            approved_ids = tuple(entry["approved"])
            draft_ids = tuple(entry["draft"])
            all_ids = tuple(sorted(set(approved_ids) | set(draft_ids)))
            detail: dict[str, Any] = {
                "approved_playbook_ids": list(approved_ids),
                "draft_playbook_ids": list(draft_ids),
                "playbook_source_review": entry["review"],
            }
            if subclass_id in FIXTURE_SUBCLASSES:
                detail["fixture_class_key"] = next(
                    (
                        key
                        for key, fixture in CLASS_FIXTURES.items()
                        if fixture.subclass_id == subclass_id
                    ),
                    None,
                )
            rows.append(
                ClassCapability(
                    subclass_id=subclass_id,
                    family=family,
                    name=name,
                    level=level,
                    playbook_ids=all_ids,
                    # A gap exists only when there is no *approved* playbook.
                    # Draft methodology is recorded but is not coverage.
                    playbook_gap=not approved_ids,
                    runtime_kind=runtime_kind,
                    reason=reason,
                    detail=detail,
                )
            )

        by_family: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            by_family.setdefault(row.family, []).append(row.as_dict())

        counts: dict[str, int] = {}
        for row in rows:
            counts[row.level] = counts.get(row.level, 0) + 1

        return {
            "total_subclasses": len(rows),
            "levels": counts,
            "with_playbook": sum(1 for row in rows if row.playbook_ids),
            "with_approved_playbook": sum(
                1 for row in rows if row.detail.get("approved_playbook_ids")
            ),
            "draft_only": sum(
                1
                for row in rows
                if row.detail.get("draft_playbook_ids")
                and not row.detail.get("approved_playbook_ids")
            ),
            "without_playbook": sum(1 for row in rows if not row.playbook_ids),
            "live_capable": 0,
            "families": {
                family: sorted(items, key=lambda item: item["subclass_id"])
                for family, items in sorted(by_family.items())
            },
            "note": (
                "Levels describe local mock depth only. REGISTERED means no "
                "investigative method is bound; FIXTURE_ONLY means a fixed marker "
                "exercises the control plane, not that the class can be "
                "investigated on a real application. Nothing here is lab- or "
                "live-validated."
            ),
        }

    def _classify(
        self,
        subclass_id: str,
        *,
        fixture_subclasses: dict[str, str],
        shared: set[str],
        not_representable: dict[str, str],
        supported: dict[str, dict[str, str]],
    ) -> tuple[str, str, str]:
        stages = supported.get(subclass_id)
        if stages is not None and stages.get("runtime") == "VERIFIER_BACKED":
            # A verifier reads the recorded exchange and decides from it. That is
            # strictly more than a fixture: the outcome is not configured in advance,
            # so the class is executable rather than taxonomy-only.
            return (
                CapabilityLevel.VERIFIER_BACKED,
                "exchange_analysis",
                "The verdict is derived from the recorded exchange by a real "
                "verifier: reflection, execution context and escaping are checked.",
            )
        if stages is not None and stages.get("runtime") == "OBSERVATION_ONLY":
            return (
                CapabilityLevel.OBSERVATION_ONLY,
                "observation",
                "A synthetic input is evaluated and recorded as Evidence; the "
                "security-control decision is not executed.",
            )
        if subclass_id in fixture_subclasses:
            return (
                CapabilityLevel.FIXTURE_ONLY,
                "synthetic_fixture",
                "A fixed synthetic marker fixture returns a configured outcome; "
                "it exercises the control plane but does not model real parser, "
                "browser, or protocol semantics.",
            )
        if subclass_id in shared:
            return (
                CapabilityLevel.SHARED_RUNTIME_ONLY,
                "shared_mock_runtime",
                "Exercised through an existing mock runtime. Depth depends on "
                "that runtime and must not be inferred as full coverage.",
            )
        if subclass_id in not_representable:
            return (
                CapabilityLevel.NOT_REPRESENTABLE,
                "unavailable",
                not_representable[subclass_id],
            )
        return (
            CapabilityLevel.REGISTERED,
            "none",
            "Registered in the taxonomy but no runtime or investigative method "
            "is bound to this subclass.",
        )

    def _playbook_index(self) -> dict[str, dict[str, Any]]:
        """Map subclass -> approved/draft playbook ids and source review state.

        Approved and draft are tracked separately: an approved playbook is
        usable guidance, a draft is not. Collapsing them would let unread
        methodology count as coverage.
        """
        index: dict[str, dict[str, Any]] = {}
        if self.playbooks is None:
            return {}
        try:
            versions = self.playbooks.list_playbooks()
        except Exception:
            return {}
        for item in versions:
            status = str(item.get("status"))
            for class_id in item.get("vulnerability_class_ids") or []:
                entry = index.setdefault(
                    str(class_id),
                    {"approved": set(), "draft": set(), "review": set()},
                )
                if status == "APPROVED" and item.get("integrity_ok"):
                    entry["approved"].add(str(item["playbook_id"]))
                else:
                    entry["draft"].add(str(item["playbook_id"]))
                for source in item.get("sources") or []:
                    entry["review"].add(str(source.get("source_review_state", "UNKNOWN")))
        return {
            key: {
                "approved": tuple(sorted(value["approved"])),
                "draft": tuple(sorted(value["draft"])),
                "review": (
                    "REVIEWED"
                    if value["review"] == {"REVIEWED"}
                    else "UNREVIEWED" if value["review"] else "NONE"
                ),
            }
            for key, value in index.items()
        }


__all__ = [
    "CapabilityLevel",
    "CapabilityMatrixService",
    "ClassCapability",
]
