"""Per-agent model assignment: the configuration a dashboard control actually writes.

Zetsu selects a model *by task type* (`ModelRegistry.select`). A researcher looking
at an agent wants to control it *by agent*, which is a different question: the same
task type can be raised by different agents, and an operator tuning a Critic is not
tuning Recon.

This module is the missing layer. It stores a per-specialist assignment, resolves
the effective model for an agent by layering defaults, and records the change so a
later reader can see who changed what and why.

Resolution order, most specific first
-------------------------------------

    AGENT_OVERRIDE     a researcher assigned this model to this specialist
    OPENCODE_DEFAULT   the host's configured default model
    CATALOGUE_FIRST    the first model whose credential is present
    UNRESOLVED         nothing usable, reported as such

`UNRESOLVED` is a state, not a silent fallback: the page shows it, so an operator
is never left believing an agent runs on a model it does not.

What this module refuses to do
------------------------------

It never invents a model and never stores an unusable one. An assignment must name
a model the catalogue knows *and* whose credential is present, so a typo cannot
create a phantom configuration that looks applied and can never take effect.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from research_core.model_catalogue import ModelCatalogue
from research_core.provider_readiness import (
    SPECIALIST_ROSTER,
    redact_secrets,
)
from research_core.store import Store


class ModelAssignmentRefused(ValueError):
    """Raised when an agent model assignment cannot be applied."""


@dataclass(frozen=True)
class EffectiveModel:
    """What an agent will actually use, and why."""

    specialist_id: str
    model_id: str
    provider: str
    source: str  # AGENT_OVERRIDE / OPENCODE_DEFAULT / CATALOGUE_FIRST / UNRESOLVED
    available: bool
    task_type: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "specialist_id": self.specialist_id,
            "model_id": self.model_id,
            "provider": self.provider,
            "source": self.source,
            "available": self.available,
            "task_type": self.task_type,
        }


class AgentModelAssigner:
    """Reads and writes per-agent model configuration."""

    def __init__(self, store: Store, catalogue: ModelCatalogue | None = None):
        self.store = store
        self.catalogue_source = catalogue or ModelCatalogue(store)

    # -- catalogue ---------------------------------------------------------
    def catalogue(self) -> list[dict[str, Any]]:
        """Every model available, from OpenCode's providers plus researcher ones.

        `available` reflects whether the provider's credential is present in the
        environment. Unavailable models are still listed: an operator needs to see
        that a model exists and is currently unusable, rather than wondering why it
        vanished.
        """
        return [
            {
                "model_key": model.model_key,
                "model_id": model.model_key,
                "provider": model.provider_id,
                "provider_name": model.provider_name,
                "display_name": model.display_name,
                "tools": model.tools,
                "reasoning": model.reasoning,
                "context_limit": model.context_limit,
                "cost_input": model.cost_input,
                "cost_output": model.cost_output,
                "source": model.source,
                "credential_env": list(model.credential_env),
                "available": model.credential_present,
            }
            for model in self.catalogue_source.models()
        ]

    def providers(self) -> list[dict[str, Any]]:
        return [item.to_dict() for item in self.catalogue_source.providers()]

    def _profile(self, model_id: str):
        return self.catalogue_source.find(model_id)

    # -- resolution --------------------------------------------------------
    def effective(self, specialist_id: str, *, task_type: str) -> EffectiveModel:
        """Resolve what this agent will use, naming the layer that decided it."""
        row = self._assignment(specialist_id)
        if row is not None:
            profile = self._profile(str(row["model_id"]))
            return EffectiveModel(
                specialist_id=specialist_id,
                model_id=str(row["model_id"]),
                provider=str(row["provider"]),
                source="AGENT_OVERRIDE",
                available=bool(profile.credential_present) if profile else False,
                task_type=task_type,
            )
        # The default is OpenCode's own configured default model, when that model
        # is present in the catalogue. This is what "standard is the OpenCode
        # configuration" means in practice.
        document = self.catalogue_source.opencode_document()
        default_key = str(document.get("model") or "").strip()
        if default_key:
            profile = self._profile(default_key)
            # Only adopt the host default when it is actually usable. A default whose
            # credential is missing would otherwise leave the agent pinned to a model
            # it cannot call while a credentialed model sat in the catalogue.
            if profile is not None and profile.credential_present:
                return EffectiveModel(
                    specialist_id=specialist_id,
                    model_id=profile.model_key,
                    provider=profile.provider_id,
                    source="OPENCODE_DEFAULT",
                    available=True,
                    task_type=task_type,
                )
        available = [
            item for item in self.catalogue_source.models() if item.credential_present
        ]
        if not available:
            return EffectiveModel(
                specialist_id=specialist_id,
                model_id="",
                provider="",
                source="UNRESOLVED",
                available=False,
                task_type=task_type,
            )
        first = available[0]
        return EffectiveModel(
            specialist_id=specialist_id,
            model_id=first.model_key,
            provider=first.provider_id,
            source="CATALOGUE_FIRST",
            available=True,
            task_type=task_type,
        )

    # -- mutation ----------------------------------------------------------
    def assign(
        self,
        specialist_id: str,
        *,
        model_id: str,
        assigned_by: str,
        rationale: str,
    ) -> dict[str, Any]:
        """Apply a per-agent model assignment, validated against the catalogue.

        An unknown model, or one whose credential is absent, is refused rather than
        stored. Storing an unusable identifier would produce a configuration that
        reads as applied and can never take effect, which is worse than an error.
        """
        if not specialist_id.strip():
            raise ModelAssignmentRefused("A specialist identifier is required")
        # The page hides the selector for a deterministic specialist; a forged POST
        # must be refused for the same reason, not silently stored.
        contract = next(
            (
                item
                for item in SPECIALIST_ROSTER
                if item.specialist_id == specialist_id.strip()
            ),
            None,
        )
        if contract is None:
            raise ModelAssignmentRefused(
                f"Unknown specialist {specialist_id!r}"
            )
        if not contract.uses_model_provider:
            raise ModelAssignmentRefused(
                f"{specialist_id} is deterministic and does not use a model provider"
            )
        if not assigned_by.strip() or not rationale.strip():
            raise ModelAssignmentRefused(
                "A model assignment requires who made it and why"
            )
        # A researcher can paste a key into "why". Redacting at the write boundary
        # keeps it out of the database, not merely off the page.
        rationale = redact_secrets(rationale.strip())
        profile = self._profile(model_id)
        if profile is None:
            raise ModelAssignmentRefused(
                f"Unknown model {model_id!r}; it is not in the catalogue"
            )
        if not profile.credential_present:
            raise ModelAssignmentRefused(
                f"Model {model_id!r} needs "
                + (" or ".join(profile.credential_env) or "a credential")
                + ", which is not present in the environment"
            )
        before = self.effective(specialist_id, task_type="")
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO agent_model_assignments
                    (assignment_id, specialist_id, model_id, provider,
                     assigned_by, rationale, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(specialist_id) DO UPDATE SET
                    model_id = excluded.model_id,
                    provider = excluded.provider,
                    assigned_by = excluded.assigned_by,
                    rationale = excluded.rationale,
                    created_at = excluded.created_at
                """,
                (
                    str(uuid.uuid4()),
                    specialist_id.strip(),
                    profile.model_key,
                    profile.provider_id,
                    assigned_by.strip(),
                    rationale,
                    self._now(),
                ),
            )
            connection.execute(
                """
                INSERT INTO agent_model_assignment_history
                    (history_id, specialist_id, from_model, to_model, assigned_by,
                     rationale, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    specialist_id.strip(),
                    # Provider-qualified, because two providers can offer a model
                    # with the same id and an unqualified history entry could not
                    # tell them apart.
                    before.model_id,
                    profile.model_key,
                    assigned_by.strip(),
                    rationale,
                    self._now(),
                ),
            )
        return self.get(specialist_id)  # type: ignore[return-value]

    def clear(
        self, specialist_id: str, *, cleared_by: str, rationale: str
    ) -> bool:
        """Remove an override so the agent falls back to the default layer."""
        if not cleared_by.strip() or not rationale.strip():
            raise ModelAssignmentRefused("A change requires who made it and why")
        rationale = redact_secrets(rationale.strip())
        before = self._assignment(specialist_id)
        if before is None:
            return False
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "DELETE FROM agent_model_assignments WHERE specialist_id = ?",
                (specialist_id,),
            )
            connection.execute(
                """
                INSERT INTO agent_model_assignment_history
                    (history_id, specialist_id, from_model, to_model, assigned_by,
                     rationale, created_at)
                VALUES (?, ?, ?, '', ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    specialist_id,
                    str(before["model_id"]),
                    cleared_by.strip(),
                    rationale,
                    self._now(),
                ),
            )
        return True

    # -- reads -------------------------------------------------------------
    def get(self, specialist_id: str) -> dict[str, Any] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM agent_model_assignments WHERE specialist_id = ?",
                (specialist_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def _assignment(self, specialist_id: str) -> dict[str, Any] | None:
        return self.get(specialist_id)

    def history(self, specialist_id: str) -> list[dict[str, Any]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM agent_model_assignment_history "
                "WHERE specialist_id = ? ORDER BY created_at, rowid",
                (specialist_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def assignments(self) -> list[dict[str, Any]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM agent_model_assignments ORDER BY specialist_id"
            ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _now() -> str:
        from datetime import datetime, timezone

        return datetime.now(timezone.utc).isoformat()
