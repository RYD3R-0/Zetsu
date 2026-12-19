"""Contextual methodology and blind-spot research agents."""
from __future__ import annotations

import json

from research_core.methodology_research import MethodologyResearchService
from research_core.providers import ModelGateway
from research_core.store import EvidenceStore, Store


class MethodologyResearchAgent:
    """Source-attributed, advisory methodology research.

    The current provider is a local synthetic fixture. The agent never performs
    Internet access and never treats research references as application Evidence.
    """

    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        gateway: ModelGateway | None = None,
        learning: object | None = None,
        provider: object | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.gateway = gateway
        self.learning = learning
        self.service = MethodologyResearchService(
            store, evidence_store, provider=provider
        )

    def research(
        self,
        engagement_id: str,
        *,
        vulnerability_class: str | None = None,
        investigation_id: str | None = None,
        hypothesis_id: str | None = None,
        research_question: str | None = None,
    ) -> dict[str, object]:
        return self.service.research(
            engagement_id,
            investigation_id=investigation_id,
            hypothesis_id=hypothesis_id,
            vulnerability_class=vulnerability_class,
            research_question=research_question,
        )

    def propose(
        self,
        engagement_id: str,
        *,
        vulnerability_class: str,
        investigation_id: str | None = None,
        hypothesis_id: str | None = None,
        research_question: str | None = None,
    ) -> dict[str, object]:
        research = self.service.research(
            engagement_id,
            investigation_id=investigation_id,
            hypothesis_id=hypothesis_id,
            vulnerability_class=vulnerability_class,
            research_question=research_question,
        )
        synthesis = " ".join(
            str(item["methodology"]) for item in research["findings"]
        )
        knowledge_id = None
        if self.learning is not None:
            knowledge = self.learning.record(
                layer="TARGET",
                title=f"Methodology proposal: {vulnerability_class}",
                body=synthesis,
                provenance=(
                    f"methodology-agent:{research['provider']}:"
                    f"{len(research['findings'])} findings"
                ),
                applicability=(
                    "Engagement only; advisory research must be validated by "
                    "authorized testing."
                ),
                confidence="LOW",
                engagement_id=engagement_id,
            )
            knowledge_id = knowledge["knowledge_id"]
        return {
            "vulnerability_class": vulnerability_class,
            "knowledge_id": knowledge_id,
            "proposal": synthesis,
            "findings": research["findings"],
            "context": research["context"],
            "provider": research["provider"],
            "external_access": research["external_access"],
            "advisory_only": True,
        }

    def propose_hypotheses(
        self,
        engagement_id: str,
        *,
        investigation_id: str,
        finding_ids: list[str] | None = None,
    ) -> list[dict[str, object]]:
        return self.service.propose_hypotheses(
            engagement_id,
            investigation_id=investigation_id,
            finding_ids=finding_ids,
        )

    def suggest_test_plan_refinement(
        self, engagement_id: str, *, hypothesis_id: str
    ) -> dict[str, object]:
        return self.service.suggest_test_plan_refinement(
            engagement_id, hypothesis_id=hypothesis_id
        )


class BlindSpotResearchAgent:
    """RA19 contextual overlooked-opportunity review."""

    def __init__(
        self,
        store: Store,
        gateway: ModelGateway | None = None,
        provider: object | None = None,
    ):
        self.store = store
        self.gateway = gateway
        self.provider = provider

    def review(self, engagement_id: str) -> dict[str, object]:
        from research_core.research_synthesis import BlindSpotResearchService

        result = BlindSpotResearchService(
            self.store, public_provider=self.provider
        ).review(engagement_id)
        if result.get("external_access"):
            message = (
                "Contextual blind-spot opportunities recorded with sanitised public "
                "research provenance; advisory only."
            )
        else:
            message = "Contextual local blind-spot opportunities recorded; advisory only."
        return {**result, "review": message}
