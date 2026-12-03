"""Independent review adapter for verification and critic stages.

The reviewer receives a minimized, allowlisted context and records provider/model
provenance plus a content digest. With the default local deterministic provider,
this is a real adapter contract and audit trail, not an external reasoning call.
"""
from __future__ import annotations

import hashlib

from research_core.providers import ModelGateway
from research_core.store import Store


class IndependentReviewAgent:
    def __init__(self, store: Store, gateway: ModelGateway):
        self.store = store
        self.gateway = gateway

    def review(
        self,
        *,
        engagement_id: str,
        finding_id: str = "",
        review_kind: str,
        prompt: str,
        context: dict[str, str],
        task_type: str,
        aggregate_type: str = "finding",
        aggregate_id: str | None = None,
    ) -> dict[str, object]:
        response = self.gateway.complete(
            engagement_id,
            task_type=task_type,
            prompt=prompt,
            system_prompt=(
                "You are an independent reviewer. Challenge the claim, do not "
                "assume the evidence proves impact, and identify unresolved gaps."
            ),
            context=context,
            max_output_tokens=256,
        )
        digest = hashlib.sha256(response.content.encode("utf-8")).hexdigest()
        event = self.store.publish_event(
            engagement_id,
            event_type="INDEPENDENT_REVIEW_COMPLETED",
            aggregate_type=aggregate_type,
            aggregate_id=aggregate_id or finding_id,
            payload={
                "review_kind": review_kind,
                "provider": response.provider,
                "model_id": response.model_id,
                "content_sha256": digest,
                "input_tokens": response.input_tokens,
                "output_tokens": response.output_tokens,
            },
        )
        return {
            "review_kind": review_kind,
            "provider": response.provider,
            "model_id": response.model_id,
            "content": response.content,
            "content_sha256": digest,
            "event_id": event["event_id"],
        }
