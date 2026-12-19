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
    def __init__(
        self,
        store: Store,
        gateway: ModelGateway,
        structured_service: object | None = None,
    ):
        self.store = store
        self.gateway = gateway
        self.structured_service = structured_service

    def structured_review(
        self,
        *,
        engagement_id: str,
        review_kind: str,
        prompt: str,
        available_evidence_ids: list[str],
        task_type: str,
        aggregate_type: str = "finding",
        aggregate_id: str | None = None,
        context: dict[str, str] | None = None,
        untrusted_texts: list[str] | None = None,
    ) -> dict[str, object]:
        """Run a contract-validated advisory structured review (HE04 leg).

        The deterministic Feature Review outcome remains the decision authority.
        This reviewer's contract-validated claims, unknowns, limitations and
        proposals are persisted for transparency, including any disagreement
        signal, but never overwrite the deterministic checkpoint outcome.
        """
        if self.structured_service is None:
            return {
                "status": "NOT_CONFIGURED",
                "review_kind": review_kind,
                "advisory_only": True,
                "decision_authority": False,
                "authority_granted": False,
                "error": "Structured reasoning service is not configured.",
            }
        try:
            output = self.structured_service.reason(
                engagement_id,
                task_type=task_type,
                prompt=prompt,
                available_evidence_ids=available_evidence_ids,
                untrusted_texts=untrusted_texts or [],
                system_prompt=(
                    "You are an independent feature reviewer. Reconstruct only "
                    "from the supplied Evidence, challenge the deterministic "
                    "review outcome, state unknowns and limitations, and never "
                    "grant authority or invent Evidence."
                ),
                context=context or {},
            )
            payload = output.as_dict()
        except Exception as exc:  # noqa: BLE001 - reject unsafe output visibly
            error = f"{type(exc).__name__}: {str(exc)[:240]}"
            event = self.store.publish_event(
                engagement_id,
                event_type="INDEPENDENT_STRUCTURED_REVIEW_REJECTED",
                aggregate_type=aggregate_type,
                aggregate_id=aggregate_id or "",
                payload={
                    "review_kind": review_kind,
                    "status": "REJECTED",
                    "error": error,
                    "advisory_only": True,
                    "decision_authority": False,
                    "authority_granted": False,
                },
            )
            return {
                "status": "REJECTED",
                "review_kind": review_kind,
                "advisory_only": True,
                "decision_authority": False,
                "authority_granted": False,
                "error": error,
                "event_id": event["event_id"],
                "claims": [],
                "unknowns": [],
                "limitations": [],
                "proposals": [],
                "injection_flags": [],
            }
        advisory = {
            "status": "COMPLETED",
            "review_kind": review_kind,
            "advisory_only": True,
            "decision_authority": False,
            "authority_granted": bool(payload.get("authority_granted")),
            "claims": list(payload.get("claims") or []),
            "unknowns": list(payload.get("unknowns") or []),
            "limitations": list(payload.get("limitations") or []),
            "proposals": list(payload.get("proposals") or []),
            "injection_flags": list(payload.get("injection_flags") or []),
            "grounded_evidence_ids": sorted(
                {
                    str(evidence_id)
                    for claim in payload.get("claims") or []
                    for evidence_id in claim.get("evidence_ids") or []
                }
            ),
            "reviewer_attention_required": bool(
                payload.get("unknowns") or payload.get("proposals")
            ),
            "outcome_authority": "DETERMINISTIC_FEATURE_REVIEW",
            "note": (
                "Structured reviewer output is advisory evidence of independent "
                "challenge; it is never reduced to a vote or allowed to "
                "overwrite the deterministic Feature Review outcome."
            ),
        }
        event = self.store.publish_event(
            engagement_id,
            event_type="INDEPENDENT_STRUCTURED_REVIEW_COMPLETED",
            aggregate_type=aggregate_type,
            aggregate_id=aggregate_id or "",
            payload={
                "review_kind": review_kind,
                "status": "COMPLETED",
                "claim_count": len(advisory["claims"]),
                "unknown_count": len(advisory["unknowns"]),
                "proposal_count": len(advisory["proposals"]),
                "injection_flags": advisory["injection_flags"],
                "grounded_evidence_ids": advisory["grounded_evidence_ids"],
                "advisory_only": True,
                "decision_authority": False,
                "authority_granted": False,
            },
        )
        advisory["event_id"] = event["event_id"]
        return advisory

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
