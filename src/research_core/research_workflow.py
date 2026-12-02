"""Structured ResearchNeed/ResearchProposal workflow (advisory only)."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from research_core.store import Store

NEED_STATUSES = {"PROPOSED", "APPROVED", "RUNNING", "COMPLETED", "BLOCKED", "DEFERRED", "CANCELLED"}
PROPOSAL_STATUSES = {"PROPOSED", "REVIEWED", "REJECTED", "SUPERSEDED"}
SOURCE_STATUSES = {"REFERENCE_RECORDED", "CONTENT_REVIEWED", "SOURCE_VERIFIED", "SYNTHETIC_FIXTURE"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sanitize_context(value, path=""):
    if isinstance(value, dict):
        for key, item in value.items():
            lowered = str(key).lower()
            if any(term in lowered for term in ("secret", "password", "token", "cookie", "authorization", "raw_evidence")):
                raise ValueError(f"Research context contains prohibited field: {path}{key}")
            _sanitize_context(item, f"{path}{key}.")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _sanitize_context(item, f"{path}{index}.")
    elif isinstance(value, str) and len(value) > 4000:
        raise ValueError("Research context value exceeds safe size")
    return value


class ResearchWorkflowService:
    def __init__(self, store: Store):
        self.store = store

    def create_need(
        self,
        engagement_id: str,
        *,
        question: str,
        trigger: str,
        gap: str,
        expected_value: str,
        sanitized_context: dict[str, object],
        feature_id: str | None = None,
        hypothesis_id: str | None = None,
        budget: int = 1,
        risk: str = "LOW",
        dedupe_key: str | None = None,
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        if not question.strip() or not trigger.strip() or not gap.strip():
            raise ValueError("ResearchNeed requires question, trigger, and gap")
        if budget <= 0 or budget > 20:
            raise ValueError("Research budget must be between 1 and 20")
        _sanitize_context(sanitized_context)
        if hypothesis_id is not None:
            hypothesis = self.store.get_hypothesis(hypothesis_id)
            if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
                raise PermissionError("ResearchNeed hypothesis is not in this Engagement")
            feature_id = feature_id or str(hypothesis["feature_id"])
        if feature_id is not None:
            feature = self.store.get_feature(feature_id)
            if feature is None or feature["engagement_id"] != engagement_id:
                raise PermissionError("ResearchNeed feature is not in this Engagement")
        dedupe = dedupe_key or f"{trigger}:{hypothesis_id or feature_id or question[:80]}"
        need_id = str(uuid.uuid4())
        now = _now()
        with self.store._connect(immediate=True) as connection:
            existing = connection.execute(
                "SELECT * FROM research_needs WHERE engagement_id = ? AND dedupe_key = ?",
                (engagement_id, dedupe),
            ).fetchone()
            if existing is not None:
                result = dict(existing)
                result["duplicate"] = True
                return result
            connection.execute(
                """
                INSERT INTO research_needs
                    (need_id, engagement_id, feature_id, hypothesis_id, question,
                     trigger, gap, expected_value, sanitized_context_json, budget,
                     risk, dedupe_key, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PROPOSED', ?, ?)
                """,
                (
                    need_id, engagement_id, feature_id, hypothesis_id, question.strip(),
                    trigger.strip(), gap.strip(), expected_value.strip(),
                    json.dumps(sanitized_context, sort_keys=True), budget,
                    risk, dedupe, now, now,
                ),
            )
        result = self.get_need(need_id)
        return result or {}

    def get_need(self, need_id: str) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM research_needs WHERE need_id = ?", (need_id,)
            ).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["sanitized_context"] = json.loads(str(result.pop("sanitized_context_json")))
        return result

    def list_needs(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT need_id FROM research_needs WHERE engagement_id = ? "
                "ORDER BY created_at, need_id",
                (engagement_id,),
            ).fetchall()
        return [
            item for item in (self.get_need(str(row["need_id"])) for row in rows)
            if item is not None
        ]

    def set_need_status(self, need_id: str, status: str, *, rationale: str) -> dict[str, object]:
        if status not in NEED_STATUSES:
            raise ValueError("Unknown ResearchNeed status")
        if not rationale.strip():
            raise ValueError("ResearchNeed status change requires a rationale")
        with self.store._connect(immediate=True) as connection:
            existing = connection.execute(
                "SELECT 1 FROM research_needs WHERE need_id = ?", (need_id,)
            ).fetchone()
            if existing is None:
                raise KeyError("ResearchNeed does not exist")
            connection.execute(
                "UPDATE research_needs SET status = ?, updated_at = ? WHERE need_id = ?",
                (status, _now(), need_id),
            )
        result = self.get_need(need_id) or {}
        result["rationale"] = rationale
        return result

    def record_proposal(
        self,
        need_id: str,
        *,
        answer: str,
        sources: list[dict[str, object]],
        source_verification_status: str,
        limitations: str,
        taxonomy_implications: list[dict[str, object]] | None = None,
        proposed_playbook_changes: list[dict[str, object]] | None = None,
        provider: str = "local-synthetic-methodology",
        status: str = "PROPOSED",
    ) -> dict[str, object]:
        if status not in PROPOSAL_STATUSES:
            raise ValueError("Unknown ResearchProposal status")
        if source_verification_status not in SOURCE_STATUSES:
            raise ValueError("Unknown source verification status")
        if not answer.strip() or not limitations.strip():
            raise ValueError("ResearchProposal requires answer and limitations")
        if not isinstance(sources, list):
            raise ValueError("ResearchProposal sources must be a list")
        for source in sources:
            if not isinstance(source, dict):
                raise ValueError("ResearchProposal sources must be objects")
            _sanitize_context(source)
        _sanitize_context(
            {
                "taxonomy_implications": taxonomy_implications or [],
                "proposed_playbook_changes": proposed_playbook_changes or [],
            }
        )
        if source_verification_status in {"CONTENT_REVIEWED", "SOURCE_VERIFIED"}:
            if not sources:
                raise ValueError(
                    "Reviewed or verified source status requires recorded sources"
                )
            for source in sources:
                if not (source.get("reference") or source.get("source_id")):
                    raise ValueError(
                        "Reviewed or verified sources require a reference"
                    )
                if source.get("external_access") is not True:
                    raise ValueError(
                        "Reviewed or verified source status requires recorded "
                        "external source access"
                    )
        need = self.get_need(need_id)
        if need is None:
            raise KeyError("ResearchNeed does not exist")
        engagement_id = str(need["engagement_id"])
        with self.store._connect() as connection:
            proposal_count = int(
                connection.execute(
                    "SELECT COUNT(*) AS count FROM research_proposals "
                    "WHERE need_id = ?",
                    (need_id,),
                ).fetchone()["count"]
            )
        if proposal_count >= int(need["budget"]):
            raise ValueError("ResearchNeed proposal budget is exhausted")
        proposal_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO research_proposals
                    (proposal_id, need_id, engagement_id, answer, sources_json,
                     source_verification_status, limitations,
                     taxonomy_implications_json, proposed_playbook_changes_json,
                     status, provider, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    proposal_id, need_id, engagement_id, answer.strip(),
                    json.dumps(sources, sort_keys=True), source_verification_status,
                    limitations.strip(),
                    json.dumps(taxonomy_implications or [], sort_keys=True),
                    json.dumps(proposed_playbook_changes or [], sort_keys=True),
                    status, provider, _now(),
                ),
            )
            need_status = (
                "PROPOSED"
                if status in {"REJECTED", "SUPERSEDED"}
                else "COMPLETED"
            )
            connection.execute(
                "UPDATE research_needs SET status = ?, updated_at = ? "
                "WHERE need_id = ?",
                (need_status, _now(), need_id),
            )
        return self.get_proposal(proposal_id) or {}

    def get_proposal(self, proposal_id: str) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM research_proposals WHERE proposal_id = ?",
                (proposal_id,),
            ).fetchone()
        if row is None:
            return None
        result = dict(row)
        for key in ("sources", "taxonomy_implications", "proposed_playbook_changes"):
            result[key] = json.loads(str(result.pop(f"{key}_json")))
        return result

    def list_proposals(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT proposal_id FROM research_proposals WHERE engagement_id = ? "
                "ORDER BY created_at, proposal_id",
                (engagement_id,),
            ).fetchall()
        return [
            item for item in (
                self.get_proposal(str(row["proposal_id"])) for row in rows
            ) if item is not None
        ]

    @staticmethod
    def _scope_endpoints(scope: dict) -> set[tuple[str, tuple[str, ...]]]:
        coverage = scope.get("coverage")
        if not isinstance(coverage, dict):
            return set()
        endpoints = coverage.get("endpoints")
        if not isinstance(endpoints, list):
            return set()
        result = set()
        for endpoint in endpoints:
            if not isinstance(endpoint, dict):
                continue
            path = str(endpoint.get("path_template") or "").strip()
            if not path:
                continue
            methods = tuple(
                sorted(
                    {
                        str(method).upper()
                        for method in endpoint.get("methods", [])
                        if str(method).strip()
                    }
                )
            )
            result.add((path, methods))
        return result

    @classmethod
    def _scopes_overlap(cls, first: dict, second: dict) -> bool:
        try:
            left = json.loads(str(first.get("claim_scope_json") or "{}"))
            right = json.loads(str(second.get("claim_scope_json") or "{}"))
        except json.JSONDecodeError:
            return False
        if not left or not right:
            return False
        if left.get("vulnerability_class") != right.get("vulnerability_class"):
            return False
        if not (cls._scope_endpoints(left) & cls._scope_endpoints(right)):
            return False
        left_coverage = left.get("coverage")
        right_coverage = right.get("coverage")
        if not isinstance(left_coverage, dict) or not isinstance(right_coverage, dict):
            return False
        left_resources = {
            str(item) for item in left_coverage.get("resource_ids", []) if str(item)
        }
        right_resources = {
            str(item) for item in right_coverage.get("resource_ids", []) if str(item)
        }
        if left_resources and right_resources and not (left_resources & right_resources):
            return False
        left_dimensions = left.get("dimensions")
        right_dimensions = right.get("dimensions")
        if not isinstance(left_dimensions, dict) or not isinstance(right_dimensions, dict):
            return False
        for key in (
            "operation",
            "workflow_name",
            "transition_name",
            "file_resource",
            "processing_stage",
        ):
            left_value = left_dimensions.get(key)
            right_value = right_dimensions.get(key)
            if (
                left_value not in (None, "")
                and right_value not in (None, "")
                and left_value != right_value
            ):
                return False
        return True

    def detect_concrete_needs(self, engagement_id: str) -> list[dict[str, object]]:
        """Create needs only for concrete state signals, never generic heuristics."""
        attempts = self.store.list_test_attempts(engagement_id)
        hypotheses = self.store.list_hypotheses(engagement_id)
        created = []
        by_hypothesis: dict[str, list[dict]] = {}
        for attempt in attempts:
            by_hypothesis.setdefault(str(attempt["hypothesis_id"]), []).append(attempt)
        for hypothesis in hypotheses:
            attempts_for = by_hypothesis.get(str(hypothesis["hypothesis_id"]), [])
            results = [str(item.get("result") or "") for item in attempts_for]
            if (
                len(results) >= 2
                and results[-2:] == ["INCONCLUSIVE", "INCONCLUSIVE"]
                and hypothesis["conclusion"] == "UNRESOLVED"
            ):
                created.append(
                    self.create_need(
                        engagement_id,
                        question=(
                            f"Why are repeated attempts inconclusive for {hypothesis['title']}?"
                        ),
                        trigger="REPEATED_INCONCLUSIVE_ATTEMPTS",
                        gap="Two consecutive attempts provided no claim-relevant result.",
                        expected_value="Identify a missing context or methodology change.",
                        sanitized_context={
                            "vulnerability_class": json.loads(
                                str(hypothesis.get("claim_scope_json") or "{}")
                            ).get("vulnerability_class"),
                            "feature_id": hypothesis["feature_id"],
                            "hypothesis_id": hypothesis["hypothesis_id"],
                            "attempt_results": results[-4:],
                        },
                        hypothesis_id=str(hypothesis["hypothesis_id"]),
                        budget=1,
                        dedupe_key=f"repeated-inconclusive:{hypothesis['hypothesis_id']}:{len(results)}",
                    )
                )
        for index, first in enumerate(hypotheses):
            if first["conclusion"] not in {"CONFIRMED", "DISPROVEN"}:
                continue
            for second in hypotheses[index + 1 :]:
                if second["conclusion"] not in {"CONFIRMED", "DISPROVEN"}:
                    continue
                if first["conclusion"] == second["conclusion"]:
                    continue
                if first["feature_id"] != second["feature_id"]:
                    continue
                if not self._scopes_overlap(first, second):
                    continue
                created.append(
                    self.create_need(
                        engagement_id,
                        question=(
                            "What methodology can resolve conflicting conclusions for "
                            f"overlapping claim scopes {first['hypothesis_id']} and "
                            f"{second['hypothesis_id']}?"
                        ),
                        trigger="CONFLICTING_OVERLAPPING_CLAIM_SCOPES",
                        gap=(
                            "Confirmed and disproven hypotheses share an overlapping "
                            "structured endpoint/method scope."
                        ),
                        expected_value=(
                            "Identify a discriminating test, evidence gap, or scope "
                            "difference."
                        ),
                        sanitized_context={
                            "feature_id": first["feature_id"],
                            "hypothesis_ids": [
                                first["hypothesis_id"],
                                second["hypothesis_id"],
                            ],
                            "conclusions": [
                                first["conclusion"],
                                second["conclusion"],
                            ],
                        },
                        feature_id=str(first["feature_id"]),
                        budget=2,
                        dedupe_key=(
                            "conflict:"
                            + ":".join(
                                sorted(
                                    [
                                        str(first["hypothesis_id"]),
                                        str(second["hypothesis_id"]),
                                    ]
                                )
                            )
                        ),
                    )
                )
        return created
