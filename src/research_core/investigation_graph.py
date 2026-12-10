"""The investigation graph: everything Zetsu knows, and how it connects.

This is the data behind the case board. It is a *projection*, not a second source of
truth: every node is a record that already exists, and every edge is a foreign key or a
recorded relationship that already exists. Nothing here is inferred to make the picture
look complete.

Where the edges come from
-------------------------

Two places, and they are kept distinguishable in the output:

1. **Recorded relationships** (`entity_relationships`) -- what the system explicitly
   asserted, with provenance and confidence. These are the strongest edges.
2. **Structural links** -- foreign keys carried by the records themselves:
   `feature.application_id`, `investigation.feature_id`, `hypothesis.feature_id` and
   `hypothesis.investigation_id`, `test_plan.hypothesis_id`,
   `test_attempt.hypothesis_id` and `test_attempt.test_plan_id`,
   `finding.hypothesis_id` and `finding.test_attempt_id`, `report.finding_id`,
   `lead.finding_id` / `lead.hypothesis_id`, and the `evidence_ids_json` lists that
   every hypothesis, attempt and lead carries.

A structural link is not weaker evidence of a relationship -- a hypothesis genuinely
belongs to its feature; the foreign key *is* the relationship. But it is labelled
differently, so a reviewer can tell "the system asserted this" from "this record points
at that one".

What it will not do
-------------------

* It does not create a node for something that has no record.
* It does not draw an edge because two nodes look related. An orphan is drawn as an
  orphan.
* It does not hide a broken reference. An edge whose target does not exist is dropped,
  and the count of dropped references is reported, because a silently missing node is
  how a graph starts lying.

Scale
-----

The graph is returned whole, but each node carries the counts a renderer needs to
collapse a branch, and the payload reports whether the graph exceeded the node budget.
A case board that renders ten thousand nodes is not usable; a case board that silently
truncates is not trustworthy, so the budget is explicit and reported.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterable

# Node kinds. Kept as constants rather than bare strings so a renderer cannot invent a
# kind the backend does not emit.
ASSET = "asset"
APPLICATION = "application"
FEATURE = "feature"
INVESTIGATION = "investigation"
HYPOTHESIS = "hypothesis"
TEST_PLAN = "test_plan"
ATTEMPT = "attempt"
EVIDENCE = "evidence"
FINDING = "finding"
REPORT = "report"
LEAD = "lead"
OBJECTION = "objection"
DECISION = "decision"

# The order a case board reads in: discovery at the top, outcome at the bottom. Used to
# lay out and to colour, so the visual language is decided once.
KIND_ORDER: tuple[str, ...] = (
    ASSET,
    APPLICATION,
    FEATURE,
    INVESTIGATION,
    HYPOTHESIS,
    TEST_PLAN,
    ATTEMPT,
    EVIDENCE,
    FINDING,
    REPORT,
    LEAD,
    OBJECTION,
    DECISION,
)

# How an investigation ended, for the renderer's branch colouring. Anything not listed
# is active or unknown rather than being forced into a guess.
_TERMINAL_LIFECYCLES = {
    "CONFIRMED": "verified",
    "DISPROVEN": "rejected",
    "REJECTED": "rejected",
    "REFUTED": "rejected",
    "INCONCLUSIVE": "unresolved",
    "UNRESOLVED": "unresolved",
    "CLOSED": "closed",
}

_DEFAULT_NODE_BUDGET = 2500


@dataclass
class GraphNode:
    node_id: str
    kind: str
    label: str
    state: str = ""
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.node_id,
            "kind": self.kind,
            "label": self.label,
            "state": self.state,
            "detail": self.detail,
        }


@dataclass
class GraphEdge:
    source: str
    target: str
    relationship: str
    origin: str  # RECORDED / STRUCTURAL
    provenance: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "target": self.target,
            "relationship": self.relationship,
            "origin": self.origin,
            "provenance": self.provenance,
        }


def _load_ids(raw: object) -> list[str]:
    """Read an `evidence_ids_json` column, tolerating every shape it has taken.

    A malformed column is treated as empty rather than raising: one corrupt row must
    not make the whole investigation graph unrenderable.
    """
    if isinstance(raw, list):
        return [str(item) for item in raw if str(item).strip()]
    if not isinstance(raw, str) or not raw.strip():
        return []
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if isinstance(value, list):
        return [str(item) for item in value if str(item).strip()]
    return []


def _short(value: str, limit: int = 42) -> str:
    text = " ".join(str(value).split())
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


class InvestigationGraph:
    """Builds the case board from a store.

    The store is passed in rather than held, so this is usable against any store and
    testable against a small fixture without a global.
    """

    def __init__(self, store: Any, *, node_budget: int = _DEFAULT_NODE_BUDGET):
        self.store = store
        self.node_budget = int(node_budget)

    # -- public ------------------------------------------------------------
    def build(self, engagement_id: str) -> dict[str, Any]:
        nodes: dict[str, GraphNode] = {}
        edges: dict[tuple[str, str, str], GraphEdge] = {}
        dropped: list[str] = []

        assets = self.store.list_assets(engagement_id)
        applications = self.store.list_applications(engagement_id)
        features = self.store.list_features(engagement_id)
        investigations = self.store.list_feature_investigations(engagement_id)
        hypotheses = self.store.list_hypotheses(engagement_id)
        plans = self.store.list_test_plans(engagement_id)
        attempts = self.store.list_test_attempts(engagement_id)
        evidence = self.store.list_evidence(engagement_id)
        findings = self.store.list_findings(engagement_id)
        reports = self.store.list_reports(engagement_id)
        leads = self.store.list_leads(engagement_id)
        objections = [
            item
            for finding in findings
            for item in self.store.list_critic_objections(str(finding["finding_id"]))
        ]

        # -- nodes ---------------------------------------------------------
        for asset in assets:
            nodes[str(asset["asset_id"])] = GraphNode(
                node_id=str(asset["asset_id"]),
                kind=ASSET,
                label=str(asset.get("origin") or asset.get("kind") or "asset"),
                state=str(asset.get("scope_status") or ""),
                detail={
                    "kind": str(asset.get("kind") or ""),
                    "eligibility": str(asset.get("eligibility") or ""),
                    "scope_status": str(asset.get("scope_status") or ""),
                    "first_seen_at": str(asset.get("first_seen_at") or ""),
                },
            )
        for application in applications:
            nodes[str(application["application_id"])] = GraphNode(
                node_id=str(application["application_id"]),
                kind=APPLICATION,
                label=str(application.get("name") or "application"),
                detail={
                    "technology": str(application.get("technology") or ""),
                    "asset_id": str(application.get("asset_id") or ""),
                },
            )
        for feature in features:
            nodes[str(feature["feature_id"])] = GraphNode(
                node_id=str(feature["feature_id"]),
                kind=FEATURE,
                label=str(feature.get("name") or "feature"),
                detail={
                    "description": _short(str(feature.get("description") or ""), 160),
                    "application_id": str(feature.get("application_id") or ""),
                },
            )
        for investigation in investigations:
            nodes[str(investigation["investigation_id"])] = GraphNode(
                node_id=str(investigation["investigation_id"]),
                kind=INVESTIGATION,
                label=f"investigation {str(investigation['investigation_id'])[:8]}",
                state=str(investigation.get("state") or ""),
                detail={
                    "feature_id": str(investigation.get("feature_id") or ""),
                    "review_outcome": str(investigation.get("review_outcome") or ""),
                    "review_rationale": _short(
                        str(investigation.get("review_rationale") or ""), 200
                    ),
                },
            )
        for hypothesis in hypotheses:
            lifecycle = str(hypothesis.get("lifecycle") or "")
            nodes[str(hypothesis["hypothesis_id"])] = GraphNode(
                node_id=str(hypothesis["hypothesis_id"]),
                kind=HYPOTHESIS,
                label=_short(str(hypothesis.get("title") or "hypothesis")),
                state=lifecycle,
                detail={
                    "claim": _short(str(hypothesis.get("claim") or ""), 220),
                    "confidence": str(hypothesis.get("confidence") or ""),
                    "conclusion": _short(str(hypothesis.get("conclusion") or ""), 160),
                    "technique_id": str(hypothesis.get("technique_id") or ""),
                    "feature_id": str(hypothesis.get("feature_id") or ""),
                    "investigation_id": str(hypothesis.get("investigation_id") or ""),
                    "branch": _TERMINAL_LIFECYCLES.get(lifecycle, "open"),
                },
            )
        for plan in plans:
            nodes[str(plan["test_plan_id"])] = GraphNode(
                node_id=str(plan["test_plan_id"]),
                kind=TEST_PLAN,
                label=_short(str(plan.get("objective") or "test plan")),
                detail={
                    "hypothesis_id": str(plan.get("hypothesis_id") or ""),
                    "success_criteria": _short(
                        str(plan.get("success_criteria") or ""), 160
                    ),
                    "evidence_requirements": _short(
                        str(plan.get("evidence_requirements") or ""), 160
                    ),
                },
            )
        for attempt in attempts:
            nodes[str(attempt["test_attempt_id"])] = GraphNode(
                node_id=str(attempt["test_attempt_id"]),
                kind=ATTEMPT,
                label=f"attempt {str(attempt['test_attempt_id'])[:8]}",
                state=str(attempt.get("result") or ""),
                detail={
                    "hypothesis_id": str(attempt.get("hypothesis_id") or ""),
                    "test_plan_id": str(attempt.get("test_plan_id") or ""),
                    "notes": _short(str(attempt.get("notes") or ""), 160),
                    "evidence_count": len(_load_ids(attempt.get("evidence_ids_json"))),
                },
            )
        for item in evidence:
            nodes[str(item["evidence_id"])] = GraphNode(
                node_id=str(item["evidence_id"]),
                kind=EVIDENCE,
                label=f"{str(item.get('evidence_type') or 'evidence').lower()} "
                f"{str(item['evidence_id'])[:8]}",
                detail={
                    "evidence_type": str(item.get("evidence_type") or ""),
                    "sha256": str(item.get("sha256") or "")[:16],
                    "byte_length": item.get("byte_length"),
                    "captured_at": str(item.get("captured_at") or ""),
                },
            )
        for finding in findings:
            nodes[str(finding["finding_id"])] = GraphNode(
                node_id=str(finding["finding_id"]),
                kind=FINDING,
                label=_short(str(finding.get("title") or "finding")),
                state=str(finding.get("qualification") or ""),
                detail={
                    "vulnerability_class": str(finding.get("vulnerability_class") or ""),
                    "impact": _short(str(finding.get("impact") or ""), 200),
                    "hypothesis_id": str(finding.get("hypothesis_id") or ""),
                    "test_attempt_id": str(finding.get("test_attempt_id") or ""),
                },
            )
        for report in reports:
            nodes[str(report["report_id"])] = GraphNode(
                node_id=str(report["report_id"]),
                kind=REPORT,
                label=_short(str(report.get("title") or "report")),
                state=str(report.get("lifecycle") or ""),
                detail={
                    "finding_id": str(report.get("finding_id") or ""),
                    "profile": str(report.get("profile") or ""),
                },
            )
        for lead in leads:
            nodes[str(lead["lead_id"])] = GraphNode(
                node_id=str(lead["lead_id"]),
                kind=LEAD,
                label=_short(str(lead.get("title") or lead.get("fact") or "lead")),
                state=str(lead.get("lead_lifecycle") or ""),
                detail={
                    "category": str(lead.get("category") or ""),
                    "confidence": str(lead.get("confidence") or ""),
                    "fact": _short(str(lead.get("fact") or ""), 200),
                    "future_use": _short(str(lead.get("future_use") or ""), 160),
                    "finding_id": str(lead.get("finding_id") or ""),
                    "hypothesis_id": str(lead.get("hypothesis_id") or ""),
                },
            )
        for objection in objections:
            nodes[str(objection["objection_id"])] = GraphNode(
                node_id=str(objection["objection_id"]),
                kind=OBJECTION,
                label=_short(str(objection.get("criterion") or "objection")),
                state=str(objection.get("status") or ""),
                detail={
                    "finding_id": str(objection.get("finding_id") or ""),
                    "detail": _short(str(objection.get("detail") or ""), 200),
                },
            )

        # -- edges: structural links the records already carry ---------------
        def link(
            source: str,
            target: str,
            relationship: str,
            *,
            origin: str = "STRUCTURAL",
            provenance: str = "",
        ) -> None:
            if source not in nodes or target not in nodes:
                # A dangling reference is reported, not drawn. Drawing it would put a
                # node on the board that no record backs.
                if source in nodes:
                    dropped.append(f"{relationship}:{target[:12]}")
                return
            key = (source, target, relationship)
            if key in edges:
                return
            edges[key] = GraphEdge(
                source=source,
                target=target,
                relationship=relationship,
                origin=origin,
                provenance=provenance,
            )

        for application in applications:
            link(
                str(application.get("asset_id") or ""),
                str(application["application_id"]),
                "HOSTS",
            )
        for feature in features:
            link(
                str(feature.get("application_id") or ""),
                str(feature["feature_id"]),
                "EXPOSES",
            )
        for investigation in investigations:
            link(
                str(investigation.get("feature_id") or ""),
                str(investigation["investigation_id"]),
                "INVESTIGATED_AS",
            )
        for hypothesis in hypotheses:
            link(
                str(hypothesis.get("feature_id") or ""),
                str(hypothesis["hypothesis_id"]),
                "GENERATED_HYPOTHESIS",
            )
            link(
                str(hypothesis.get("investigation_id") or ""),
                str(hypothesis["hypothesis_id"]),
                "CONTAINS",
            )
            for evidence_id in _load_ids(hypothesis.get("evidence_ids_json")):
                link(evidence_id, str(hypothesis["hypothesis_id"]), "SUPPORTS")
        for plan in plans:
            link(
                str(plan.get("hypothesis_id") or ""),
                str(plan["test_plan_id"]),
                "PLANNED_AS",
            )
        for attempt in attempts:
            link(
                str(attempt.get("test_plan_id") or ""),
                str(attempt["test_attempt_id"]),
                "EXECUTED_AS",
            )
            link(
                str(attempt.get("hypothesis_id") or ""),
                str(attempt["test_attempt_id"]),
                "TESTED_BY",
            )
            for evidence_id in _load_ids(attempt.get("evidence_ids_json")):
                link(evidence_id, str(attempt["test_attempt_id"]), "OBSERVED_IN")
        for finding in findings:
            link(
                str(finding.get("hypothesis_id") or ""),
                str(finding["finding_id"]),
                "LED_TO",
            )
            link(
                str(finding.get("test_attempt_id") or ""),
                str(finding["finding_id"]),
                "EVIDENCED_BY",
            )
        for report in reports:
            link(
                str(report.get("finding_id") or ""),
                str(report["report_id"]),
                "REPORTED_AS",
            )
        for lead in leads:
            link(
                str(lead.get("hypothesis_id") or ""),
                str(lead["lead_id"]),
                "RAISED",
            )
            link(
                str(lead.get("finding_id") or ""),
                str(lead["lead_id"]),
                "RECORDED_ON",
            )
            for evidence_id in _load_ids(lead.get("evidence_ids_json")):
                link(evidence_id, str(lead["lead_id"]), "SUPPORTS")
        for objection in objections:
            link(
                str(objection.get("finding_id") or ""),
                str(objection["objection_id"]),
                "CHALLENGED_BY",
            )

        # -- edges: relationships the system explicitly asserted -------------
        for relationship in self.store.list_relationships(engagement_id):
            link(
                str(relationship.get("source_id") or ""),
                str(relationship.get("target_id") or ""),
                str(relationship.get("relationship_type") or "RELATED_TO"),
                origin="RECORDED",
                provenance=str(relationship.get("provenance") or ""),
            )

        # -- degree, for clustering and progressive expansion ---------------
        degree: dict[str, int] = {node_id: 0 for node_id in nodes}
        for edge in edges.values():
            degree[edge.source] = degree.get(edge.source, 0) + 1
            degree[edge.target] = degree.get(edge.target, 0) + 1
        for node_id, count in degree.items():
            nodes[node_id].detail["degree"] = count

        ordered = sorted(
            nodes.values(),
            key=lambda item: (
                KIND_ORDER.index(item.kind) if item.kind in KIND_ORDER else 99,
                -int(item.detail.get("degree") or 0),
                item.node_id,
            ),
        )
        truncated = len(ordered) > self.node_budget
        kept = ordered[: self.node_budget]
        kept_ids = {item.node_id for item in kept}
        kept_edges = [
            edge
            for edge in edges.values()
            if edge.source in kept_ids and edge.target in kept_ids
        ]
        # An edge appears when both endpoints exist, so its sequence is the later of the
        # two. Computing it here rather than in the browser keeps the replay deterministic
        # and lets a client that draws nothing still report correct ordering.
        sequence_of = {str(node.node_id): int(node.detail.get("sequence") or 0) for node in ordered}
        for edge in kept_edges:
            edge.provenance = edge.provenance or ""
            setattr(
                edge,
                "_sequence",
                max(sequence_of.get(edge.source, 0), sequence_of.get(edge.target, 0)),
            )

        by_kind: dict[str, int] = {}
        for node in ordered:
            by_kind[node.kind] = by_kind.get(node.kind, 0) + 1

        # Layout hints, computed here rather than in the browser so the *same* graph
        # always lays out the same way. A renderer needs three numbers per node: which
        # lifecycle stage it belongs to (depth), its rank within that stage (angle), and
        # how busy it is (radius). Deriving them from the data means a node moves only
        # because a record was added -- never because a simulation settled differently
        # on this load.
        stage_index: dict[str, int] = {}
        for kind in KIND_ORDER:
            if kind in by_kind:
                stage_index[kind] = len(stage_index)
        stage_count = max(1, len(stage_index))

        rank_by_kind: dict[str, int] = {}
        for node in ordered:
            rank = rank_by_kind.get(node.kind, 0)
            node.detail["stage"] = stage_index.get(node.kind, stage_count - 1)
            node.detail["stage_count"] = stage_count
            node.detail["rank"] = rank
            rank_by_kind[node.kind] = rank + 1
        for node in ordered:
            total = max(1, by_kind.get(node.kind, 1))
            node.detail["rank_count"] = total

        # A chronological sequence, so a replay can follow the investigation as it
        # actually happened rather than in the order this projection happens to emit.
        # Each record already carries when it was created (under a different column per
        # kind), so the sequence is derived rather than invented; a record with no
        # timestamp sorts last and is reported with an empty one, which is honest about
        # what is not known.
        def created_at(node: GraphNode) -> str:
            for key in ("created_at", "first_seen_at", "captured_at"):
                value = node.detail.get(key)
                if isinstance(value, str) and value:
                    return value
            return ""

        timeline = sorted(
            ordered,
            key=lambda item: (created_at(item) or "\uffff", item.node_id),
        )
        for position, node in enumerate(timeline):
            node.detail["sequence"] = position
            node.detail["created_at"] = created_at(node)

        return {
            "engagement_id": engagement_id,
            "nodes": [item.to_dict() for item in kept],
            "edges": [
                {**item.to_dict(), "sequence": getattr(item, "_sequence", 0)}
                for item in kept_edges
            ],
            "counts": {
                "nodes": len(ordered),
                "edges": len(edges),
                "by_kind": by_kind,
                "rendered_nodes": len(kept),
                "rendered_edges": len(kept_edges),
                "dropped_references": len(dropped),
                "truncated": truncated,
            },
            "node_budget": self.node_budget,
            "dropped_references": dropped[:40],
            "limitations": [
                "Every node is a persisted record and every edge is a foreign key or a "
                "recorded relationship; nothing is inferred.",
                "A reference whose target has no record is dropped and counted, not "
                "drawn.",
                "This is the recorded research graph, not a claim that every "
                "investigation is complete.",
            ],
        }

    # -- focused views -----------------------------------------------------
    def thread(self, engagement_id: str, entity_id: str) -> dict[str, Any]:
        """One investigation thread, from wherever the researcher selected.

        Walks the graph outward from the entity and returns the reachable subgraph,
        labelled with the direction of travel. This is how "why does this finding
        exist" is answered: start at the finding and walk to its evidence and its
        originating feature.
        """
        graph = self.build(engagement_id)
        adjacency: dict[str, list[dict[str, Any]]] = {}
        for edge in graph["edges"]:
            adjacency.setdefault(edge["source"], []).append(edge)
            adjacency.setdefault(edge["target"], []).append(edge)
        by_id = {node["id"]: node for node in graph["nodes"]}
        if entity_id not in by_id:
            raise KeyError("No such entity in this Engagement's graph")
        seen = {entity_id}
        queue = [entity_id]
        depth: dict[str, int] = {entity_id: 0}
        while queue:
            current = queue.pop(0)
            if depth[current] >= 6:
                continue
            for edge in adjacency.get(current, []):
                neighbour = (
                    edge["target"] if edge["source"] == current else edge["source"]
                )
                if neighbour in seen:
                    continue
                seen.add(neighbour)
                depth[neighbour] = depth[current] + 1
                queue.append(neighbour)
        nodes = [by_id[node_id] for node_id in seen if node_id in by_id]
        edges = [
            edge
            for edge in graph["edges"]
            if edge["source"] in seen and edge["target"] in seen
        ]
        return {
            "root": by_id[entity_id],
            "nodes": sorted(nodes, key=lambda item: depth.get(item["id"], 99)),
            "edges": edges,
            "depth": depth,
            "reachable": len(nodes),
        }


__all__ = [
    "ATTEMPT",
    "APPLICATION",
    "ASSET",
    "DECISION",
    "EVIDENCE",
    "FEATURE",
    "FINDING",
    "HYPOTHESIS",
    "INVESTIGATION",
    "InvestigationGraph",
    "KIND_ORDER",
    "LEAD",
    "OBJECTION",
    "REPORT",
    "TEST_PLAN",
]
