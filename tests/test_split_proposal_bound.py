"""The split-proposal queue is a review list, not an append-only log.

Measured on a live engagement: the hypothesis generator marked thousands of cross-feature
relationship hypotheses as splittable, and one pass left **3,396 open SPLIT_PROPOSAL**
items. No researcher can review that, and the architecture's adaptive investigation is
meant to be bounded. The bound is on *open* proposals: resolving some lets the next run
propose more.
"""
from __future__ import annotations

import unittest
from unittest import mock

from research_core.evidence_hypothesis import EvidenceDrivenHypothesisService


class _Store:
    def __init__(self, hypotheses: list[dict]) -> None:
        self.hypotheses = hypotheses
        self.actions: list[dict] = []

    def list_hypotheses(self, engagement_id: str):
        return list(self.hypotheses)

    def list_test_attempts(self, engagement_id: str):
        return []

    def list_feature_investigations(self, engagement_id: str):
        return [{"investigation_id": "inv-1", "review_outcome": None}]

    def list_adaptive_actions(self, engagement_id: str):
        return list(self.actions)

    def find_adaptive_action(self, engagement_id: str, action_type: str, reference_id: str):
        for action in self.actions:
            if (
                action["action_type"] == action_type
                and action["reference_id"] == reference_id
                and action.get("status") == "PROPOSED"
            ):
                return action
        return None

    def create_adaptive_action(self, engagement_id: str, **kwargs):
        action = {
            "action_id": f"action-{len(self.actions) + 1}",
            "engagement_id": engagement_id,
            "status": "PROPOSED",
            **kwargs,
        }
        self.actions.append(action)
        return action


class _Advisor:
    def split_suggestions(self, hypothesis_id: str):
        return {
            "eligible": True,
            "children": [{"claim": "child"}],
            "evidence_quality": {"score": 1},
            "semantic_basis": "test",
            "parent_scope_terms": [],
            "parent_assumptions": [],
            "quality_flags": [],
            "review_note": "test",
        }

    def merge_suggestion(self, hypothesis_ids):
        return {"eligible": False}


def _hypotheses(count: int) -> list[dict]:
    return [
        {
            "hypothesis_id": f"hyp-{index:02d}",
            "engagement_id": "eng",
            "investigation_id": "inv-1",
            "lifecycle": "READY_FOR_TESTING",
            "evidence_ids_json": "[]",
            "claim": "relationship between two features",
        }
        for index in range(count)
    ]


class SplitProposalBoundTests(unittest.TestCase):
    def test_open_split_proposals_are_bounded(self) -> None:
        store = _Store(_hypotheses(10))
        service = EvidenceDrivenHypothesisService(
            store, None, None, evolution_advisor=_Advisor()
        )
        with mock.patch(
            "research_core.evidence_hypothesis._MAX_OPEN_SPLIT_PROPOSALS", 3
        ):
            first = service.propose_actions("eng")
            second = service.propose_actions("eng")

        self.assertEqual(first["action_types"].get("SPLIT_PROPOSAL"), 3)
        # The second call proposes nothing new: the open queue is already at the bound.
        self.assertEqual(second["proposed"], 0)
        self.assertEqual(len(store.actions), 3)
        self.assertEqual(
            sum(1 for action in store.actions if action["status"] == "PROPOSED"), 3
        )

    def test_resolving_a_proposal_frees_capacity(self) -> None:
        store = _Store(_hypotheses(10))
        service = EvidenceDrivenHypothesisService(
            store, None, None, evolution_advisor=_Advisor()
        )
        with mock.patch(
            "research_core.evidence_hypothesis._MAX_OPEN_SPLIT_PROPOSALS", 2
        ):
            service.propose_actions("eng")
            store.actions[0]["status"] = "APPLIED"
            service.propose_actions("eng")
        self.assertEqual(len(store.actions), 3)
        self.assertEqual(
            sum(1 for action in store.actions if action["status"] == "PROPOSED"), 2
        )


if __name__ == "__main__":
    unittest.main()
