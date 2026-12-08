"""One model-selection authority, consulted by every path that needs a model.

The defect this pins was real and silent: `AgentTaskManager` stamped a model from
`ModelRegistry` while the dashboard wrote a per-agent assignment through
`AgentModelAssigner`. The two selectors never spoke, so a model a researcher chose
in the UI was recorded on the task as one thing and would have been called as
another. Nothing failed; the assignment simply had no effect.

These tests assert the property that was missing rather than the implementation:
whatever decides the model, *one* thing decides it, and every consumer sees the
same answer.
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from research_core.agent_models import AgentModelAssigner
from research_core.agents import AgentTaskManager, ModelRegistry
from research_core.domain import ScopeRule
from research_core.entities import AgentRole
from research_core.model_catalogue import ModelCatalogue
from research_core.providers import ModelGateway
from research_core.store import Store

_CONFIG = {
    "model": "alpha/model-one",
    "providers": {
        "alpha": {
            "name": "Alpha",
            "env": ["ALPHA_KEY"],
            "models": {
                "model-one": {"name": "Alpha One"},
                "model-two": {"name": "Alpha Two"},
            },
        }
    },
}


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "authority",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        os.environ["ALPHA_KEY"] = "present"
        self.addCleanup(os.environ.pop, "ALPHA_KEY", None)
        self.assigner = AgentModelAssigner(
            self.store,
            catalogue=ModelCatalogue(self.store, config_loader=lambda: _CONFIG),
        )


class GatewayResolutionTests(_Base):
    def test_the_host_default_is_used_when_nothing_is_assigned(self) -> None:
        gateway = ModelGateway(self.store, resolver=self.assigner)
        self.assertEqual(
            gateway.resolve("critic", specialist_id="CRITIC"),
            ("alpha/model-one", "alpha"),
        )

    def test_an_assignment_wins_over_the_host_default(self) -> None:
        self.assigner.assign(
            "CRITIC", model_id="alpha/model-two",
            assigned_by="r", rationale="tuning",
        )
        gateway = ModelGateway(self.store, resolver=self.assigner)
        self.assertEqual(
            gateway.resolve("critic", specialist_id="CRITIC"),
            ("alpha/model-two", "alpha"),
        )

    def test_an_assignment_for_one_agent_does_not_move_another(self) -> None:
        self.assigner.assign(
            "CRITIC", model_id="alpha/model-two",
            assigned_by="r", rationale="tuning",
        )
        gateway = ModelGateway(self.store, resolver=self.assigner)
        self.assertEqual(
            gateway.resolve("recon", specialist_id="RECON"),
            ("alpha/model-one", "alpha"),
        )

    def test_without_a_resolver_the_deterministic_registry_is_used(self) -> None:
        """The mock registry stays a fallback, not a competing first choice."""
        gateway = ModelGateway(self.store)
        self.assertEqual(gateway.resolve("critic"), ("local-reasoning", "local-mock"))

    def test_an_explicitly_empty_registry_resolves_to_nothing(self) -> None:
        """A gateway with no models must report nothing, never a fabricated id.

        `ModelGateway` substitutes a default registry when the argument is None, so
        an explicitly empty registry is the only way to reach the empty branch --
        and that is the branch a future real-only gateway depends on.
        """
        gateway = ModelGateway(self.store, registry=ModelRegistry(models=[]))
        self.assertEqual(gateway.resolve("critic"), ("", ""))


class TaskStampingTests(_Base):
    def _manager(self, resolver=None) -> AgentTaskManager:
        return AgentTaskManager(
            self.store, ModelRegistry(), resolver=resolver
        )

    def _queued_model(self, role: AgentRole, task_type: str, resolver=None) -> str:
        task = self._manager(resolver).queue(
            self.engagement_id, role=role, task_type=task_type, task_input={}
        )
        return str(json.loads(str(task["input_json"]))["selected_model"])

    def test_a_queued_task_records_the_authoritys_choice(self) -> None:
        self.assigner.assign(
            "CRITIC", model_id="alpha/model-two",
            assigned_by="r", rationale="tuning",
        )
        self.assertEqual(
            self._queued_model(AgentRole.CRITIC, "critic", self.assigner),
            "alpha/model-two",
        )

    def test_the_recorded_output_matches_the_input_payload(self) -> None:
        """Two fields describing the same decision must not disagree."""
        task = self._manager(self.assigner).queue(
            self.engagement_id, role=AgentRole.CRITIC,
            task_type="critic", task_input={},
        )
        self.assertEqual(
            json.loads(str(task["input_json"]))["selected_model"],
            json.loads(str(task["output_json"]))["selected_model"],
        )

    def test_without_a_resolver_the_registry_choice_is_recorded(self) -> None:
        self.assertEqual(
            self._queued_model(AgentRole.CRITIC, "critic"),
            "local-reasoning",
        )

    def test_the_gateway_and_the_task_manager_agree(self) -> None:
        """The property the original defect violated."""
        self.assigner.assign(
            "CRITIC", model_id="alpha/model-two",
            assigned_by="r", rationale="tuning",
        )
        gateway = ModelGateway(self.store, resolver=self.assigner)
        gateway_choice = gateway.resolve("critic", specialist_id="CRITIC")
        task = self._manager(self.assigner).queue(
            self.engagement_id, role=AgentRole.CRITIC,
            task_type="critic", task_input={},
        )
        payload = json.loads(str(task["input_json"]))
        self.assertEqual(
            (payload["selected_model"], payload["provider"]), gateway_choice
        )
