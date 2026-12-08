"""The model catalogue is discovered, layered, and never holds a secret.

Three properties matter, and each has a failure mode worth naming:

1. **Discovery is generic.** A host's provider configuration is read through a
   loader the caller supplies, so the current development machine is not baked in.
2. **OpenCode is a source, not the only source.** Researcher-registered providers
   layer on top rather than replacing it.
3. **A credential is a variable *name*, never a value.** A catalogue that stored a
   key would leak it into the database, the dashboard and every backup.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.agent_models import AgentModelAssigner, ModelAssignmentRefused
from research_core.model_catalogue import (
    CatalogueRefused,
    ModelCatalogue,
    _strip_jsonc,
)
from research_core.store import Store

# A host configuration in the OpenCode shape, supplied as data so no test reads
# the development machine's real config.
_HOST_CONFIG = {
    "model": "alpha/model-one",
    "providers": {
        "alpha": {
            "name": "Alpha",
            "env": ["ALPHA_API_KEY"],
            "settings": {"baseURL": "https://alpha.example/v1"},
            "models": {
                "model-one": {
                    "name": "Alpha One",
                    "capabilities": {"tools": True, "reasoning": {"supported": True}},
                    "cost": {"input": 1.5, "output": 2.0},
                    "limit": {"context": 128000},
                },
                "model-two": {"name": "Alpha Two", "capabilities": {"tools": False}},
            },
        },
        "beta": {
            "name": "Beta",
            "env": ["BETA_API_KEY"],
            "models": {"beta-model": {"name": "Beta Model"}},
        },
    },
}


class DiscoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "catalogue",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.catalogue = ModelCatalogue(
            self.store, config_loader=lambda: _HOST_CONFIG
        )

    def test_providers_are_read_from_the_supplied_host_configuration(self) -> None:
        ids = [p.provider_id for p in self.catalogue.providers()]
        self.assertEqual(ids, ["alpha", "beta"])

    def test_model_capabilities_are_carried_through(self) -> None:
        one = self.catalogue.find("alpha/model-one")
        self.assertIsNotNone(one)
        self.assertTrue(one.tools)
        self.assertTrue(one.reasoning)
        self.assertEqual(one.context_limit, 128000)
        self.assertEqual(one.cost_input, 1.5)

    def test_a_model_without_declared_capabilities_is_not_assumed_capable(self) -> None:
        """A missing capability block means unknown, and defaults are conservative."""
        two = self.catalogue.find("alpha/model-two")
        self.assertFalse(two.reasoning)

    def test_an_empty_configuration_yields_no_models_rather_than_failing(self) -> None:
        empty = ModelCatalogue(self.store, config_loader=lambda: {})
        self.assertEqual(empty.providers(), [])

    def test_jsonc_comments_and_trailing_commas_are_tolerated(self) -> None:
        text = '{\n  // a comment\n  "a": "https://x/y",  \n  "b": [1,2,],\n}'
        import json

        self.assertEqual(json.loads(_strip_jsonc(text)), {"a": "https://x/y", "b": [1, 2]})

    def test_a_url_containing_slashes_is_not_treated_as_a_comment(self) -> None:
        text = '{"u":"https://example/a//b"}'
        import json

        self.assertEqual(json.loads(_strip_jsonc(text))["u"], "https://example/a//b")

    def test_a_block_comment_marker_inside_a_string_is_preserved(self) -> None:
        import json

        text = '{"u": "https://x/a/*/b"}'
        self.assertEqual(json.loads(_strip_jsonc(text))["u"], "https://x/a/*/b")

    def test_a_protocol_relative_url_is_preserved(self) -> None:
        import json

        text = '{"u": "//cdn.example/x"}'
        self.assertEqual(json.loads(_strip_jsonc(text))["u"], "//cdn.example/x")

    def test_a_comment_marker_inside_a_key_is_preserved(self) -> None:
        import json

        text = '{"//key": 1}'
        self.assertEqual(json.loads(_strip_jsonc(text))["//key"], 1)

    def test_an_escaped_quote_does_not_end_the_string_scan(self) -> None:
        """A naive scanner desynchronises here and eats the following comment."""
        import json

        text = '{"a": "he said \\"//not a comment\\"", } // trailing'
        self.assertEqual(
            json.loads(_strip_jsonc(text))["a"], 'he said "//not a comment"'
        )

    def test_an_unterminated_string_does_not_raise(self) -> None:
        """A corrupt config must degrade to empty, not crash the dashboard."""
        _strip_jsonc('{"a": "unterminated')


class CredentialHygieneTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.store.create_engagement(
            "creds",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.catalogue = ModelCatalogue(
            self.store, config_loader=lambda: _HOST_CONFIG
        )

    def test_only_variable_names_are_reported(self) -> None:
        model = self.catalogue.find("alpha/model-one")
        self.assertEqual(model.credential_env, ("ALPHA_API_KEY",))

    def test_no_secret_value_appears_in_the_serialised_model(self) -> None:
        import json
        import os

        os.environ["ALPHA_API_KEY"] = "sk-super-secret-value"
        self.addCleanup(os.environ.pop, "ALPHA_API_KEY", None)
        payload = json.dumps(
            ModelCatalogue(self.store, config_loader=lambda: _HOST_CONFIG)
            .find("alpha/model-one")
            .to_dict()
        )
        self.assertNotIn("sk-super-secret-value", payload)
        self.assertIn("ALPHA_API_KEY", payload)

    def test_credential_presence_reflects_the_environment(self) -> None:
        import os

        before = self.catalogue.find("alpha/model-one").credential_present
        os.environ["ALPHA_API_KEY"] = "x"
        self.addCleanup(os.environ.pop, "ALPHA_API_KEY", None)
        after = ModelCatalogue(
            self.store, config_loader=lambda: _HOST_CONFIG
        ).find("alpha/model-one").credential_present
        self.assertFalse(before)
        self.assertTrue(after)


class ResearcherProviderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.store.create_engagement(
            "researcher",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.catalogue = ModelCatalogue(
            self.store, config_loader=lambda: _HOST_CONFIG
        )

    def _register(self, **overrides):
        arguments = dict(
            provider_id="mine",
            name="My Provider",
            base_url="https://mine.example/v1",
            credential_env="MY_API_KEY",
            model_ids=["m1", "m2"],
            registered_by="researcher-1",
            rationale="personal provider",
        )
        arguments.update(overrides)
        return self.catalogue.register_provider(**arguments)

    def test_a_researcher_provider_layers_on_top_of_the_host_catalogue(self) -> None:
        self._register()
        ids = [p.provider_id for p in self.catalogue.providers()]
        self.assertIn("alpha", ids)
        self.assertIn("mine", ids)

    def test_a_secret_pasted_as_credential_env_is_refused(self) -> None:
        """A key value in this field would be stored, displayed and backed up."""
        with self.assertRaises(CatalogueRefused) as caught:
            self._register(credential_env="sk-live-abcdef123456")
        self.assertIn("NAME", str(caught.exception))

    def test_a_duplicate_provider_id_is_refused(self) -> None:
        self._register()
        with self.assertRaises(CatalogueRefused):
            self._register()

    def test_a_provider_without_models_is_refused(self) -> None:
        with self.assertRaises(CatalogueRefused):
            self._register(model_ids=[])

    def test_removal_returns_the_catalogue_to_the_host_only(self) -> None:
        self._register()
        self.assertTrue(
            self.catalogue.remove_provider(
                "mine", actor="researcher-1", rationale="done"
            )
        )
        self.assertEqual(
            [p.provider_id for p in self.catalogue.providers()], ["alpha", "beta"]
        )


class RationaleRedactionTests(unittest.TestCase):
    """A researcher may paste a key into "why". It must not reach storage.

    The rationale is free text and is displayed in the assignment history. Redacting
    only at render time would leave the value in the database, in every backup, and
    in any later export, so the write boundary is redacted too.
    """

    _SECRETS = (
        "sk-ant-SUPERSECRET-abcdef1234567890",
        "sk-proj-abc123def456ghi789",
        "ghp_abcdefghij1234567890",
        "xoxb-1234567890-abcdefghij",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop",
        "-----BEGIN RSA PRIVATE KEY-----",
    )

    def setUp(self) -> None:
        import os

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "redact",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        os.environ["ALPHA_API_KEY"] = "x"
        self.addCleanup(os.environ.pop, "ALPHA_API_KEY", None)
        self.assigner = AgentModelAssigner(
            self.store,
            catalogue=ModelCatalogue(self.store, config_loader=lambda: _HOST_CONFIG),
        )

    def test_every_recognised_secret_is_redacted_by_the_shared_helper(self) -> None:
        from research_core.provider_readiness import redact_secrets

        for secret in self._SECRETS:
            self.assertEqual(redact_secrets(secret), "[REDACTED_SECRET]", secret)

    def test_several_distinct_secrets_are_all_redacted(self) -> None:
        """Stopping at the first matching pattern left the others in place."""
        from research_core.provider_readiness import redact_secrets

        text = (
            "a sk-ant-abcdefghij1234567890 and ghp_abcdefghij1234567890 "
            "and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop"
        )
        redacted = redact_secrets(text)
        self.assertNotIn("sk-ant", redacted)
        self.assertNotIn("ghp_", redacted)
        self.assertNotIn("eyJ", redacted)
        self.assertEqual(redacted.count("[REDACTED_SECRET]"), 3)

    def test_an_ordinary_rationale_is_left_intact(self) -> None:
        from research_core.provider_readiness import redact_secrets

        for text in ("cheaper for the critic", "needs reasoning", "no change"):
            self.assertEqual(redact_secrets(text), text)

    def test_a_secret_in_the_rationale_never_reaches_the_database(self) -> None:
        import json
        import sqlite3

        self.assigner.assign(
            "CRITIC",
            model_id="alpha/model-two",
            assigned_by="researcher-1",
            rationale="my key is sk-ant-SUPERSECRET-abcdef1234567890",
        )
        connection = sqlite3.connect(self.root / "state.sqlite3")
        connection.row_factory = sqlite3.Row
        self.addCleanup(connection.close)
        rows = [dict(row) for row in connection.execute(
            "SELECT * FROM agent_model_assignments"
        )] + [dict(row) for row in connection.execute(
            "SELECT * FROM agent_model_assignment_history"
        )]
        self.assertTrue(rows)
        for row in rows:
            self.assertNotIn("SUPERSECRET", json.dumps(row))

    def test_a_secret_in_a_clear_rationale_is_also_redacted(self) -> None:
        self.assigner.assign(
            "CRITIC", model_id="alpha/model-two", assigned_by="r", rationale="x"
        )
        self.assigner.clear(
            "CRITIC", cleared_by="r",
            rationale="reverting, token ghp_abcdefghij1234567890",
        )
        history = self.assigner.history("CRITIC")
        self.assertTrue(any("REDACTED" in row["rationale"] for row in history))
        self.assertFalse(any("ghp_" in row["rationale"] for row in history))


class PerAgentAssignmentTests(unittest.TestCase):
    def setUp(self) -> None:
        import os

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.store.create_engagement(
            "assign",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        os.environ["ALPHA_API_KEY"] = "x"
        self.addCleanup(os.environ.pop, "ALPHA_API_KEY", None)
        self.assigner = AgentModelAssigner(
            self.store,
            catalogue=ModelCatalogue(self.store, config_loader=lambda: _HOST_CONFIG),
        )

    def test_the_default_is_the_hosts_configured_model(self) -> None:
        effective = self.assigner.effective("CRITIC", task_type="critic")
        self.assertEqual(effective.model_id, "alpha/model-one")
        self.assertEqual(effective.source, "OPENCODE_DEFAULT")

    def test_an_assignment_overrides_one_agent_and_no_other(self) -> None:
        self.assigner.assign(
            "CRITIC",
            model_id="alpha/model-two",
            assigned_by="researcher-1",
            rationale="cheaper",
        )
        critic = self.assigner.effective("CRITIC", task_type="critic")
        recon = self.assigner.effective("RECON", task_type="recon")
        self.assertEqual(critic.model_id, "alpha/model-two")
        self.assertEqual(critic.source, "AGENT_OVERRIDE")
        self.assertEqual(recon.source, "OPENCODE_DEFAULT")

    def test_an_unknown_model_is_refused_rather_than_stored(self) -> None:
        with self.assertRaises(ModelAssignmentRefused):
            self.assigner.assign(
                "CRITIC", model_id="nope/nothing",
                assigned_by="r", rationale="typo",
            )
        self.assertIsNone(self.assigner.get("CRITIC"))

    def test_a_model_whose_credential_is_absent_is_refused(self) -> None:
        with self.assertRaises(ModelAssignmentRefused) as caught:
            self.assigner.assign(
                "CRITIC", model_id="beta/beta-model",
                assigned_by="r", rationale="x",
            )
        self.assertIn("BETA_API_KEY", str(caught.exception))

    def test_history_records_the_change(self) -> None:
        self.assigner.assign(
            "CRITIC", model_id="alpha/model-two",
            assigned_by="researcher-1", rationale="tuning",
        )
        history = self.assigner.history("CRITIC")
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["to_model"], "alpha/model-two")

    def test_clearing_restores_the_default(self) -> None:
        self.assigner.assign(
            "CRITIC", model_id="alpha/model-two",
            assigned_by="r", rationale="x",
        )
        self.assertTrue(
            self.assigner.clear("CRITIC", cleared_by="r", rationale="revert")
        )
        self.assertEqual(
            self.assigner.effective("CRITIC", task_type="critic").source,
            "OPENCODE_DEFAULT",
        )
