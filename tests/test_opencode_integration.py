"""OpenCode plugin backend, session binding, model catalogue and package tests."""
from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from research_core.agent_models import ModelAssignmentRefused
from research_core.domain import ScopeRule
from research_core.opencode_bridge import OpenCodeSessionClient, OpenCodeUnavailable
from research_core.opencode_integration import (
    assign_model,
    bind_session,
    clear_model,
    list_bindings,
    model_catalogue_view,
    opencode_service_info,
    session_binding_for,
    status,
    summary,
)
from research_core.store import Store

_ROOT = Path(__file__).resolve().parent.parent
_PLUGIN_DIR = _ROOT / "opencode-plugin"


def _fake_client(
    sessions: list[dict],
    *,
    fail: bool = False,
    version: str = "2.4.4",
) -> OpenCodeSessionClient:
    def runner(arguments: list[str]) -> tuple[int, str]:
        if fail:
            return 1, ""
        if arguments == ["get", "/api/info"]:
            return 0, json.dumps({"version": version, "hostname": "host"})
        if arguments == ["get", "/api/session"]:
            return 0, json.dumps({"data": sessions})
        return 1, ""

    return OpenCodeSessionClient(runner=runner)


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "opencode",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )


class SessionClientInfoTests(unittest.TestCase):
    def test_info_returns_the_documented_service_fields(self) -> None:
        client = _fake_client([])
        info = client.info()
        self.assertEqual(info["version"], "2.4.4")
        self.assertEqual(info["hostname"], "host")

    def test_non_object_info_is_reported_unavailable(self) -> None:
        client = OpenCodeSessionClient(runner=lambda _args: (0, "[]"))
        with self.assertRaises(OpenCodeUnavailable):
            client.info()

    def test_status_reports_host_reachability_and_version(self) -> None:
        info = opencode_service_info(_fake_client([]))
        self.assertTrue(info["reachable"])
        self.assertEqual(info["version"], "2.4.4")
        unavailable = opencode_service_info(_fake_client([], fail=True))
        self.assertFalse(unavailable["reachable"])
        self.assertIn("not reachable", unavailable["error"])


class SessionBindingTests(_Base):
    def test_bind_explicit_persists_a_confirmed_binding(self) -> None:
        client = _fake_client(
            [
                {
                    "id": "ses_plugin",
                    "title": "Zetsu work",
                    "agent": "shepherd",
                    "location": {"directory": "/work/zetsu"},
                }
            ]
        )
        state = bind_session(
            self.store,
            self.engagement_id,
            session_id="ses_plugin",
            client=client,
        )
        self.assertEqual(state["state"], "CONFIRMED")
        binding = session_binding_for(self.store, "ses_plugin")
        self.assertTrue(binding["bound"])
        self.assertEqual(binding["engagement_id"], self.engagement_id)
        self.assertEqual(binding["engagement"]["engagement_id"], self.engagement_id)
        listed = list_bindings(self.store, self.engagement_id, client=client)
        self.assertEqual(listed["confirmed"], 1)

    def test_bind_refuses_unknown_session_or_engagement(self) -> None:
        with self.assertRaises(ValueError) as caught:
            bind_session(
                self.store,
                self.engagement_id,
                session_id="ses_missing",
                client=_fake_client([]),
            )
        self.assertIn("no such session", str(caught.exception))
        with self.assertRaises(KeyError):
            bind_session(
                self.store,
                "eng_missing",
                session_id="ses_x",
                client=_fake_client([]),
            )
        self.assertEqual(
            self.store.list_runtime_bindings(self.engagement_id), []
        )

    def test_bind_without_session_requires_launching_host_session(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ValueError):
                bind_session(
                    self.store,
                    self.engagement_id,
                    client=_fake_client([]),
                )
        client = _fake_client([{"id": "ses_env", "title": "env"}])
        with mock.patch.dict(os.environ, {"OPENCODE_SESSION_ID": "ses_env"}):
            state = bind_session(self.store, self.engagement_id, client=client)
        self.assertEqual(state["session_id"], "ses_env")

    def test_unbound_session_lookup_reports_absence_honestly(self) -> None:
        binding = session_binding_for(self.store, "ses_unknown")
        self.assertFalse(binding["bound"])
        self.assertIsNone(binding["engagement_id"])


class IntegrationServiceTests(_Base):
    def test_summary_exposes_research_context_without_secret_fields(self) -> None:
        finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="OpenCode finding",
            vulnerability_class="INJECTION",
            impact="Test impact.",
        )
        report = self.store.create_report(
            self.engagement_id,
            finding_id=str(finding["finding_id"]),
            title="Draft",
            body_markdown="# Draft",
        )
        document = summary(self.store, self.engagement_id)
        self.assertEqual(document["engagement"]["engagement_id"], self.engagement_id)
        self.assertEqual(document["counts"]["findings"], 1)
        self.assertEqual(document["counts"]["reports"], 1)
        self.assertEqual(document["findings"][0]["finding_id"], finding["finding_id"])
        self.assertEqual(document["reports"][0]["report_id"], report["report_id"])
        blob = json.dumps(document).lower()
        self.assertNotIn("api_key", blob)
        self.assertNotIn("authorization:", blob)

    def test_status_composes_runtime_health_and_live_gate(self) -> None:
        with mock.patch(
            "research_core.opencode_integration.opencode_service_info",
            return_value={"reachable": True, "version": "2.4.4", "hostname": "h", "error": ""},
        ), mock.patch.dict(os.environ, {}, clear=True):
            document = status(self.store, self.root)
        self.assertTrue(document["ready"])
        self.assertEqual(document["opencode"]["version"], "2.4.4")
        self.assertIn("live_transport", document["runtime"])
        self.assertTrue(document["runtime"]["live_transport"]["enabled"])
        self.assertFalse(document["runtime"]["kill_switch_active"])
        self.assertEqual(document["engagements"][0]["engagement_id"], self.engagement_id)
        self.assertIsNone(document["session"]["binding"])

    def test_status_reports_launching_session_binding_when_present(self) -> None:
        self.store.upsert_runtime_binding(
            session_id="ses_status",
            engagement_id=self.engagement_id,
            title="bound",
        )
        with mock.patch(
            "research_core.opencode_integration.opencode_service_info",
            return_value={"reachable": True, "version": "2.4.4", "hostname": "h", "error": ""},
        ), mock.patch.dict(os.environ, {"OPENCODE_SESSION_ID": "ses_status"}, clear=True):
            document = status(self.store, self.root)
        self.assertTrue(document["session"]["binding"]["bound"])
        self.assertEqual(
            document["session"]["binding"]["engagement_id"], self.engagement_id
        )


class ModelCatalogueIntegrationTests(_Base):
    def setUp(self) -> None:
        super().setUp()
        self.home = self.root / "home"
        config_dir = self.home / ".config" / "opencode"
        config_dir.mkdir(parents=True)
        config = {
            "model": "alpha/model-one",
            "providers": {
                "alpha": {
                    "name": "Alpha",
                    "env": ["QUAL_ALPHA_KEY"],
                    "models": {
                        "model-one": {"name": "Alpha One"},
                        "model-two": {"name": "Alpha Two"},
                    },
                },
                "beta": {
                    "name": "Beta",
                    "env": ["QUAL_BETA_KEY"],
                    "models": {"beta-one": {"name": "Beta One"}},
                },
            },
        }
        (config_dir / "opencode.jsonc").write_text(
            json.dumps(config), encoding="utf-8"
        )
        self.environment = mock.patch.dict(
            os.environ,
            {"HOME": str(self.home), "QUAL_ALPHA_KEY": "sk-not-a-real-secret"},
            clear=False,
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_catalogue_view_lists_models_and_never_returns_secret_values(self) -> None:
        document = model_catalogue_view(self.store)
        self.assertEqual(document["opencode_default_model"], "alpha/model-one")
        models = {item["model_key"]: item for item in document["models"]}
        self.assertTrue(models["alpha/model-one"]["available"])
        self.assertFalse(models["beta/beta-one"]["available"])
        self.assertIn("QUAL_ALPHA_KEY", models["alpha/model-one"]["credential_env"])
        self.assertNotIn("sk-not-a-real-secret", json.dumps(document))
        self.assertEqual(document["external_model_execution"], "DISABLED_BY_POLICY")
        self.assertTrue(document["specialists"])

    def test_assign_and_clear_model_validate_catalogue_and_credentials(self) -> None:
        assigned = assign_model(
            self.store,
            "CRITIC",
            model_id="alpha/model-two",
            assigned_by="researcher",
            rationale="test assignment",
        )
        self.assertEqual(assigned["effective_model"]["model_id"], "alpha/model-two")
        self.assertEqual(assigned["effective_model"]["source"], "AGENT_OVERRIDE")
        with self.assertRaises(ModelAssignmentRefused):
            assign_model(
                self.store,
                "CRITIC",
                model_id="unknown/model",
                assigned_by="researcher",
                rationale="bad",
            )
        with self.assertRaises(ModelAssignmentRefused) as caught:
            assign_model(
                self.store,
                "CRITIC",
                model_id="beta/beta-one",
                assigned_by="researcher",
                rationale="missing credential",
            )
        self.assertIn("QUAL_BETA_KEY", str(caught.exception))
        cleared = clear_model(
            self.store,
            "CRITIC",
            cleared_by="researcher",
            rationale="reset",
        )
        self.assertTrue(cleared["cleared"])
        self.assertNotEqual(
            cleared["effective_model"]["source"], "AGENT_OVERRIDE"
        )


class OpenCodeCliTests(_Base):
    def setUp(self) -> None:
        super().setUp()
        self.home = self.root / "home"
        config_dir = self.home / ".config" / "opencode"
        config_dir.mkdir(parents=True)
        (config_dir / "opencode.jsonc").write_text(
            json.dumps(
                {
                    "model": "alpha/model-one",
                    "providers": {
                        "alpha": {
                            "name": "Alpha",
                            "env": ["QUAL_ALPHA_KEY"],
                            "models": {"model-one": {"name": "Alpha One"}},
                        }
                    },
                }
            ),
            encoding="utf-8",
        )
        env = mock.patch.dict(
            os.environ,
            {"HOME": str(self.home), "QUAL_ALPHA_KEY": "present"},
            clear=False,
        )
        env.start()
        self.addCleanup(env.stop)

    def _run(self, argv: list[str]) -> tuple[int, dict | list, str]:
        from research_core.cli import main

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(argv + ["--data-dir", str(self.root)])
        return code, json.loads(stdout.getvalue()), stderr.getvalue()

    def test_cli_status_summary_and_models(self) -> None:
        with mock.patch(
            "research_core.opencode_integration.opencode_service_info",
            return_value={"reachable": True, "version": "2.4.4", "hostname": "h", "error": ""},
        ):
            code, payload, _ = self._run(["opencode", "status"])
        self.assertEqual(code, 0)
        self.assertEqual(payload["opencode"]["version"], "2.4.4")
        code, payload, _ = self._run(["opencode", "summary", self.engagement_id])
        self.assertEqual(code, 0)
        self.assertEqual(payload["engagement"]["engagement_id"], self.engagement_id)
        code, payload, _ = self._run(["opencode", "models"])
        self.assertEqual(code, 0)
        self.assertEqual(payload["opencode_default_model"], "alpha/model-one")

    def test_cli_assign_and_clear_model(self) -> None:
        code, payload, _ = self._run(
            [
                "opencode",
                "assign-model",
                "CRITIC",
                "--model",
                "alpha/model-one",
                "--by",
                "researcher",
                "--rationale",
                "cli test",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(
            payload["effective_model"]["model_id"], "alpha/model-one"
        )
        code, payload, _ = self._run(
            [
                "opencode",
                "clear-model",
                "CRITIC",
                "--by",
                "researcher",
                "--rationale",
                "cli reset",
            ]
        )
        self.assertEqual(code, 0)
        self.assertTrue(payload["cleared"])

    def test_cli_bind_requires_host_confirmation_and_then_reports_binding(self) -> None:
        with mock.patch(
            "research_core.opencode_integration._client",
            return_value=_fake_client([]),
        ):
            code, payload, stderr = self._run(
                ["opencode", "bind", self.engagement_id, "--session-id", "ses_missing"]
            )
        self.assertNotEqual(code, 0)
        self.assertIn("no such session", stderr)
        self.assertIn("error", payload)
        client = _fake_client([{"id": "ses_host", "title": "host session"}])
        with mock.patch(
            "research_core.opencode_integration._client", return_value=client
        ):
            code, payload, _ = self._run(
                ["opencode", "bind", self.engagement_id, "--session-id", "ses_host"]
            )
        self.assertEqual(code, 0)
        self.assertEqual(payload["session_id"], "ses_host")
        code, binding, _ = self._run(["opencode", "session", "ses_host"])
        self.assertEqual(code, 0)
        self.assertTrue(binding["bound"])
        with mock.patch(
            "research_core.opencode_integration._client", return_value=client
        ):
            code, listed, _ = self._run(["opencode", "bindings", self.engagement_id])
        self.assertEqual(code, 0)
        self.assertEqual(listed["engagement_id"], self.engagement_id)


class PluginPackageTests(unittest.TestCase):
    def test_package_manifest_and_entrypoint_are_self_contained(self) -> None:
        manifest = json.loads((_PLUGIN_DIR / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["name"], "zetsu-opencode-plugin")
        self.assertEqual(manifest["type"], "module")
        self.assertEqual(manifest["exports"]["."], "./src/index.js")
        self.assertNotIn("dependencies", manifest)
        self.assertTrue((_PLUGIN_DIR / "src" / "index.js").is_file())
        self.assertTrue((_PLUGIN_DIR / "src" / "runtime.js").is_file())
        self.assertTrue((_PLUGIN_DIR / "README.md").is_file())

    def test_plugin_is_a_governed_control_surface_with_no_hardcoded_paths(self) -> None:
        index = (_PLUGIN_DIR / "src" / "index.js").read_text(encoding="utf-8")
        runtime = (_PLUGIN_DIR / "src" / "runtime.js").read_text(encoding="utf-8")
        both = index + "\n" + runtime
        self.assertIn('id: "zetsu"', index)
        self.assertIn("ctx.command.transform", index)
        self.assertIn("ctx.tool.transform", index)
        self.assertIn("shell: false", runtime)
        self.assertNotRegex(both, r"/home/[^/]+/")
        self.assertNotIn("shell: true", both)
        self.assertNotIn("execSync", both)
        for forbidden in ("node:http", "node:https", "fetch(", "curl "):
            self.assertNotIn(forbidden, both)
        for command in (
            "zetsu-status",
            "zetsu-bind",
            "zetsu-decide-approval",
            "zetsu-live-request",
            "zetsu-report-export",
        ):
            self.assertIn(command, index)
        self.assertIn("requireBinding", index)
        self.assertIn("live", index)

    def test_plugin_javascript_parses(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        for path in (_PLUGIN_DIR / "src" / "index.js", _PLUGIN_DIR / "src" / "runtime.js"):
            completed = subprocess.run(
                [node, "--check", str(path)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(
                completed.returncode, 0, f"{path.name}: {completed.stderr}"
            )


if __name__ == "__main__":
    unittest.main()
