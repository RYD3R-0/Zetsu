"""Regression tests for ISSUE-0001 (health consistency) and ISSUE-0002
(model catalogue completeness / pagination / valid untruncated output).
"""
from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from research_core.domain import ScopeRule
from research_core.health import (
    SystemHealthService,
    authoritative_health_summary,
)
from research_core.opencode_integration import (
    MODEL_CATALOGUE_CONTRACT,
    MODEL_PAGE_DEFAULT_LIMIT,
    MODEL_PAGE_MAX_LIMIT,
    ModelCatalogueQueryError,
    assign_model,
    model_catalogue_view,
    status,
)
from research_core.platform_health import platform_health_report
from research_core.store import Store


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "stabilization",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self._host = mock.patch(
            "research_core.opencode_integration.opencode_service_info",
            return_value={
                "reachable": True,
                "version": "2.4.4",
                "hostname": "h",
                "error": "",
            },
        )
        self._host.start()
        self.addCleanup(self._host.stop)

    def _cli_health(self) -> dict:
        from research_core.cli import main

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(["health", "--data-dir", str(self.root)])
        self.assertEqual(code, 0)
        return json.loads(stdout.getvalue())

    def _run_cli(self, argv: list[str]) -> tuple[int, dict, str]:
        from research_core.cli import main

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(argv + ["--data-dir", str(self.root)])
        return code, json.loads(stdout.getvalue()), stderr.getvalue()


class HealthConsistencyTests(_Base):
    def test_fresh_runtime_plugin_and_cli_health_are_consistent_pass(self) -> None:
        plugin_status = status(self.store, self.root)
        local_health = plugin_status["runtime"]["local_health"]
        cli_health = self._cli_health()
        self.assertEqual(cli_health["status"], "PASS")
        self.assertEqual(local_health["status"], "PASS")
        self.assertEqual(local_health, cli_health)
        self.assertEqual(
            plugin_status["health_contract"], "zetsu.local-health.v1"
        )
        self.assertTrue(
            local_health["checks"]["mock_only"]["status"] == "PASS",
            local_health["checks"]["mock_only"],
        )
        self.assertEqual(local_health["non_pass"], {})
        platform = local_health["platform"]
        self.assertEqual(platform["core_failures"], [])
        self.assertIn("external_model_providers", platform["disabled_or_external"])
        self.assertIn("external_mcp_tools", platform["disabled_or_external"])
        self.assertIn(
            platform["overall"],
            {"READY_WITH_OPTIONAL_GAPS", "READY_WITH_DISABLED_EXTERNAL_FEATURES"},
        )
        self.assertFalse(platform["network_request_sent"])
        self.assertTrue(plugin_status["ready"])

    def test_optional_disabled_external_features_do_not_create_core_warning(self) -> None:
        report = platform_health_report(
            self.store, self.root, discover_host_browser=False
        )
        checks = {item["name"]: item for item in report["checks"]}
        self.assertEqual(
            checks["external_model_providers"]["status"], "DISABLED_BY_POLICY"
        )
        self.assertFalse(checks["external_model_providers"]["available"])
        self.assertEqual(checks["external_mcp_tools"]["status"], "DISABLED_BY_POLICY")
        self.assertEqual(report["core_failures"], [])
        # A missing optional browser integration is reported honestly as an
        # optional gap, not converted into a core runtime failure.
        self.assertEqual(checks["browser_mcp"]["status"], "MISSING")
        self.assertFalse(checks["browser_mcp"]["available"])
        self.assertIn("Playwright", checks["browser_mcp"]["guidance"])
        self.assertEqual(report["overall"], "READY_WITH_OPTIONAL_GAPS")
        local_health = status(self.store, self.root)["runtime"]["local_health"]
        self.assertEqual(local_health["status"], "PASS")
        self.assertEqual(local_health["platform"]["core_failures"], [])
        self.assertIn(
            "external_model_providers",
            local_health["platform"]["disabled_or_external"],
        )
        self.assertIn(
            "external_mcp_tools",
            local_health["platform"]["disabled_or_external"],
        )
        self.assertIn(
            local_health["platform"]["overall"],
            {"READY_WITH_OPTIONAL_GAPS", "READY_WITH_DISABLED_EXTERNAL_FEATURES"},
        )

    def test_genuine_core_subsystem_failure_remains_visible(self) -> None:
        class _BrokenStore:
            database_path = str(self.root / "state.sqlite3")

            def _connect(self):
                raise sqlite3.OperationalError("forced database outage")

        root = self.root / "broken"
        root.mkdir(mode=0o700)
        (root / "evidence").mkdir(mode=0o700)
        summary = SystemHealthService(
            _BrokenStore(), root, system={"adapters": None}
        ).summary()
        self.assertEqual(summary["status"], "FAIL")
        self.assertEqual(summary["checks"]["database"]["status"], "FAIL")
        self.assertIn("reason", summary["checks"]["database"])
        self.assertIn("database connectivity", summary["checks"]["database"]["reason"])
        self.assertIn("schema", summary["non_pass"])
        # The plugin status bridge surfaces an authoritative FAIL and drops ready.
        with mock.patch(
            "research_core.health.authoritative_health_summary",
            return_value=summary,
        ):
            plugin_status = status(self.store, self.root)
        self.assertEqual(plugin_status["runtime"]["local_health"]["status"], "FAIL")
        self.assertFalse(plugin_status["ready"])
        self.assertIn("database", plugin_status["runtime"]["local_health"]["non_pass"])

    def test_ready_with_disabled_external_features_is_not_a_core_failure(self) -> None:
        fake_report = {
            "overall": "READY_WITH_DISABLED_EXTERNAL_FEATURES",
            "core_failures": [],
            "missing_optional": [],
            "disabled_or_external": [
                "external_model_providers",
                "external_mcp_tools",
            ],
            "network_request_sent": False,
        }
        with mock.patch(
            "research_core.platform_health.platform_health_report",
            return_value=fake_report,
        ):
            summary = authoritative_health_summary(self.store, self.root)
        self.assertEqual(summary["status"], "PASS")
        self.assertEqual(
            summary["platform"]["overall"], "READY_WITH_DISABLED_EXTERNAL_FEATURES"
        )
        self.assertEqual(
            summary["platform"]["disabled_or_external"],
            ["external_model_providers", "external_mcp_tools"],
        )
        self.assertEqual(summary["platform"]["core_failures"], [])
        # A real core platform failure is surfaced as FAIL, not downgraded.
        failed_report = dict(fake_report)
        failed_report.update(
            {"overall": "NOT_READY", "core_failures": ["cryptography"]}
        )
        with mock.patch(
            "research_core.platform_health.platform_health_report",
            return_value=failed_report,
        ):
            failed = authoritative_health_summary(self.store, self.root)
        self.assertEqual(failed["status"], "FAIL")
        self.assertEqual(failed["platform"]["core_failures"], ["cryptography"])

    def test_degraded_state_and_reason_are_preserved(self) -> None:
        root = self.root / "no-evidence-dir"
        root.mkdir(mode=0o700)
        # Build a real adapter registry through the shared authoritative path;
        # use a fresh store and remove the evidence directory after composition.
        store = Store(root / "state.sqlite3")
        summary = authoritative_health_summary(store, root)
        for check_name, check in summary["checks"].items():
            if check.get("status") != "PASS":
                self.assertIn("reason", summary["non_pass"][check_name])
                self.assertTrue(summary["non_pass"][check_name]["reason"].strip())
        # A missing optional dependency is identified as an optional gap.
        report = platform_health_report(store, root, discover_host_browser=False)
        checks = {item["name"]: item for item in report["checks"]}
        self.assertEqual(checks["browser_mcp"]["status"], "MISSING")
        self.assertIn("browser_mcp", report["missing_optional"])
        self.assertEqual(report["core_failures"], [])

    def test_cli_opencode_status_and_health_agree(self) -> None:
        code, opencode_status, _ = self._run_cli(["opencode", "status"])
        self.assertEqual(code, 0)
        code, health, _ = self._run_cli(["health"])
        self.assertEqual(code, 0)
        self.assertEqual(
            opencode_status["runtime"]["local_health"], health
        )
        self.assertEqual(opencode_status["runtime"]["local_health"]["status"], "PASS")
        self.assertTrue(opencode_status["ready"])


class LargeModelCatalogueTests(_Base):
    PROVIDER_COUNT = 5
    MODEL_COUNT = 238

    def setUp(self) -> None:
        super().setUp()
        self.home = self.root / "home"
        config_dir = self.home / ".config" / "opencode"
        config_dir.mkdir(parents=True)
        providers = {}
        expected: list[tuple[str, str, str, bool, str]] = []
        long_suffix = " — clé-Δ-模型 <>& \"quoted\" / long metadata " + ("x" * 620)
        remaining = self.MODEL_COUNT
        for provider_index in range(self.PROVIDER_COUNT):
            provider_id = f"provider-{provider_index + 1}-{'present' if provider_index == 0 else 'missing'}"
            env_name = f"QUAL_PROVIDER_{provider_index + 1}_KEY"
            count = min(50, remaining) if provider_index < self.PROVIDER_COUNT - 1 else remaining
            remaining -= count
            models: dict[str, dict] = {}
            for model_index in range(count):
                model_id = f"model-{model_index:03d}-µ-special"
                long_name = (
                    f"Provider {provider_index + 1} Model {model_index:03d} "
                    f"Unicode-日本語-émoji-⚡"
                    + (long_suffix if model_index % 10 == 0 else "")
                )
                spec: dict[str, object] = {
                    "name": long_name,
                    "capabilities": {
                        "tools": model_index % 2 == 0,
                        "reasoning": {"supported": model_index % 3 == 0},
                        "input": ["text", "image"] if model_index % 4 == 0 else ["text"],
                        "output": ["text"],
                    },
                    "cost": {
                        "input": float(model_index) / 100.0,
                        "output": float(model_index) / 50.0,
                    },
                    "limit": {"context": 8000 + model_index * 1000},
                }
                models[model_id] = spec
                expected.append(
                    (
                        provider_id,
                        model_id,
                        f"{provider_id}/{model_id}",
                        provider_index == 0,
                        long_name,
                    )
                )
            providers[provider_id] = {
                "name": f"Qualification Provider {provider_index + 1} Δ 模型",
                "env": [env_name],
                "settings": {"baseURL": f"http://127.0.0.1:9/v1/{provider_index}"},
                "models": models,
            }
        self.expected = expected
        (config_dir / "opencode.jsonc").write_text(
            json.dumps(
                {
                    "model": "provider-1-present/model-000-µ-special",
                    "providers": providers,
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self.env = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.home),
                "QUAL_PROVIDER_1_KEY": "sk-super-secret-do-not-leak",
            },
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)

    def _all_pages(self, *, limit: int, provider: str | None = None, search: str | None = None):
        pages = []
        cursor = None
        seen: list[str] = []
        while True:
            page = model_catalogue_view(
                self.store,
                cursor=cursor,
                limit=limit,
                provider=provider,
                search=search,
            )
            pages.append(page)
            keys = [item["model_key"] for item in page["models"]]
            self.assertEqual(len(keys), page["returned"])
            self.assertEqual(page["contract"], MODEL_CATALOGUE_CONTRACT)
            self.assertLessEqual(page["returned"], limit)
            seen.extend(keys)
            next_cursor = page["page"]["next_cursor"]
            self.assertEqual(page["page"]["has_more"], next_cursor is not None)
            if next_cursor is None:
                break
            self.assertNotEqual(next_cursor, cursor)
            self.assertLessEqual(len(pages), self.MODEL_COUNT + 2)
            cursor = next_cursor
        return pages, seen

    def test_default_page_contract_contains_all_required_metadata(self) -> None:
        page = model_catalogue_view(self.store)
        self.assertEqual(page["schema_version"], "1.0")
        self.assertEqual(page["contract"], MODEL_CATALOGUE_CONTRACT)
        self.assertEqual(page["model_count"], self.MODEL_COUNT)
        self.assertEqual(page["provider_count"], self.PROVIDER_COUNT)
        self.assertEqual(page["total"], self.MODEL_COUNT)
        self.assertEqual(page["returned"], MODEL_PAGE_DEFAULT_LIMIT)
        self.assertEqual(page["page"]["limit"], MODEL_PAGE_DEFAULT_LIMIT)
        self.assertIsNone(page["page"]["cursor"])
        self.assertTrue(page["page"]["has_more"])
        self.assertEqual(page["external_model_execution"], "DISABLED_BY_POLICY")
        self.assertIn("does not enable external model-provider execution", page["note"])
        self.assertEqual(
            page["opencode_default_model"],
            "provider-1-present/model-000-µ-special",
        )
        self.assertEqual(len(page["providers"]), self.PROVIDER_COUNT)
        provider_map = {item["provider_id"]: item for item in page["providers"]}
        self.assertEqual(provider_map["provider-1-present"]["availability"], "AVAILABLE")
        self.assertTrue(provider_map["provider-1-present"]["credential_present"])
        missing = provider_map["provider-2-missing"]
        self.assertEqual(missing["availability"], "MISSING_CREDENTIAL")
        self.assertFalse(missing["credential_present"])
        self.assertIn("QUAL_PROVIDER_2_KEY", missing["unavailable_reason"])
        first = page["models"][0]
        for key in (
            "model_key",
            "provider_id",
            "model_id",
            "display_name",
            "tools",
            "reasoning",
            "input_modalities",
            "output_modalities",
            "context_limit",
            "cost_input",
            "cost_output",
            "available",
            "available_for_assignment",
            "catalogue_present",
            "execution_enabled",
            "credential_env",
            "credential_present",
            "availability_reason",
        ):
            self.assertIn(key, first)
        self.assertFalse(first["execution_enabled"])
        self.assertEqual(first["availability_reason"], "AVAILABLE")
        self.assertTrue(first["available_for_assignment"])
        self.assertIn("specialists", page)
        self.assertEqual(len(page["specialists"]), 12)
        self.assertNotIn("sk-super-secret-do-not-leak", json.dumps(page))

    def test_full_enumeration_with_cursors_has_no_duplicates_or_omissions(self) -> None:
        pages, seen = self._all_pages(limit=37)
        expected_keys = [item[2] for item in sorted(self.expected)]
        self.assertEqual(len(seen), self.MODEL_COUNT)
        self.assertEqual(len(set(seen)), self.MODEL_COUNT)
        self.assertEqual(seen, expected_keys)
        self.assertGreaterEqual(len(pages), 7)
        # First, middle and final page boundaries.
        self.assertEqual(pages[0]["page"]["offset"], 0)
        self.assertIsNone(pages[0]["page"]["cursor"])
        middle = pages[len(pages) // 2]
        self.assertGreater(middle["page"]["offset"], 0)
        self.assertIsNotNone(middle["page"]["cursor"])
        self.assertTrue(middle["page"]["has_more"])
        final = pages[-1]
        self.assertFalse(final["page"]["has_more"])
        self.assertIsNone(final["page"]["next_cursor"])
        self.assertLess(final["returned"], 37)
        self.assertEqual(final["page"]["offset"] + final["returned"], self.MODEL_COUNT)
        for page in pages:
            self.assertEqual(json.loads(json.dumps(page))["total"], self.MODEL_COUNT)

    def test_large_output_exceeding_previous_14000_boundary_is_valid_json(self) -> None:
        page = model_catalogue_view(self.store, limit=100)
        serialized = json.dumps(page, indent=2, ensure_ascii=False)
        compact = json.dumps(page, ensure_ascii=False)
        self.assertGreater(len(serialized), 14000)
        self.assertGreater(len(compact), 14000)
        self.assertNotIn("truncated", serialized.lower())
        parsed = json.loads(compact)
        self.assertEqual(parsed["returned"], 100)
        self.assertEqual(len(parsed["models"]), 100)
        long_names = [
            item["display_name"]
            for item in parsed["models"]
            if "long metadata" in item["display_name"]
        ]
        self.assertTrue(long_names)
        self.assertTrue(long_names[0].startswith("Provider 1 Model 000 "))
        self.assertIn("日本語", long_names[0])

    def test_filtering_search_unicode_and_provider_filter(self) -> None:
        provider = "provider-2-missing"
        page = model_catalogue_view(self.store, limit=100, provider=provider)
        self.assertEqual(page["total"], 50)
        self.assertGreater(page["returned"], 0)
        self.assertTrue(all(item["provider_id"] == provider for item in page["models"]))
        self.assertTrue(
            all(
                item["availability_reason"].startswith("MISSING_CREDENTIAL:")
                for item in page["models"]
            )
        )
        pages, seen = self._all_pages(limit=13, search="日本語")
        self.assertEqual(len(seen), self.MODEL_COUNT)
        self.assertEqual(len(pages[-1]["models"]), pages[-1]["returned"])
        unicode_search = model_catalogue_view(
            self.store, limit=100, search="⚡"
        )
        self.assertEqual(unicode_search["total"], self.MODEL_COUNT)
        special_search = model_catalogue_view(
            self.store, limit=5, search='<>& "quoted"'
        )
        self.assertGreaterEqual(special_search["total"], 20)
        self.assertTrue(
            all(
                '<>& "quoted"' in item["display_name"]
                for item in special_search["models"]
            )
        )
        with self.assertRaises(ModelCatalogueQueryError):
            model_catalogue_view(self.store, provider="does-not-exist")
        with self.assertRaises(ModelCatalogueQueryError):
            model_catalogue_view(self.store, search="x" * 201)

    def test_detail_lookup_includes_capabilities_assignment_and_reason(self) -> None:
        assigned = assign_model(
            self.store,
            "CRITIC",
            model_id="provider-1-present/model-000-µ-special",
            assigned_by="researcher",
            rationale="detail lookup regression",
        )
        self.assertEqual(
            assigned["effective_model"]["model_id"],
            "provider-1-present/model-000-µ-special",
        )
        detail = model_catalogue_view(
            self.store, detail_model="provider-1-present/model-000-µ-special"
        )
        self.assertEqual(detail["contract"], MODEL_CATALOGUE_CONTRACT)
        item = detail["detail"]
        self.assertEqual(item["model_key"], "provider-1-present/model-000-µ-special")
        self.assertTrue(item["tools"])
        self.assertTrue(item["available"])
        self.assertTrue(item["available_for_assignment"])
        self.assertEqual(item["availability_reason"], "AVAILABLE")
        self.assertEqual(item["provider"]["provider_id"], "provider-1-present")
        self.assertTrue(item["provider"]["credential_present"])
        self.assertTrue(item["assignments"])
        self.assertEqual(
            item["assignments"][0]["specialist_id"], "CRITIC"
        )
        self.assertTrue(item["effective_specialists"])
        unavailable = model_catalogue_view(
            self.store, detail_model="provider-2-missing/model-000-µ-special"
        )["detail"]
        self.assertFalse(unavailable["available"])
        self.assertFalse(unavailable["available_for_assignment"])
        self.assertIn("QUAL_PROVIDER_2_KEY", unavailable["availability_reason"])
        self.assertNotIn("sk-super-secret-do-not-leak", json.dumps(detail))
        with self.assertRaises(ModelCatalogueQueryError):
            model_catalogue_view(self.store, detail_model="no-such-model")
        with self.assertRaises(ModelCatalogueQueryError):
            model_catalogue_view(self.store, detail_model="model-000-µ-special")

    def test_invalid_pagination_cursors_and_limits_are_rejected_safely(self) -> None:
        page = model_catalogue_view(self.store, limit=10)
        valid_cursor = page["page"]["next_cursor"]
        self.assertIsNotNone(valid_cursor)
        for bad_cursor in (
            "not-a-cursor!!!",
            "e30",  # {}
            "eyJ2IjoyLCJvZmZzZXQiOjEwLCJmaWx0ZXJzIjoiIn0",  # wrong version
            "eyJ2IjoxLCJvZmZzZXQiOjAsImZpbHRlcnMiOiIifQ",  # zero offset
            valid_cursor + "!!!",  # invalid characters appended
            valid_cursor[:-1] + ("A" if valid_cursor[-1] != "A" else "B"),
        ):
            with self.subTest(cursor=bad_cursor):
                with self.assertRaises(ModelCatalogueQueryError):
                    model_catalogue_view(self.store, cursor=bad_cursor, limit=10)
        # A client-tampered cursor payload (changed offset, retained tag) is
        # rejected even when it is canonical base64 JSON.
        padded = valid_cursor + "=" * ((4 - len(valid_cursor) % 4) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        decoded["offset"] = int(decoded["offset"]) + 10
        tampered = base64.urlsafe_b64encode(
            json.dumps(decoded, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).decode("ascii").rstrip("=")
        with self.assertRaises(ModelCatalogueQueryError):
            model_catalogue_view(self.store, cursor=tampered, limit=10)
        # Cursor from unfiltered query is rejected under a different filter.
        with self.assertRaises(ModelCatalogueQueryError):
            model_catalogue_view(
                self.store,
                cursor=valid_cursor,
                limit=10,
                provider="provider-2-missing",
            )
        with self.assertRaises(ModelCatalogueQueryError):
            model_catalogue_view(
                self.store, cursor=valid_cursor, limit=10, search="日本語"
            )
        # Cursor combined with detail lookup is invalid.
        with self.assertRaises(ModelCatalogueQueryError):
            model_catalogue_view(
                self.store,
                cursor=valid_cursor,
                detail_model="provider-1-present/model-000-µ-special",
            )
        # Filter/search with detail lookup is invalid.
        with self.assertRaises(ModelCatalogueQueryError):
            model_catalogue_view(
                self.store,
                detail_model="provider-1-present/model-000-µ-special",
                provider="provider-1-present",
            )
        for bad_limit in (0, -1, MODEL_PAGE_MAX_LIMIT + 1, True, "abc", 1.5):
            with self.subTest(limit=bad_limit):
                with self.assertRaises(ModelCatalogueQueryError):
                    model_catalogue_view(self.store, limit=bad_limit)  # type: ignore[arg-type]
        # A cursor whose offset falls outside a smaller result set fails safely.
        small_cursor = model_catalogue_view(
            self.store, limit=5, provider="provider-1-present"
        )["page"]["next_cursor"]
        self.assertIsNotNone(small_cursor)
        with self.assertRaises(ModelCatalogueQueryError):
            model_catalogue_view(
                self.store,
                cursor=small_cursor,
                limit=5,
                provider="provider-4-missing",
            )

    def test_cli_models_contract_filter_detail_and_cursor_errors(self) -> None:
        code, page, _ = self._run_cli(["opencode", "models", "--limit", "7"])
        self.assertEqual(code, 0)
        self.assertEqual(page["contract"], MODEL_CATALOGUE_CONTRACT)
        self.assertEqual(page["returned"], 7)
        self.assertIsNotNone(page["page"]["next_cursor"])
        code, second, _ = self._run_cli(
            [
                "opencode",
                "models",
                "--limit",
                "7",
                "--cursor",
                page["page"]["next_cursor"],
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(second["page"]["offset"], 7)
        self.assertNotEqual(
            [item["model_key"] for item in page["models"]],
            [item["model_key"] for item in second["models"]],
        )
        code, filtered, _ = self._run_cli(
            [
                "opencode",
                "models",
                "--limit",
                "5",
                "--provider",
                "provider-2-missing",
                "--search",
                "Model 00",
            ]
        )
        self.assertEqual(code, 0)
        self.assertTrue(all(item["provider_id"] == "provider-2-missing" for item in filtered["models"]))
        code, detail, _ = self._run_cli(
            [
                "opencode",
                "models",
                "--detail-model",
                "provider-1-present/model-001-µ-special",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(
            detail["detail"]["model_key"],
            "provider-1-present/model-001-µ-special",
        )
        code, error_payload, stderr = self._run_cli(
            ["opencode", "models", "--cursor", "invalid-cursor"]
        )
        self.assertEqual(code, 2)
        self.assertIn("error", error_payload)
        self.assertIn("invalid cursor", stderr)


class EmptyModelCatalogueTests(unittest.TestCase):
    def test_empty_catalogue_returns_valid_empty_page_and_detail_error(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            home = root / "empty-home"
            home.mkdir()
            store = Store(root / "state.sqlite3")
            with mock.patch.dict(
                os.environ, {"HOME": str(home)}, clear=False
            ):
                page = model_catalogue_view(store)
                self.assertEqual(page["contract"], MODEL_CATALOGUE_CONTRACT)
                self.assertEqual(page["provider_count"], 0)
                self.assertEqual(page["model_count"], 0)
                self.assertEqual(page["available_model_count"], 0)
                self.assertEqual(page["total"], 0)
                self.assertEqual(page["returned"], 0)
                self.assertEqual(page["models"], [])
                self.assertEqual(page["providers"], [])
                self.assertIsNone(page["page"]["next_cursor"])
                self.assertFalse(page["page"]["has_more"])
                self.assertEqual(page["assignments"], [])
                with self.assertRaises(ModelCatalogueQueryError):
                    model_catalogue_view(store, detail_model="none/none")


class PluginStabilizationStaticTests(unittest.TestCase):
    def test_plugin_has_no_silent_truncation_or_old_model_handler(self) -> None:
        index = (
            Path(__file__).resolve().parent.parent
            / "opencode-plugin"
            / "src"
            / "index.js"
        ).read_text(encoding="utf-8")
        self.assertNotIn("MAX_TEXT", index)
        self.assertNotIn("compactText", index)
        self.assertNotIn("truncated;", index)
        self.assertIn("serializeResult", index)
        self.assertIn("detail_model", index)
        self.assertIn("parseModelsCommandText", index)
        self.assertIn("--cursor", index)
        self.assertIn("--provider", index)
        self.assertIn("--search", index)
        self.assertIn("--detail-model", index)


if __name__ == "__main__":
    unittest.main()
