"""Local operational health and readiness checks."""
from __future__ import annotations

import os
from pathlib import Path

from research_core.store import Store


class SystemHealthService:
    def __init__(self, store: Store, data_dir: Path, system: dict | None = None):
        self.store = store
        self.data_dir = Path(data_dir)
        self.system = system or {}

    def checks(self) -> dict[str, object]:
        checks: dict[str, object] = {}
        try:
            with self.store._connect() as connection:
                connection.execute("SELECT 1").fetchone()
            checks["database"] = {"status": "PASS", "path": str(self.store.database_path)}
        except Exception as exc:
            checks["database"] = {"status": "FAIL", "error": type(exc).__name__}
        required_tables = {
            "engagements",
            "research_campaigns",
            "recon_handoffs",
            "evidence",
            "scheduler_jobs",
            "researcher_notifications",
        }
        try:
            with self.store._connect() as connection:
                tables = {
                    row["name"]
                    for row in connection.execute(
                        "SELECT name FROM sqlite_master WHERE type = 'table'"
                    ).fetchall()
                }
            missing = sorted(required_tables - tables)
            checks["schema"] = {
                "status": "PASS" if not missing else "FAIL",
                "missing_tables": missing,
            }
        except Exception as exc:
            checks["schema"] = {"status": "FAIL", "error": type(exc).__name__}
        evidence_root = self.data_dir / "evidence"
        checks["evidence_root"] = {
            "status": "PASS" if evidence_root.exists() else "WARN",
            "path": str(evidence_root),
        }
        adapters = self.system.get("adapters")
        if adapters is not None:
            boundary = adapters.assert_mock_only()
            checks["mock_only"] = {
                "status": "PASS" if boundary["mock_only"] else "FAIL",
                **boundary,
            }
        else:
            checks["mock_only"] = {"status": "WARN", "reason": "No adapter registry"}
        from research_core import live_transport

        live_enabled = bool(
            getattr(live_transport, "LIVE_TRANSPORT_ENABLED", False)
        )
        checks["live_adapters"] = {
            "status": "PASS",
            "enabled": live_enabled,
            "note": (
                "Live transport is enabled in source; every request still requires "
                "the activation token, active engagement, approved program policy, "
                "scope allowlist, single-use permit and effect/approval gate."
                if live_enabled
                else "Live transport is disabled in source."
            ),
        }
        return checks

    def summary(self) -> dict[str, object]:
        checks = self.checks()
        statuses = {str(item.get("status", "UNKNOWN")) for item in checks.values()}
        overall = "FAIL" if "FAIL" in statuses else "WARN" if "WARN" in statuses else "PASS"
        return {
            "status": overall,
            "data_dir": str(self.data_dir),
            "checks": checks,
        }
