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
            checks["database"] = {
                "status": "FAIL",
                "error": type(exc).__name__,
                "reason": f"database connectivity check failed: {type(exc).__name__}",
            }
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
            check: dict[str, object] = {
                "status": "PASS" if not missing else "FAIL",
                "missing_tables": missing,
            }
            if missing:
                check["reason"] = (
                    "required database tables missing: " + ", ".join(missing)
                )
            checks["schema"] = check
        except Exception as exc:
            checks["schema"] = {
                "status": "FAIL",
                "error": type(exc).__name__,
                "reason": f"schema check failed: {type(exc).__name__}",
            }
        evidence_root = self.data_dir / "evidence"
        evidence_check: dict[str, object] = {
            "status": "PASS" if evidence_root.exists() else "WARN",
            "path": str(evidence_root),
        }
        if not evidence_root.exists():
            evidence_check["reason"] = (
                "Evidence storage directory is not initialized yet at the configured path"
            )
        checks["evidence_root"] = evidence_check
        adapters = self.system.get("adapters")
        if adapters is not None:
            boundary = adapters.assert_mock_only()
            mock_check: dict[str, object] = {
                "status": "PASS" if boundary["mock_only"] else "FAIL",
                **boundary,
            }
            if not boundary["mock_only"]:
                mock_check["reason"] = (
                    "default adapter selection includes a non-mock adapter: "
                    + ", ".join(
                        str(item) for item in boundary.get("execution_enabled", [])
                    )
                )
            checks["mock_only"] = mock_check
        else:
            checks["mock_only"] = {
                "status": "WARN",
                "reason": (
                    "adapter registry was not supplied to this health check; "
                    "use authoritative_health_summary instead of constructing a "
                    "partial SystemHealthService"
                ),
            }
        try:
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
        except Exception as exc:  # noqa: BLE001 - health must report the failure
            checks["live_adapters"] = {
                "status": "FAIL",
                "enabled": False,
                "error": type(exc).__name__,
                "reason": f"live transport module check failed: {type(exc).__name__}",
            }
        return checks

    def summary(self) -> dict[str, object]:
        checks = self.checks()
        non_pass = {
            name: {
                "status": str(item.get("status", "UNKNOWN")),
                "reason": str(
                    item.get("reason")
                    or item.get("note")
                    or "non-PASS status did not supply a reason"
                ),
            }
            for name, item in checks.items()
            if str(item.get("status", "UNKNOWN")) != "PASS"
        }
        from research_core.platform_health import platform_health_report

        platform_report = platform_health_report(self.store, self.data_dir)
        platform = {
            "overall": platform_report["overall"],
            "core_failures": list(platform_report["core_failures"]),
            "missing_optional": list(platform_report["missing_optional"]),
            "disabled_or_external": list(platform_report["disabled_or_external"]),
            "network_request_sent": bool(platform_report["network_request_sent"]),
        }
        statuses = {str(item.get("status", "UNKNOWN")) for item in checks.values()}
        # Core platform failures are real runtime failures; missing optional
        # capabilities and policy-disabled external features never become core
        # failures (they remain visible in the platform classification).
        core_failed = bool(platform["core_failures"])
        overall = (
            "FAIL"
            if "FAIL" in statuses or core_failed
            else "WARN" if "WARN" in statuses else "PASS"
        )
        return {
            "status": overall,
            "data_dir": str(self.data_dir),
            "checks": checks,
            "non_pass": non_pass,
            "platform": platform,
        }


def authoritative_health_summary(
    store: Store,
    data_dir: Path,
    *,
    system: dict | None = None,
) -> dict[str, object]:
    """Return the single authoritative local runtime health summary.

    CLI `zetsu health` and the OpenCode plugin status bridge both call this
    function. If a caller has not already composed the runtime, the same
    `build_mock_system` graph used by the CLI is constructed so the adapter
    registry and all checks come from the real runtime rather than a partial
    summary. This keeps core health consistent without hardcoding PASS.
    """
    root = Path(data_dir)
    composition_error = ""
    if system is None:
        from research_core.factory import build_mock_system

        try:
            system = build_mock_system(store, root)
        except Exception as exc:  # noqa: BLE001 - health must surface the failure
            composition_error = f"{type(exc).__name__}: {exc}"
            system = {}
    summary = SystemHealthService(store, root, system).summary()
    if composition_error:
        # A runtime that cannot be composed is degraded even if individual
        # partial checks report; keep the reason visible and never claim PASS.
        checks = summary["checks"]
        checks["runtime_composition"] = {
            "status": "WARN",
            "reason": "runtime composition failed: " + composition_error,
        }
        summary["non_pass"]["runtime_composition"] = {
            "status": "WARN",
            "reason": checks["runtime_composition"]["reason"],
        }
        if summary["status"] == "PASS":
            summary["status"] = "WARN"
    return summary


__all__ = ["SystemHealthService", "authoritative_health_summary"]
