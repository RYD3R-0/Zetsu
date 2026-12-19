"""Local platform capability health checks and dependency guidance.

Reports what is actually available in the current host without pretending an
external service or credential exists. Each optional capability has a concrete
status, guidance and the Zetsu capabilities it unlocks. Checks perform no target
I/O, make no external network request and never print secrets.

Status vocabulary:

* READY — available and usable by the local runtime.
* MISSING — optional local dependency/configuration is absent; install/configure
  guidance is included.
* EXTERNAL_CONFIGURATION_REQUIRED — supported configuration point exists, but an
  operator must supply an external service/credential; no default fake fallback.
* DISABLED_BY_POLICY — intentionally disabled by governance boundary.
* ERROR — a required local component failed its check.
"""
from __future__ import annotations

import importlib.util
import shutil
import sqlite3
import sys
from pathlib import Path
from typing import Any


def _check(
    name: str,
    *,
    category: str,
    status: str,
    available: bool,
    purpose: str,
    capabilities: list[str],
    details: dict[str, object] | None = None,
    guidance: str = "",
) -> dict[str, object]:
    return {
        "name": name,
        "category": category,
        "status": status,
        "available": available,
        "purpose": purpose,
        "capabilities": capabilities,
        "details": details or {},
        "guidance": guidance,
    }


def _browser_proposal(
    store: object,
    host_browser_servers: list[dict[str, object]] | None,
    *,
    discover_host: bool = True,
):
    from research_core.environment_discovery import discover_browser_server
    from research_core.model_catalogue import ModelCatalogue

    servers: list[dict[str, object]] = []
    if host_browser_servers:
        servers.extend(dict(item) for item in host_browser_servers if isinstance(item, dict))
    if store is not None and discover_host:
        try:
            document = ModelCatalogue(store).opencode_document()
            declared = (document.get("mcp") or {}).get("servers") or {}
            if isinstance(declared, dict):
                for name, spec in declared.items():
                    if isinstance(spec, dict):
                        entry = {"name": str(name)}
                        command = spec.get("command")
                        if isinstance(command, list):
                            entry["command"] = [str(part) for part in command]
                        servers.append(entry)
        except Exception:
            pass
    return discover_browser_server(servers), len(servers)


def platform_health_report(
    store: object | None,
    data_dir: Path | str,
    *,
    host_browser_servers: list[dict[str, object]] | None = None,
    discover_host_browser: bool = True,
) -> dict[str, object]:
    checks: list[dict[str, object]] = []
    root = Path(data_dir)

    python_ok = sys.version_info >= (3, 12)
    checks.append(
        _check(
            "python_runtime",
            category="core",
            status="READY" if python_ok else "ERROR",
            available=python_ok,
            purpose="Zetsu runs on Python 3.12+.",
            capabilities=["CLI", "orchestrator", "deterministic verification"],
            details={"version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"},
            guidance="" if python_ok else "Install Python 3.12 or newer.",
        )
    )

    crypto_ready = importlib.util.find_spec("cryptography") is not None
    crypto_version = ""
    if crypto_ready:
        try:
            import cryptography

            crypto_version = str(getattr(cryptography, "__version__", ""))
        except Exception:
            crypto_ready = False
    checks.append(
        _check(
            "cryptography",
            category="core",
            status="READY" if crypto_ready else "ERROR",
            available=crypto_ready,
            purpose="AES-256-GCM Evidence encryption and key management.",
            capabilities=["encrypted Evidence", "keys", "backup/restore"],
            details={"version": crypto_version},
            guidance="" if crypto_ready else "Install the `cryptography>=42` package.",
        )
    )

    db_ok = False
    db_detail: dict[str, object] = {"data_dir": str(root)}
    try:
        if store is not None and hasattr(store, "_connect"):
            with store._connect() as connection:
                connection.execute("SELECT 1").fetchone()
            db_ok = True
            db_detail["connection"] = "ok"
        elif (root / "state.sqlite3").exists():
            with sqlite3.connect(f"file:{root / 'state.sqlite3'}?mode=ro", uri=True) as conn:
                conn.execute("SELECT 1").fetchone()
            db_ok = True
            db_detail["connection"] = "read-only-ok"
        else:
            # A new data directory is normal before the first command; report it
            # as ready if the parent can be resolved without claiming a DB exists.
            db_ok = True
            db_detail["connection"] = "not-created-yet"
    except Exception as exc:
        db_detail["error"] = type(exc).__name__
    checks.append(
        _check(
            "sqlite_state",
            category="core",
            status="READY" if db_ok else "ERROR",
            available=db_ok,
            purpose="Durable local engagement/Evidence/audit state.",
            capabilities=["local persistence", "leases/fencing", "recovery"],
            details=db_detail,
            guidance="" if db_ok else "Ensure the data directory is writable and SQLite is usable.",
        )
    )

    key_patterns = list(root.glob("keys/*")) if root.exists() else []
    checks.append(
        _check(
            "evidence_store",
            category="core",
            status="READY" if crypto_ready and db_ok else "ERROR",
            available=bool(crypto_ready and db_ok),
            purpose="Encrypted local Evidence with integrity/read-back checks.",
            capabilities=["Evidence integrity", "provenance", "redacted export"],
            details={"keys_dir": str(root / "keys"), "key_files_present": len(key_patterns)},
            guidance="" if (crypto_ready and db_ok) else "Resolve the cryptography/sqlite checks first.",
        )
    )

    dns_ready = importlib.util.find_spec("research_core.live_resolver") is not None
    checks.append(
        _check(
            "strict_dns_resolver",
            category="optional",
            status="READY" if dns_ready else "ERROR",
            available=dns_ready,
            purpose="Pinned DNS resolution and in-scope wildcard subdomain resolution.",
            capabilities=["live recon", "pinned address validation", "DNS boundary checks"],
            details={"module": "research_core.live_resolver"},
            guidance="" if dns_ready else "Verify the Zetsu source installation.",
        )
    )

    oast_ready = importlib.util.find_spec("research_core.oast") is not None
    checks.append(
        _check(
            "oast_local_receiver",
            category="optional",
            status="READY" if oast_ready else "ERROR",
            available=oast_ready,
            purpose="Controlled local callback receiver with token correlation.",
            capabilities=["SRF-01 live SSRF", "SRF-02 OAST XXE body", "blind callback correlation"],
            details={"module": "research_core.oast", "requires_explicit_base_url": True},
            guidance="" if oast_ready else "Verify the Zetsu source installation.",
        )
    )

    browser_proposal, server_count = _browser_proposal(
        store,
        host_browser_servers,
        discover_host=discover_host_browser,
    )
    node_available = bool(shutil.which("node"))
    browser_status = "READY" if browser_command_available(browser_proposal) else "MISSING"
    checks.append(
        _check(
            "browser_mcp",
            category="optional",
            status=browser_status,
            available=browser_status == "READY",
            purpose="Host-declared Playwright/browser MCP server for passive browser research and loopback browser probes.",
            capabilities=[
                "passive browser research model",
                "INJ-03 loopback DOM probe",
                "INJ-10 loopback client-flow probe",
                "browser identity/session check",
            ],
            details={
                "servers_considered": server_count,
                "discovered": browser_proposal.get("server") if browser_proposal else None,
                "command_present": bool(browser_proposal and browser_proposal.get("command")),
                "node_available": node_available,
            },
            guidance=(
                ""
                if browser_status == "READY"
                else "Install/configure a Playwright MCP server in the host and declare its "
                "server command; without it passive/loopback browser paths remain unavailable "
                "and report that honestly."
            ),
        )
    )

    formats_ready = False
    formats_detail: dict[str, object] = {}
    try:
        from research_core.report_formats import REPORT_FORMATS, export_report

        sample_report = {
            "report_id": "doctor-report",
            "engagement_id": "doctor-engagement",
            "finding_id": "doctor-finding",
            "title": "Doctor probe",
            "lifecycle": "DRAFT",
            "profile": "default",
            "body_markdown": "# Summary\n\nprobe\n",
        }
        for fmt in REPORT_FORMATS:
            rendered = export_report(
                sample_report,
                {"vulnerability_class": "MISCONFIGURATION", "qualification": "CANDIDATE"},
                None,
                fmt,
            )
            if not rendered.content:
                raise ValueError(f"empty {fmt} export")
        formats_ready = True
        formats_detail = {"formats": list(REPORT_FORMATS)}
    except Exception as exc:
        formats_detail["error"] = type(exc).__name__
    checks.append(
        _check(
            "report_formats",
            category="optional",
            status="READY" if formats_ready else "ERROR",
            available=formats_ready,
            purpose="Draft report exports in Markdown/JSON/HTML/PDF/SARIF/CSV/JUnit.",
            capabilities=["report export", "SARIF/CI integration"],
            details=formats_detail,
            guidance="" if formats_ready else "Check the Zetsu report_formats module.",
        )
    )

    provider_ready = importlib.util.find_spec("research_core.providers") is not None
    checks.append(
        _check(
            "local_deterministic_provider",
            category="optional",
            status="READY" if provider_ready else "ERROR",
            available=provider_ready,
            purpose="Deterministic local model-provider contract with telemetry and fallback.",
            capabilities=["advisory reasoning contracts", "model assignment", "telemetry"],
            details={"enabled_provider": "local-deterministic"},
            guidance="" if provider_ready else "Verify the Zetsu source installation.",
        )
    )
    checks.append(
        _check(
            "external_model_providers",
            category="external",
            status="DISABLED_BY_POLICY",
            available=False,
            purpose="External LLM/API providers are a separate configuration/privacy decision.",
            capabilities=["external model reasoning"],
            details={"external_providers_enabled": False, "fail_closed": True},
            guidance=(
                "Configure only after an explicit provider/privacy review and credential "
                "handling approval; no external provider is silently enabled."
            ),
        )
    )
    checks.append(
        _check(
            "external_mcp_tools",
            category="external",
            status="DISABLED_BY_POLICY",
            available=False,
            purpose="Untrusted external MCP tool execution remains disabled.",
            capabilities=["external MCP execution"],
            details={"external_mcp_execution_enabled": False},
            guidance=(
                "Use the grant/audit local read-only ToolCatalog; enabling external MCP "
                "requires a separate reviewed design and consent gate."
            ),
        )
    )

    graphql_ready = importlib.util.find_spec("research_core.graphql_introspection") is not None
    checks.append(
        _check(
            "graphql_introspection",
            category="optional",
            status="READY" if graphql_ready else "ERROR",
            available=graphql_ready,
            purpose="Standard introspection request plan and approval-bound live POST workflow.",
            capabilities=["GraphQL schema intelligence", "approved POST introspection"],
            details={"requires_exact_approval_for_post": True},
            guidance="" if graphql_ready else "Verify the Zetsu source installation.",
        )
    )
    descriptor_ready = importlib.util.find_spec("research_core.protobuf_descriptor") is not None
    checks.append(
        _check(
            "protobuf_descriptor_set",
            category="optional",
            status="READY" if descriptor_ready else "ERROR",
            available=descriptor_ready,
            purpose="Dependency-free binary FileDescriptorSet decoding and schema import.",
            capabilities=["gRPC/Protobuf schema import", "Features/Leads/hypotheses"],
            details={"requires_protoc": False},
            guidance="" if descriptor_ready else "Verify the Zetsu source installation.",
        )
    )

    core_failures = [
        item["name"] for item in checks if item["category"] == "core" and item["status"] != "READY"
    ]
    missing_optional = [
        item["name"]
        for item in checks
        if item["category"] == "optional" and item["status"] != "READY"
    ]
    external_or_disabled = [
        item["name"] for item in checks if item["category"] == "external"
    ]
    overall = (
        "NOT_READY"
        if core_failures
        else (
            "READY_WITH_OPTIONAL_GAPS"
            if missing_optional
            else "READY_WITH_DISABLED_EXTERNAL_FEATURES"
        )
    )
    return {
        "overall": overall,
        "core_failures": core_failures,
        "missing_optional": missing_optional,
        "disabled_or_external": external_or_disabled,
        "network_request_sent": False,
        "checks": checks,
    }


def browser_command_available(proposal: dict[str, object] | None) -> bool:
    """Return True when discovery yielded a launchable browser server command."""
    if not isinstance(proposal, dict):
        return False
    command = proposal.get("command")
    return isinstance(command, list) and bool(command) and all(
        isinstance(part, str) and part for part in command
    )


__all__ = ["browser_command_available", "platform_health_report"]
