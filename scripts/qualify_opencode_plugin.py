#!/usr/bin/env python3
"""End-to-end qualification of the Zetsu OpenCode plugin in an isolated profile.

The script never touches the researcher's normal OpenCode configuration. It
creates a temporary HOME/XDG profile, installs the repository's plugin directory
in that profile, starts an isolated OpenCode background service on an ephemeral
port, and exercises the plugin through OpenCode's own HTTP API:

* plugin discovery and initialization;
* native command invocation (status, bind, summary, models, approval decision,
  governed live request, report export, evidence view);
* real model tool invocation through the free OpenCode provider when reachable;
* session binding, cross-engagement refusal and unbound-session refusal;
* a real loopback LiveTransport request path (GET, pending POST approval,
  approved exact-body POST, replay refusal, out-of-scope refusal, kill switch);
* provider/model catalogue validation and unavailable-model refusal;
* service restart, state persistence and binding recovery;
* missing-dependency diagnostics (separate isolated profile).

Only a controlled loopback application is contacted; the only external service
is the configured OpenCode model provider for the explicit model-invocation step.
"""
from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = ROOT / "opencode-plugin"
ZETSU_BIN = ROOT / "scripts" / "zetsu"
sys.path.insert(0, str(ROOT / "src"))


class QualificationFailure(RuntimeError):
    pass


class _RecordingHandler(http.server.BaseHTTPRequestHandler):
    requests: list[dict[str, Any]] = []
    lock = threading.Lock()

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        return self.rfile.read(length) if length else b""

    def _handle(self) -> None:
        body = self._read_body()
        with self.lock:
            type(self).requests.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "body": body.decode("utf-8", "replace"),
                    "body_sha256": hashlib.sha256(body).hexdigest(),
                }
            )
        if self.path.startswith("/items"):
            status = 200
            payload = {
                "ok": True,
                "method": self.command,
                "path": self.path,
                "received_bytes": len(body),
            }
        elif self.path.startswith("/ok"):
            status = 200
            payload = {"ok": True, "path": self.path}
        else:
            status = 404
            payload = {"ok": False, "path": self.path}
        try:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            return

    do_GET = _handle
    do_HEAD = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle

    def log_message(self, *args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        return int(sock.getsockname()[1])


def _find_opencode() -> str:
    configured = str(os.environ.get("OPENCODE_BIN") or "").strip()
    if configured:
        resolved = shutil.which(configured) or configured
        if Path(resolved).is_file():
            return resolved
        raise QualificationFailure(f"OPENCODE_BIN does not exist: {configured}")
    found = shutil.which("opencode")
    if found:
        return found
    raise QualificationFailure(
        "the opencode executable is not on PATH; set OPENCODE_BIN or install OpenCode 2.4+"
    )


def _safe_environment(root: Path, opencode_binary: str) -> dict[str, str]:
    env = dict(os.environ)
    # Keep the isolated profile free of host credentials. Provider credentials
    # for the qualification's synthetic catalogue use explicit dummy names.
    for key in list(env):
        upper = key.upper()
        if any(
            marker in upper
            for marker in ("API_KEY", "SECRET", "TOKEN", "PASSWORD", "PRIVATE_KEY")
        ):
            env.pop(key, None)
    home = root / "home"
    config = home / ".config"
    env.update(
        {
            "HOME": str(home),
            "XDG_CONFIG_HOME": str(config),
            "XDG_DATA_HOME": str(root / "data"),
            "XDG_STATE_HOME": str(root / "state"),
            "XDG_CACHE_HOME": str(root / "cache"),
            "OPENCODE_CLI_NO_UPDATE_CHECK": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "QUAL_ALPHA_KEY": "sk-not-a-real-secret-value",
        }
    )
    # An isolated HOME has no browser cache; point the host-declared Playwright
    # MCP command at the already-installed host browser cache (path only, no
    # credentials) when present so real rendered-page qualification works.
    host_browsers = Path.home() / ".cache" / "ms-playwright"
    if "PLAYWRIGHT_BROWSERS_PATH" not in env and host_browsers.is_dir():
        env["PLAYWRIGHT_BROWSERS_PATH"] = str(host_browsers)
    path_parts = [str(Path(opencode_binary).resolve().parent), env.get("PATH", "")]
    env["PATH"] = os.pathsep.join(part for part in path_parts if part)
    return env


def _run(
    command: list[str],
    *,
    env: dict[str, str],
    cwd: Path,
    timeout: int = 120,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=str(cwd),
        env=env,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


class OpenCodeProfile:
    def __init__(self, root: Path, opencode_binary: str, config: dict[str, Any]):
        self.root = root
        self.binary = opencode_binary
        self.env = _safe_environment(root, opencode_binary)
        self.config_dir = root / "home" / ".config" / "opencode"
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.config_path = self.config_dir / "opencode.jsonc"
        self.config_path.write_text(
            json.dumps(config, indent=2) + "\n", encoding="utf-8"
        )
        self.port = 0
        self.pid: int | None = None

    def oc(self, *args: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
        return _run(
            [self.binary, *args],
            env=self.env,
            cwd=self.root / "home",
            timeout=timeout,
        )

    def api_json(
        self,
        method: str,
        path: str,
        *,
        body: object | None = None,
        timeout: int = 120,
    ) -> Any:
        arguments = ["api", method, path]
        if body is not None:
            arguments.extend(["-d", json.dumps(body)])
        completed = self.oc(*arguments, timeout=timeout)
        if completed.returncode != 0:
            raise QualificationFailure(
                f"opencode api {method} {path} failed ({completed.returncode}): "
                f"{(completed.stderr or completed.stdout)[-1200:]}"
            )
        text = completed.stdout.strip()
        if not text:
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text

    def start(self, port: int | None = None) -> None:
        if port is None:
            port = _free_port()
        self.port = port
        set_result = self.oc("service", "set", "port", str(port))
        if set_result.returncode != 0:
            raise QualificationFailure(
                f"could not configure isolated service port: {set_result.stderr}"
            )
        started = self.oc("service", "start", timeout=90)
        if started.returncode != 0 and "already in use" not in (
            started.stderr + started.stdout
        ):
            raise QualificationFailure(
                f"isolated OpenCode service failed to start: "
                f"{(started.stderr or started.stdout)[-1200:]}"
            )
        deadline = time.monotonic() + 45
        last_error = ""
        while time.monotonic() < deadline:
            try:
                info = self.api_json("get", "/api/info", timeout=15)
                if isinstance(info, dict) and info.get("pid"):
                    self.pid = int(info["pid"])
                    return
            except Exception as exc:  # noqa: BLE001 - startup polling
                last_error = str(exc)
            time.sleep(0.5)
        raise QualificationFailure(
            f"isolated OpenCode service did not become ready: {last_error}"
        )

    def restart(self) -> None:
        self.oc("service", "restart", timeout=90)
        deadline = time.monotonic() + 45
        last_error = ""
        while time.monotonic() < deadline:
            try:
                info = self.api_json("get", "/api/info", timeout=15)
                if isinstance(info, dict) and info.get("version"):
                    self.pid = int(info.get("pid") or 0) or self.pid
                    return
            except Exception as exc:  # noqa: BLE001
                last_error = str(exc)
            time.sleep(0.5)
        raise QualificationFailure(
            f"isolated OpenCode service did not restart: {last_error}"
        )

    def stop(self) -> None:
        try:
            self.oc("service", "stop", timeout=30)
        except Exception:
            pass
        if self.pid:
            try:
                os.kill(self.pid, 15)
            except OSError:
                pass

    def log_tail(self, limit: int = 3000) -> str:
        log_path = self.root / "data" / "opencode" / "log" / "opencode.log"
        if not log_path.is_file():
            return ""
        return log_path.read_text(encoding="utf-8", errors="replace")[-limit:]


def _zetsu(
    env: dict[str, str],
    data_dir: Path,
    *args: str,
    timeout: int = 180,
) -> dict[str, Any]:
    completed = _run(
        [str(ZETSU_BIN), *args, "--data-dir", str(data_dir)],
        env=env,
        cwd=ROOT,
        timeout=timeout,
    )
    try:
        payload = json.loads(completed.stdout) if completed.stdout.strip() else {}
    except json.JSONDecodeError:
        payload = {"raw_tail": completed.stdout[-1000:]}
    if completed.returncode != 0:
        raise QualificationFailure(
            f"zetsu {' '.join(args)} failed ({completed.returncode}): "
            f"{(completed.stderr or json.dumps(payload))[-1200:]}"
        )
    return payload if isinstance(payload, dict) else {"value": payload}


def _extract_json(text: str) -> Any:
    start = text.find("{")
    if start < 0:
        raise QualificationFailure(f"no JSON object in plugin text: {text[:300]}")
    value, _end = json.JSONDecoder().raw_decode(text[start:])
    return value


def _inbox_items(profile: OpenCodeProfile, session_id: str) -> list[dict[str, Any]]:
    payload = profile.api_json("get", f"/api/session/{session_id}/inbox")
    if isinstance(payload, dict):
        data = payload.get("data")
        if isinstance(data, list):
            return data
    return []


def _run_command(
    profile: OpenCodeProfile,
    session_id: str,
    name: str,
    text: str = "",
    *,
    timeout: float = 90.0,
) -> str:
    before = {str(item.get("id")) for item in _inbox_items(profile, session_id)}
    body = {"name": name, "text": text}
    completed = profile.oc(
        "api", "post", f"/api/session/{session_id}/command", "-d", json.dumps(body),
        timeout=int(timeout),
    )
    if completed.returncode != 0:
        raise QualificationFailure(
            f"OpenCode command {name} failed: "
            f"{(completed.stderr or completed.stdout)[-1000:]}"
        )
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        for item in reversed(_inbox_items(profile, session_id)):
            if str(item.get("id")) in before:
                continue
            payload = item.get("payload") or {}
            text_value = str(payload.get("text") or "")
            description = str(payload.get("description") or "")
            if "Zetsu" in description or text_value.startswith("Zetsu"):
                return text_value
        time.sleep(0.25)
    raise QualificationFailure(f"no result arrived for OpenCode command {name}")


def _plugin_outcome(text: str) -> tuple[bool, Any]:
    if " error:" in text.splitlines()[0].lower():
        return False, _extract_json(text)
    return True, _extract_json(text)


def _wait_plugin(profile: OpenCodeProfile, timeout: float = 30.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        try:
            payload = profile.api_json("get", "/api/plugin", timeout=20)
            if isinstance(payload, dict):
                last = payload
                items = payload.get("data") or []
                for item in items:
                    if isinstance(item, dict) and item.get("id") == "zetsu":
                        state = item.get("state") or {}
                        if state.get("status") == "active":
                            return item
        except Exception:  # noqa: BLE001
            pass
        time.sleep(0.5)
    raise QualificationFailure(
        "Zetsu plugin did not become active; recent log:\n" + profile.log_tail()
    )


def _commands(profile: OpenCodeProfile) -> list[str]:
    payload = profile.api_json("get", "/api/command", timeout=20)
    names = []
    if isinstance(payload, dict):
        for item in payload.get("data") or []:
            if isinstance(item, dict) and item.get("name"):
                names.append(str(item["name"]))
    return names


def _create_session(profile: OpenCodeProfile, title: str) -> str:
    payload = profile.api_json(
        "post", "/api/session", body={"title": title}, timeout=30
    )
    if not isinstance(payload, dict) or not (payload.get("data") or {}).get("id"):
        raise QualificationFailure(f"session creation returned {payload!r}")
    return str(payload["data"]["id"])


def _build_config(
    *,
    data_dir: Path,
    zetsu_binary: str,
    profile_root: Path,
) -> dict[str, Any]:
    return {
        "$schema": "https://opencode.ai/config.json",
        "update": "disable",
        "model": "quallab/model-one",
        "providers": {
            "quallab": {
                "name": "Qualification Lab",
                "env": ["QUAL_ALPHA_KEY"],
                "settings": {"baseURL": "http://127.0.0.1:9/v1"},
                "models": {
                    "model-one": {
                        "name": "Qualification Model One",
                        "capabilities": {
                            "tools": True,
                            "input": ["text"],
                            "output": ["text"],
                        },
                    }
                },
            },
            "qualblocked": {
                "name": "Qualification Missing Credential",
                "env": ["QUAL_BETA_KEY"],
                "settings": {"baseURL": "http://127.0.0.1:9/v1"},
                "models": {"model-beta": {"name": "Unavailable Model"}},
            },
            "qualarchive": {
                "name": "Qualification Archive Catalogue Provider",
                "env": ["QUAL_ARCHIVE_KEY"],
                "settings": {"baseURL": "http://127.0.0.1:9/v1"},
                "models": {
                    f"archive-model-{index:03d}": {
                        "name": (
                            f"Archive Model {index:03d} "
                            "Unicode-日本語-émoji-⚡ "
                            + ("long-catalogue-metadata-" * 28)
                        )
                    }
                    for index in range(60)
                },
            },
        },
        "plugins": [
            {
                "package": str(PLUGIN_DIR),
                "options": {
                    "zetsuBinary": zetsu_binary,
                    "dataDir": str(data_dir),
                },
            }
        ],
    }


def _model_tool_invocation(
    profile: OpenCodeProfile, work: Path, timeout: int = 90
) -> dict[str, Any]:
    prompt = (
        "Call the zetsu_status tool exactly once. Do not call any other tool. "
        "Then reply with the value of the runtime ready field as JSON only."
    )
    started = time.monotonic()
    completed = profile.oc(
        "run",
        "--standalone",
        "-m",
        "opencode/iceman-free",
        "--format",
        "json",
        prompt,
        timeout=timeout,
    )
    elapsed = round(time.monotonic() - started, 3)
    output = completed.stdout or ""
    error = completed.stderr or ""
    events = []
    tool_texts = []
    zetsu_tool_completed = False
    final_text = ""
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        events.append(event)
        if isinstance(event, dict) and event.get("type") == "text":
            part = event.get("part") or {}
            if part.get("text"):
                final_text = str(part["text"])
        part = event.get("part") if isinstance(event, dict) else None
        if isinstance(part, dict) and part.get("type") == "tool":
            state = part.get("state") or {}
            raw = json.dumps(event)
            tool_texts.append(raw[:1600])
            code = str((state.get("input") or {}).get("code") or "")
            tool_output = str(state.get("output") or "")
            if (
                state.get("status") == "completed"
                and "tools.zetsu.status(" in code
                and ("schema_version" in tool_output or '"ready"' in tool_output)
            ):
                zetsu_tool_completed = True
    return {
        "attempted": True,
        "returncode": completed.returncode,
        "seconds": elapsed,
        "zetsu_tool_completed": zetsu_tool_completed,
        "final_text": final_text[-1000:],
        "tool_events": tool_texts[:16],
        "output_tail": output[-3000:],
        "stderr_tail": error[-1000:],
        "success": bool(completed.returncode == 0 and zetsu_tool_completed),
    }


def qualify(*, output_json: Path, keep: bool = False) -> dict[str, Any]:
    started = time.monotonic()
    opencode_binary = _find_opencode()
    version_result = _run(
        [opencode_binary, "--version"], env=os.environ.copy(), cwd=ROOT, timeout=20
    )
    raw_version = (version_result.stdout or version_result.stderr).strip()
    match = re.search(r"(\d+\.\d+\.\d+)", raw_version)
    opencode_version = match.group(1) if match else raw_version
    temp_root = Path(tempfile.mkdtemp(prefix="zetsu-opencode-qual-"))
    os.chmod(temp_root, 0o700)
    checks: dict[str, bool] = {}
    notes: dict[str, Any] = {}
    failures: list[str] = []
    report: dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "environment": {
            "python": sys.version.split()[0],
            "opencode_binary": str(Path(opencode_binary).name),
            "opencode_version": opencode_version,
            "plugin_directory": str(PLUGIN_DIR.relative_to(ROOT)),
            "isolated_profile": not keep,
            "network_scope": (
                "controlled loopback target only; explicit OpenCode free-model "
                "invocation for the tool-call check"
            ),
        },
        "checks": checks,
        "notes": notes,
        "failures": failures,
    }

    def _sanitize(value: Any) -> Any:
        if isinstance(value, dict):
            return {str(key): _sanitize(item) for key, item in value.items()}
        if isinstance(value, list):
            return [_sanitize(item) for item in value]
        if not isinstance(value, str):
            return value
        replacements = (
            (str(ROOT), "<repo>"),
            (str(temp_root), "<isolated-temp-root>"),
            (opencode_binary, "<opencode-bin>"),
            (str(Path.home()), "<home>"),
        )
        text = value
        for needle, replacement in replacements:
            if needle:
                text = text.replace(needle, replacement)
        return text

    def check(name: str, condition: bool, detail: str = "") -> bool:
        checks[name] = bool(condition)
        if not condition:
            failures.append(f"{name}: {detail or 'failed'}")
        return bool(condition)

    def require(name: str, condition: bool, detail: str = "") -> None:
        if not check(name, condition, detail):
            raise QualificationFailure(f"{name}: {detail or 'failed'}")

    target_server: _ThreadingServer | None = None
    main_profile: OpenCodeProfile | None = None
    missing_profile: OpenCodeProfile | None = None
    try:
        # Controlled loopback target application.
        _RecordingHandler.requests.clear()
        target_server = _ThreadingServer(("127.0.0.1", 0), _RecordingHandler)
        target_port = target_server.server_address[1]
        target_origin = f"http://127.0.0.1:{target_port}"
        threading.Thread(
            target=target_server.serve_forever, daemon=True
        ).start()

        data_dir = temp_root / "zetsu-data"
        data_dir.mkdir(mode=0o700)
        work = temp_root / "work"
        work.mkdir(mode=0o700)
        env = _safe_environment(temp_root, opencode_binary)

        # Real Zetsu engagement onboarding against the loopback target only.
        engagement = _zetsu(
            env,
            data_dir,
            "engagement",
            "create",
            "--name",
            "OpenCode Plugin Qualification Lab",
            "--scope-origin",
            target_origin,
            "--source-reference",
            "controlled loopback qualification",
        )
        engagement_id = str(engagement["engagement_id"])
        _zetsu(
            env,
            data_dir,
            "engagement",
            "activate",
            engagement_id,
            "--confirm",
            f"ACTIVATE {engagement_id}",
        )
        policy_text = (
            "# OpenCode Plugin Qualification Lab\n"
            "## In scope\n"
            "- 127.0.0.1\n"
            "## Rules\n"
            "- GET and POST requests are permitted\n"
            "- 600 requests per minute\n"
        )
        policy_path = work / "program-policy.md"
        policy_path.write_text(policy_text, encoding="utf-8")
        os.chmod(policy_path, 0o600)
        policy = _zetsu(
            env,
            data_dir,
            "program-policy",
            "ingest",
            engagement_id,
            "--name",
            "OpenCode Plugin Qualification Lab",
            "--source",
            "controlled loopback qualification",
            "--file",
            str(policy_path),
        )
        _zetsu(
            env,
            data_dir,
            "program-policy",
            "review",
            str(policy["policy_id"]),
            "--reviewer",
            "qualification-operator",
            "--role",
            "RESEARCHER",
            "--rationale",
            "controlled loopback qualification",
        )
        second = _zetsu(
            env,
            data_dir,
            "engagement",
            "create",
            "--name",
            "Other Engagement Isolation Check",
            "--scope-origin",
            f"http://127.0.0.2:{target_port}",
            "--source-reference",
            "controlled loopback qualification",
        )
        second_engagement_id = str(second["engagement_id"])

        # Synthetic draft report/finding for the plugin's review/export controls.
        from research_core.store import Store

        store = Store(data_dir / "state.sqlite3")
        finding = store.create_finding(
            engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="OpenCode qualification controlled finding",
            vulnerability_class="INJECTION",
            impact="Synthetic qualification record; not a target finding.",
        )
        report_row = store.create_report(
            engagement_id,
            finding_id=str(finding["finding_id"]),
            title="OpenCode qualification draft report",
            body_markdown=(
                "# Summary\n\nSynthetic qualification draft only.\n\n"
                "## Redaction check\n\nToken sk-ABCDEFGHIJKLMNO must be redacted.\n"
            ),
        )
        report_id = str(report_row["report_id"])

        # Isolated OpenCode profile.
        profile_root = temp_root / "opencode-profile"
        profile_root.mkdir(mode=0o700)
        main_profile = OpenCodeProfile(
            profile_root,
            opencode_binary,
            _build_config(
                data_dir=data_dir,
                zetsu_binary=str(ZETSU_BIN),
                profile_root=profile_root,
            ),
        )
        main_profile.start()
        plugin_info = _wait_plugin(main_profile)
        notes["plugin"] = plugin_info
        check(
            "plugin_discovered_and_active",
            (plugin_info.get("state") or {}).get("status") == "active",
            str(plugin_info),
        )
        commands = _commands(main_profile)
        expected_commands = {
            "zetsu-status",
            "zetsu-bind",
            "zetsu-summary",
            "zetsu-approvals",
            "zetsu-decide-approval",
            "zetsu-live-request",
            "zetsu-models",
            "zetsu-assign-model",
            "zetsu-report-show",
            "zetsu-report-export",
            "zetsu-evidence-view",
            "zetsu-engagement",
            "zetsu-policy",
            "zetsu-session",
            "zetsu-campaign",
            "zetsu-recon",
            "zetsu-research",
            "zetsu-execution",
            "zetsu-approval",
            "zetsu-findings",
            "zetsu-report",
            "zetsu-dashboard",
            "zetsu-diagnostics",
            "zetsu-program",
            "zetsu-intelligence",
            "zetsu-runtime",
            "zetsu-researcher",
        }
        missing_commands = sorted(expected_commands - set(commands))
        check(
            "native_commands_registered",
            not missing_commands,
            f"missing={missing_commands}",
        )
        notes["commands"] = commands

        session_id = _create_session(main_profile, "Zetsu plugin qualification")
        notes["session_id"] = session_id

        # 1. status
        text = _run_command(main_profile, session_id, "zetsu-status")
        ok, payload = _plugin_outcome(text)
        notes["status"] = payload
        require("status_command_executes", ok, text[:500])
        require(
            "status_reports_host_service",
            payload.get("opencode", {}).get("reachable") is True
            and payload.get("opencode", {}).get("version") == opencode_version,
            str(payload.get("opencode")),
        )
        require(
            "status_reports_runtime_ready",
            bool(payload.get("ready")),
            str(payload.get("runtime")),
        )
        notes["status_runtime_env"] = {
            "data_dir": payload.get("runtime", {}).get("data_dir"),
            "kill_switch": payload.get("runtime", {}).get("kill_switch_active"),
            "live_enabled": payload.get("runtime", {})
            .get("live_transport", {})
            .get("enabled"),
        }
        local_health = (payload.get("runtime") or {}).get("local_health") or {}
        cli_health = _zetsu(env, data_dir, "health")
        require(
            "status_health_matches_cli_health",
            local_health.get("status") == "PASS"
            and local_health == cli_health
            and payload.get("health_contract") == "zetsu.local-health.v1",
            f"plugin={local_health.get('status')} cli={cli_health.get('status')}",
        )
        platform = local_health.get("platform") or {}
        require(
            "status_distinguishes_optional_and_disabled_platform_capabilities",
            platform.get("core_failures") == []
            and "external_model_providers" in (platform.get("disabled_or_external") or [])
            and "external_mcp_tools" in (platform.get("disabled_or_external") or [])
            and platform.get("overall")
            in {"READY_WITH_OPTIONAL_GAPS", "READY_WITH_DISABLED_EXTERNAL_FEATURES"},
            str(platform),
        )
        notes["local_health_consistency"] = {
            "plugin_status": local_health.get("status"),
            "cli_status": cli_health.get("status"),
            "platform_overall": platform.get("overall"),
            "core_failures": platform.get("core_failures"),
            "missing_optional": platform.get("missing_optional"),
            "disabled_or_external": platform.get("disabled_or_external"),
        }

        # 2. bind + session context
        text = _run_command(main_profile, session_id, "zetsu-bind", engagement_id)
        ok, bound = _plugin_outcome(text)
        notes["bind"] = bound
        require("bind_command_succeeds", ok, text[:500])
        require(
            "bind_state_confirmed_and_engagement_matches",
            bound.get("state") == "CONFIRMED"
            and str(bound.get("engagement_id")) == engagement_id,
            str(bound),
        )
        text = _run_command(main_profile, session_id, "zetsu-summary", engagement_id)
        ok, summary = _plugin_outcome(text)
        notes["summary"] = summary
        require("summary_command_executes", ok, text[:500])
        require(
            "summary_reports_persisted_context",
            str(summary.get("engagement", {}).get("engagement_id")) == engagement_id
            and summary.get("counts", {}).get("findings") == 1
            and summary.get("counts", {}).get("reports") == 1,
            str(summary.get("counts")),
        )

        # 3. model catalogue (bounded pagination + untruncated large page) + assignment validation
        text = _run_command(main_profile, session_id, "zetsu-models")
        ok, models = _plugin_outcome(text)
        notes["models"] = models
        notes["models_default_page_text_length"] = len(text)
        require("models_command_executes", ok, text[:500])
        require(
            "models_contract_and_page_metadata_present",
            models.get("contract") == "zetsu.model-catalogue.v1"
            and isinstance(models.get("page"), dict)
            and models.get("model_count") == 62
            and models.get("provider_count") == 3
            and models.get("returned") == len(models.get("models", []))
            and models.get("external_model_execution") == "DISABLED_BY_POLICY",
            f"contract={models.get('contract')} model_count={models.get('model_count')}",
        )
        require(
            "models_large_structured_page_is_untruncated_valid_json",
            len(text) > 14000
            and "truncated" not in text.lower()
            and len(models.get("models", [])) == 25,
            f"text_length={len(text)} returned={len(models.get('models', []))}",
        )
        provider_ids = {item.get("provider_id") for item in models.get("providers", [])}
        require(
            "models_providers_include_available_and_unavailable_reasons",
            {"quallab", "qualblocked", "qualarchive"} <= provider_ids
            and any(
                item.get("availability") == "AVAILABLE"
                for item in models.get("providers", [])
                if item.get("provider_id") == "quallab"
            )
            and any(
                item.get("availability") == "MISSING_CREDENTIAL"
                and "QUAL_BETA_KEY" in str(item.get("unavailable_reason", ""))
                for item in models.get("providers", [])
                if item.get("provider_id") == "qualblocked"
            ),
            f"providers={sorted(provider_ids)}",
        )
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-models",
            json.dumps({"provider": "quallab", "limit": 100}),
        )
        ok, filtered_models = _plugin_outcome(text)
        notes["models_quallab_filter"] = filtered_models
        require("models_provider_filter_executes", ok, text[:500])
        model_map = {
            item.get("model_key"): item
            for item in filtered_models.get("models", [])
        }
        require(
            "models_discovered_from_host_config",
            "quallab" in {
                item.get("provider_id")
                for item in filtered_models.get("providers", [])
            }
            and "quallab/model-one" in model_map
            and bool(model_map["quallab/model-one"].get("available")),
            f"models={sorted(model_map)}",
        )
        require(
            "models_never_expose_credential_values",
            "sk-not-a-real-secret-value" not in json.dumps(models)
            and "sk-not-a-real-secret-value" not in json.dumps(filtered_models),
            "secret value leaked",
        )
        # Walk the complete catalogue using returned opaque cursors only.
        seen_model_keys: list[str] = []
        page_count = 0
        cursor = ""
        cursor_conversation = []
        while True:
            arguments: dict[str, object] = {"limit": 17}
            if cursor:
                arguments["cursor"] = cursor
            text = _run_command(
                main_profile,
                session_id,
                "zetsu-models",
                json.dumps(arguments),
            )
            ok, page = _plugin_outcome(text)
            require("models_page_command_executes", ok, text[:500])
            page_count += 1
            cursor_conversation.append(
                {
                    "offset": (page.get("page") or {}).get("offset"),
                    "returned": page.get("returned"),
                    "has_more": (page.get("page") or {}).get("has_more"),
                    "text_length": len(text),
                }
            )
            keys = [item.get("model_key") for item in page.get("models", [])]
            require(
                "models_page_matches_page_metadata",
                len(keys) == page.get("returned")
                and len(keys) <= 17
                and (page.get("page") or {}).get("offset") == len(seen_model_keys),
                f"keys={len(keys)} returned={page.get('returned')} offset={(page.get('page') or {}).get('offset')}",
            )
            seen_model_keys.extend(str(item) for item in keys)
            next_cursor = (page.get("page") or {}).get("next_cursor")
            require(
                "models_page_has_more_matches_cursor",
                bool((page.get("page") or {}).get("has_more")) == bool(next_cursor)
                and next_cursor != (cursor or None),
                f"cursor={cursor!r} next={next_cursor!r}",
            )
            if not next_cursor:
                break
            require("models_pagination_terminates", page_count <= 10, str(page_count))
            cursor = str(next_cursor)
        notes["models_pagination"] = {
            "pages": page_count,
            "returned": len(seen_model_keys),
            "unique": len(set(seen_model_keys)),
            "first_offset": cursor_conversation[0].get("offset") if cursor_conversation else None,
            "last_offset": cursor_conversation[-1].get("offset") if cursor_conversation else None,
        }
        require(
            "models_full_catalogue_retrieved_without_duplicates_or_omissions",
            len(seen_model_keys) == 62
            and len(set(seen_model_keys)) == 62
            and "quallab/model-one" in seen_model_keys
            and "qualblocked/model-beta" in seen_model_keys
            and seen_model_keys == sorted(seen_model_keys),
            f"returned={len(seen_model_keys)} unique={len(set(seen_model_keys))}",
        )
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-models",
            json.dumps({"detail_model": "quallab/model-one"}),
        )
        ok, model_detail = _plugin_outcome(text)
        notes["model_detail"] = model_detail
        require(
            "model_detail_lookup_returns_complete_metadata",
            ok
            and (model_detail.get("detail") or {}).get("model_key")
            == "quallab/model-one"
            and (model_detail.get("detail") or {}).get("available") is True
            and ((model_detail.get("detail") or {}).get("provider") or {}).get(
                "credential_present"
            )
            is True,
            text[:500],
        )
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-models",
            json.dumps({"cursor": "not-a-valid-cursor"}),
        )
        ok, invalid_cursor = _plugin_outcome(text)
        notes["invalid_cursor_refusal"] = invalid_cursor
        require(
            "models_invalid_cursor_rejected",
            not ok and "invalid cursor" in json.dumps(invalid_cursor).lower(),
            text[:500],
        )
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-assign-model",
            json.dumps(
                {
                    "specialist_id": "CRITIC",
                    "model_id": "quallab/model-one",
                    "rationale": "opencode plugin qualification",
                }
            ),
        )
        ok, assigned = _plugin_outcome(text)
        notes["assign_model"] = assigned
        require("valid_model_assignment_applies", ok, text[:500])
        require(
            "effective_model_reflects_assignment",
            assigned.get("effective_model", {}).get("model_id")
            == "quallab/model-one",
            str(assigned),
        )
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-assign-model",
            json.dumps(
                {
                    "specialist_id": "CRITIC",
                    "model_id": "qualblocked/model-beta",
                    "rationale": "must be refused",
                }
            ),
        )
        ok, refused_model = _plugin_outcome(text)
        notes["unavailable_model_refusal"] = refused_model
        require(
            "unavailable_model_assignment_surfaces_error",
            not ok and "QUAL_BETA_KEY" in json.dumps(refused_model),
            text[:500],
        )

        # 4. authorization/context refusals
        text = _run_command(
            main_profile, session_id, "zetsu-summary", second_engagement_id
        )
        ok, cross = _plugin_outcome(text)
        require(
            "cross_engagement_operation_refused",
            not ok and "bound to engagement" in json.dumps(cross).lower(),
            text[:500],
        )
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-bind",
            "00000000-0000-0000-0000-000000000000",
        )
        ok, bogus = _plugin_outcome(text)
        require(
            "invalid_engagement_bind_refused",
            not ok and "does not exist" in json.dumps(bogus).lower(),
            text[:500],
        )
        unbound_session = _create_session(main_profile, "Unbound isolation check")
        text = _run_command(
            main_profile, unbound_session, "zetsu-summary", engagement_id
        )
        ok, unbound = _plugin_outcome(text)
        require(
            "unbound_session_refused",
            not ok and "not bound" in json.dumps(unbound).lower(),
            text[:500],
        )

        # 5. governed live GET through the real Execution Authority path
        _RecordingHandler.requests.clear()
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-live-request",
            json.dumps(
                {
                    "engagement_id": engagement_id,
                    "method": "GET",
                    "url": f"{target_origin}/ok",
                    "purpose": "OpenCode plugin qualification read-only check",
                    "local_lab": True,
                }
            ),
        )
        ok, live_get = _plugin_outcome(text)
        notes["live_get"] = live_get
        require("governed_get_executes", ok and live_get.get("status") == "COMPLETED", text[:500])
        require(
            "governed_get_reached_loopback_target_once",
            [item["method"] + " " + item["path"] for item in _RecordingHandler.requests]
            == ["GET /ok"],
            str(_RecordingHandler.requests),
        )
        require(
            "governed_get_produced_evidence",
            bool(live_get.get("evidence_id")),
            str(live_get),
        )
        get_evidence_id = str(live_get["evidence_id"])

        # 6. state-changing POST: pending -> approve via plugin -> execute once
        before_posts = len(_RecordingHandler.requests)
        post_payload = {
            "engagement_id": engagement_id,
            "method": "POST",
            "url": f"{target_origin}/items",
            "purpose": "create qualification test item",
            "body": '{"name":"opencode-probe"}',
            "rollback_plan": "delete the created qualification item",
            "local_lab": True,
        }
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-live-request",
            json.dumps(post_payload),
        )
        ok, pending = _plugin_outcome(text)
        notes["live_post_pending"] = pending
        require(
            "state_changing_request_creates_pending_approval",
            ok and pending.get("status") == "AWAITING_APPROVAL",
            text[:500],
        )
        require(
            "pending_state_change_sends_nothing",
            len(_RecordingHandler.requests) == before_posts,
            str(_RecordingHandler.requests),
        )
        approval_id = str(pending.get("approval_id") or "")
        require("pending_approval_id_present", bool(approval_id), str(pending))
        text = _run_command(
            main_profile, session_id, "zetsu-approvals", engagement_id
        )
        ok, approvals = _plugin_outcome(text)
        require(
            "pending_approval_visible_to_researcher",
            ok
            and any(
                str(item.get("approval_id")) == approval_id
                for item in approvals.get("pending_approvals", [])
            ),
            text[:500],
        )
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-decide-approval",
            json.dumps(
                {
                    "engagement_id": engagement_id,
                    "approval_id": approval_id,
                    "decision": "approve",
                }
            ),
        )
        ok, decided = _plugin_outcome(text)
        notes["approval_decision"] = decided
        require(
            "researcher_approval_decision_applies",
            ok and decided.get("state") == "APPROVED",
            text[:500],
        )
        approved_payload = dict(post_payload)
        approved_payload["approval_id"] = approval_id
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-live-request",
            json.dumps(approved_payload),
        )
        ok, live_post = _plugin_outcome(text)
        notes["live_post_approved"] = live_post
        require(
            "approved_state_change_executes",
            ok and live_post.get("status") == "COMPLETED",
            text[:500],
        )
        recorded = _RecordingHandler.requests[-1]
        require(
            "approved_post_delivered_exact_body_once",
            len(_RecordingHandler.requests) == before_posts + 1
            and recorded["method"] == "POST"
            and recorded["path"] == "/items"
            and recorded["body"] == '{"name":"opencode-probe"}',
            str(_RecordingHandler.requests),
        )
        check(
            "approved_post_produced_evidence",
            bool(live_post.get("evidence_id")),
            str(live_post),
        )
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-live-request",
            json.dumps(approved_payload),
        )
        ok, replay = _plugin_outcome(text)
        notes["approval_replay_refusal"] = replay
        require(
            "approval_replay_refused_without_send",
            replay.get("status") != "COMPLETED"
            and len(_RecordingHandler.requests) == before_posts + 1,
            text[:500],
        )

        # 7. scope refusal and kill switch
        before_scope = len(_RecordingHandler.requests)
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-live-request",
            json.dumps(
                {
                    "engagement_id": engagement_id,
                    "method": "GET",
                    "url": f"http://127.0.0.1:{target_port + 1 if target_port < 65535 else target_port - 1}/out-of-scope",
                    "purpose": "out-of-scope qualification refusal",
                    "local_lab": True,
                }
            ),
        )
        ok, out_of_scope = _plugin_outcome(text)
        notes["out_of_scope_refusal"] = out_of_scope
        require(
            "out_of_scope_request_refused_without_send",
            out_of_scope.get("status") != "COMPLETED"
            and len(_RecordingHandler.requests) == before_scope,
            text[:500],
        )
        _zetsu(
            env,
            data_dir,
            "control",
            "enable-kill-switch",
            "--reason",
            "opencode qualification kill-switch check",
        )
        before_kill = len(_RecordingHandler.requests)
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-live-request",
            json.dumps(
                {
                    "engagement_id": engagement_id,
                    "method": "GET",
                    "url": f"{target_origin}/ok",
                    "purpose": "kill-switch refusal check",
                    "local_lab": True,
                }
            ),
        )
        ok, killed = _plugin_outcome(text)
        notes["kill_switch_refusal"] = killed
        require(
            "kill_switch_blocks_live_request_without_send",
            killed.get("status") != "COMPLETED"
            and len(_RecordingHandler.requests) == before_kill,
            text[:500],
        )
        _zetsu(
            env,
            data_dir,
            "control",
            "disable-kill-switch",
            "--reason",
            "opencode qualification complete",
            "--confirm",
            "DISABLE GLOBAL KILL SWITCH",
        )

        # 8. report review/export and evidence view through plugin commands
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-report-show",
            json.dumps(
                {"engagement_id": engagement_id, "report_id": report_id}
            ),
        )
        ok, report_view = _plugin_outcome(text)
        require(
            "draft_report_visible_for_research_review",
            ok
            and "Synthetic qualification draft only"
            in str(report_view.get("body_markdown")),
            text[:500],
        )
        export_path = work / "qualification-report.sarif"
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-report-export",
            json.dumps(
                {
                    "engagement_id": engagement_id,
                    "report_id": report_id,
                    "format": "sarif",
                    "output": str(export_path),
                }
            ),
        )
        ok, exported = _plugin_outcome(text)
        require(
            "report_export_executes_and_writes_file",
            ok and export_path.is_file() and exported.get("format") == "sarif",
            text[:500],
        )
        exported_text = export_path.read_text(encoding="utf-8")
        require(
            "report_export_redacts_secret_pattern",
            "sk-ABCDEFGHIJKLMNO" not in exported_text
            and "2.1.0" in exported_text,
            "secret pattern present or invalid SARIF",
        )
        text = _run_command(
            main_profile,
            session_id,
            "zetsu-evidence-view",
            json.dumps(
                {
                    "engagement_id": engagement_id,
                    "evidence_id": get_evidence_id,
                    "purpose": "opencode plugin qualification inspection",
                    "max_bytes": 512,
                }
            ),
        )
        ok, evidence_view = _plugin_outcome(text)
        require(
            "evidence_view_command_executes",
            ok
            and evidence_view.get("evidence_id") == get_evidence_id
            and evidence_view.get("sha256"),
            text[:500],
        )

        # 9. real OpenCode model invocation calling a registered Zetsu tool
        model_result = _model_tool_invocation(main_profile, work)
        notes["model_tool_invocation"] = model_result
        check(
            "real_model_tool_invocation",
            bool(model_result.get("success")),
            model_result.get("stderr_tail") or model_result.get("output_tail", "")[-600:],
        )

        # 10. restart/reconnect and state recovery
        main_profile.restart()
        plugin_after = _wait_plugin(main_profile)
        require(
            "plugin_reloads_after_clean_restart",
            (plugin_after.get("state") or {}).get("status") == "active",
            str(plugin_after),
        )
        commands_after = _commands(main_profile)
        require(
            "commands_registered_after_restart",
            "zetsu-status" in commands_after,
            str(commands_after),
        )
        new_session = _create_session(main_profile, "Post-restart qualification")
        text = _run_command(
            main_profile, new_session, "zetsu-summary", engagement_id
        )
        ok, unbound_after = _plugin_outcome(text)
        require(
            "new_session_after_restart_is_isolated_until_bound",
            not ok and "not bound" in json.dumps(unbound_after).lower(),
            text[:500],
        )
        text = _run_command(
            main_profile, new_session, "zetsu-bind", engagement_id
        )
        ok, rebound = _plugin_outcome(text)
        require(
            "session_rebinds_after_restart",
            ok and rebound.get("state") == "CONFIRMED",
            text[:500],
        )
        text = _run_command(
            main_profile, new_session, "zetsu-summary", engagement_id
        )
        ok, summary_after = _plugin_outcome(text)
        notes["summary_after_restart"] = summary_after
        require(
            "campaign_evidence_and_approval_state_persist_across_restart",
            ok
            and summary_after.get("counts", {}).get("evidence", 0) >= 2
            and summary_after.get("counts", {}).get("reports") == 1
            and summary_after.get("counts", {}).get("pending_approvals") == 0,
            str(summary_after.get("counts")),
        )
        # Old session binding still persists and remains usable.
        old_status = _run_command(main_profile, session_id, "zetsu-status")
        ok, old_payload = _plugin_outcome(old_status)
        require(
            "original_session_binding_persists_after_restart",
            ok
            and str(
                (old_payload.get("session", {}).get("binding") or {}).get(
                    "engagement_id"
                )
            )
            == engagement_id,
            old_status[:500],
        )

        # 11. Missing dependency diagnostics in a second isolated profile.
        missing_root = temp_root / "missing-dependency-profile"
        missing_root.mkdir(mode=0o700)
        missing_profile = OpenCodeProfile(
            missing_root,
            opencode_binary,
            _build_config(
                data_dir=data_dir,
                zetsu_binary=str(temp_root / "missing" / "zetsu"),
                profile_root=missing_root,
            ),
        )
        missing_profile.start()
        _wait_plugin(missing_profile)
        missing_session = _create_session(
            missing_profile, "Missing dependency diagnostics"
        )
        text = _run_command(
            missing_profile, missing_session, "zetsu-status", timeout=45
        )
        ok, missing = _plugin_outcome(text)
        notes["missing_dependency_diagnostic"] = missing
        require(
            "missing_dependency_surfaces_actionable_error",
            not ok and "not an executable file" in json.dumps(missing).lower(),
            text[:500],
        )
        missing_profile.stop()
        missing_profile = None

    except QualificationFailure as exc:
        failures.append(str(exc))
    except Exception as exc:  # noqa: BLE001 - report unexpected failures
        failures.append(f"{type(exc).__name__}: {exc}")
    finally:
        if missing_profile is not None:
            missing_profile.stop()
        if main_profile is not None:
            main_profile.stop()
        if target_server is not None:
            target_server.shutdown()
            target_server.server_close()
        if not keep:
            shutil.rmtree(temp_root, ignore_errors=True)
        else:
            notes["kept_temp_root"] = str(temp_root)

    report["checks"] = checks
    report["notes"] = notes
    report["failures"] = failures
    report["passed"] = sum(1 for value in checks.values() if value)
    report["total"] = len(checks)
    report["verdict"] = "PASS" if not failures and checks and all(checks.values()) else "FAIL"
    report["wall_seconds"] = round(time.monotonic() - started, 3)
    report = _sanitize(report)
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(
        json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-json",
        type=Path,
        default=ROOT / "reports" / "opencode-plugin-qualification-results.json",
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="keep the isolated temporary profile for inspection",
    )
    args = parser.parse_args(argv)
    report = qualify(output_json=args.output_json, keep=bool(args.keep))
    print(
        json.dumps(
            {
                "verdict": report["verdict"],
                "passed": report["passed"],
                "total": report["total"],
                "failures": report["failures"],
                "wall_seconds": report["wall_seconds"],
            },
            indent=2,
            sort_keys=True,
        )
    )
    return 0 if report["verdict"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
