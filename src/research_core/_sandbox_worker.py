"""Isolated mock worker.

Runs with ``python -I -S`` in a temporary directory and communicates only over
stdin/stdout. It imports no network, browser, socket, or subprocess client.
"""
from __future__ import annotations

import json
import os
import sys


def _netns_inode() -> int | None:
    try:
        return os.stat("/proc/self/ns/net").st_ino
    except OSError:
        return None


def _process_status() -> dict[str, object]:
    status: dict[str, object] = {}
    try:
        with open("/proc/self/status", encoding="utf-8") as stream:
            for line in stream:
                if line.startswith(("NoNewPrivs:", "Seccomp:", "CapEff:")):
                    key, value = line.split(":", 1)
                    status[key.lower()] = value.strip()
    except OSError:
        pass
    try:
        status["open_fds"] = len(os.listdir("/proc/self/fd"))
    except OSError:
        status["open_fds"] = None
    try:
        status["cwd"] = os.getcwd()
    except OSError:
        status["cwd"] = None
    status["uid"] = os.getuid()
    return status


def _http(intent: dict) -> tuple[dict, dict]:
    return (
        {"method": intent["method"], "url": intent["url"]},
        {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": '{"fixture":"mock-runtime","network":"not-used"}',
        },
    )


def _access_control(intent: dict) -> tuple[dict, dict]:
    alternate = intent.get("variation") == "alternate-account"
    body = {
        "fixture": "mock-access-control",
        "account": "account-b" if alternate else "account-a",
        "record_owner": "account-b" if alternate else "account-a",
        "simulated_boundary_failure": alternate,
    }
    return (
        {
            "method": intent["method"],
            "url": intent["url"],
            "account_context": intent.get("account_context"),
            "variation": intent.get("variation"),
        },
        {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": json.dumps(body, sort_keys=True),
        },
    )


def _browser(intent: dict) -> tuple[dict, dict]:
    return (
        {"navigation": intent["url"], "runtime": "mock-browser"},
        {
            "status": 200,
            "dom": "<html><title>Mock Browser Fixture</title><body>deterministic</body></html>",
            "network": "not-used",
        },
    )


def _tool(intent: dict) -> tuple[dict, dict]:
    return (
        {"tool_target": intent["url"], "runtime": "mock-tool"},
        {"status": 200, "output": "deterministic mock tool output", "network": "not-used"},
    )


def _script(intent: dict) -> tuple[dict, dict]:
    return (
        {"script_target": intent["url"], "runtime": "mock-script"},
        {
            "status": 200,
            "stdout": "deterministic mock script output",
            "exit_code": 0,
            "network": "not-used",
        },
    )


_HANDLERS = {
    "mock.http": _http,
    "mock.access_control": _access_control,
    "mock.browser": _browser,
    "mock.tool": _tool,
    "mock.script": _script,
}


def main() -> int:
    try:
        request = json.load(sys.stdin)
        kind = str(request["kind"])
        intent = dict(request["intent"])
        handler = _HANDLERS.get(kind)
        if handler is None:
            raise ValueError("Unknown mock kind")
        exchange_request, response = handler(intent)
    except Exception as exc:
        print(json.dumps({"error": type(exc).__name__, "message": str(exc)}))
        return 2
    print(
        json.dumps(
            {
                "request": exchange_request,
                "response": response,
                "sandbox": {
                    "worker": "local-process",
                    "netns_inode": _netns_inode(),
                    "environment_scrubbed": True,
                    **_process_status(),
                },
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
