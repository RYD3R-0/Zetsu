"""A minimal MCP client over stdio, and nothing more.

Zetsu needs a browser. The supported way to get one is the Model Context Protocol: a
documented, versioned JSON-RPC surface that any conforming server implements. This
module speaks that protocol and nothing else -- it has no knowledge of Playwright, of
a particular server's tool names, or of where those tools live on disk.

Why a hand-written client rather than an SDK
-------------------------------------------

The dependency budget matters here. A browser engine is a large capability and an SDK
is another dependency to track, pin, and audit. The protocol this module needs is
small: `initialize`, `tools/list`, `tools/call`. Writing it makes the exact bytes
auditable and avoids adopting a package whose own dependencies would then need review.

What it deliberately does not do
--------------------------------

* **It does not discover itself.** The command to run is supplied by the caller,
  which gets it from environment discovery. A hardcoded path here would tie Zetsu to
  one machine.
* **It does not decide what a tool means.** A tool's name and schema are reported;
  whether calling it is permitted is the Tool Authority's question, answered
  elsewhere.
* **It does not retry or reconnect silently.** A transport failure surfaces. A
  browser that died mid-investigation and a browser that returned an empty page must
  not look the same.

Notifications
-------------

The server sends unsolicited `notifications/...` messages (for instance,
`notifications/tools/list_changed`). A client that reads one line per request and
assumes it is the reply will desynchronise immediately -- the first version of this
module did exactly that. Every read here skips notifications and matches on `id`.
"""
from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any

PROTOCOL_VERSION = "2024-11-05"

# A single tool call should not hang an investigation. Browser navigation against a
# slow host can take a while, so the budget is generous but finite.
DEFAULT_TIMEOUT_SECONDS = 60.0


class McpError(RuntimeError):
    """A protocol-level failure: the server is absent, died, or answered badly."""


class McpToolError(RuntimeError):
    """The server ran the tool and reported an error result."""

    def __init__(self, tool: str, message: str) -> None:
        super().__init__(f"{tool}: {message}")
        self.tool = tool


@dataclass(frozen=True)
class McpTool:
    name: str
    description: str
    input_schema: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
        }


@dataclass(frozen=True)
class McpCallResult:
    """One tool result, split into what a caller can act on."""

    tool: str
    is_error: bool
    text: str
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.is_error


class McpStdioClient:
    """A synchronous MCP client over a child process's stdio.

    The client owns the process. `close()` terminates it, and a client that was never
    closed leaves a browser running, so callers should use it as a context manager.
    """

    def __init__(
        self,
        command: list[str],
        *,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
    ):
        if not command or not all(isinstance(item, str) and item for item in command):
            raise McpError("A non-empty command of strings is required")
        self.command = list(command)
        self.timeout = float(timeout)
        self._next_id = 0
        self._closed = False
        self._stderr_tail: list[str] = []
        try:
            self._process = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                env=env,
                cwd=cwd,
            )
        except OSError as exc:
            raise McpError(f"could not start the MCP server: {exc}") from exc
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._reader = threading.Thread(target=self._pump_stdout, daemon=True)
        self._reader.start()
        self._err_reader = threading.Thread(target=self._pump_stderr, daemon=True)
        self._err_reader.start()
        self.server_info: dict[str, Any] = {}
        self.capabilities: dict[str, Any] = {}

    # -- lifecycle ---------------------------------------------------------
    def __enter__(self) -> "McpStdioClient":
        try:
            self.initialize()
        except BaseException:
            # `with` only calls `__exit__` when `__enter__` succeeds. A client that
            # fails to initialise would otherwise leave the child process and its
            # pipes alive for the life of the interpreter.
            self.close()
            raise
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self._process.stdin is not None:
                self._process.stdin.close()
        except OSError:
            pass
        try:
            self._process.terminate()
            self._process.wait(timeout=5)
        except (subprocess.TimeoutExpired, OSError):
            try:
                self._process.kill()
                self._process.wait(timeout=5)
            except (subprocess.TimeoutExpired, OSError):
                pass
        # The pipes are ours. Leaving them open leaks a file descriptor per call,
        # which a test suite notices long before a user does.
        for stream in (
            self._process.stdout,
            self._process.stderr,
            self._process.stdin,
        ):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass

    # -- pumping -----------------------------------------------------------
    def _pump_stdout(self) -> None:
        stream = self._process.stdout
        if stream is None:
            self._lines.put(None)
            return
        for line in stream:
            self._lines.put(line)
        self._lines.put(None)

    def _pump_stderr(self) -> None:
        stream = self._process.stderr
        if stream is None:
            return
        for line in stream:
            # Bounded: a server that floods stderr must not grow memory without
            # limit, and the tail is only for diagnostics.
            self._stderr_tail.append(line.rstrip()[:400])
            if len(self._stderr_tail) > 40:
                self._stderr_tail.pop(0)

    def stderr_tail(self) -> str:
        return "\n".join(self._stderr_tail[-8:])

    # -- protocol ----------------------------------------------------------
    def _send(self, message: dict[str, Any]) -> None:
        if self._closed:
            raise McpError("client is closed")
        stream = self._process.stdin
        if stream is None:
            raise McpError("server stdin is closed")
        try:
            stream.write(json.dumps(message) + "\n")
            stream.flush()
        except (BrokenPipeError, ValueError, OSError) as exc:
            raise McpError(f"could not write to the MCP server: {exc}") from exc

    def _read_reply(self, request_id: int) -> dict[str, Any]:
        """Read until the reply carrying *request_id*, skipping notifications.

        The server emits `notifications/tools/list_changed` and others while a
        request is in flight. A client that returns the next line desynchronises, so
        this skips anything without a matching `id`.
        """
        deadline = time.monotonic() + self.timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise McpError(
                    f"timed out after {self.timeout:.0f}s waiting for reply "
                    f"{request_id}; server stderr: {self.stderr_tail()}"
                )
            try:
                line = self._lines.get(timeout=remaining)
            except queue.Empty:
                continue
            if line is None:
                raise McpError(
                    "MCP server exited before replying; stderr: "
                    + self.stderr_tail()
                )
            stripped = line.strip()
            if not stripped:
                continue
            try:
                message = json.loads(stripped)
            except json.JSONDecodeError:
                # Non-JSON on stdout is a protocol violation, but a server may print
                # a banner. Skip rather than fail the whole call.
                continue
            if not isinstance(message, dict):
                continue
            if message.get("id") == request_id and (
                "result" in message or "error" in message
            ):
                if "error" in message:
                    error = message["error"]
                    detail = (
                        error.get("message") if isinstance(error, dict) else str(error)
                    )
                    raise McpError(f"MCP error: {detail}")
                return message["result"]
            # A notification or a reply to something else: keep reading.

    def _call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._next_id += 1
        request_id = self._next_id
        message: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": request_id,
            "method": method,
        }
        if params is not None:
            message["params"] = params
        self._send(message)
        return self._read_reply(request_id)

    def initialize(self) -> dict[str, Any]:
        result = self._call(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "zetsu", "version": "1"},
            },
        )
        self.server_info = dict(result.get("serverInfo") or {})
        self.capabilities = dict(result.get("capabilities") or {})
        # Required by the protocol before any other request.
        self._send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return result

    def list_tools(self) -> list[McpTool]:
        result = self._call("tools/list", {})
        tools: list[McpTool] = []
        for item in result.get("tools") or []:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "").strip()
            if not name:
                continue
            schema = item.get("inputSchema")
            tools.append(
                McpTool(
                    name=name,
                    description=str(item.get("description") or ""),
                    input_schema=schema if isinstance(schema, dict) else {},
                )
            )
        return tools

    def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> McpCallResult:
        if not str(name).strip():
            raise McpError("A tool name is required")
        result = self._call(
            "tools/call",
            {"name": str(name), "arguments": dict(arguments or {})},
        )
        content = result.get("content") or []
        parts: list[str] = []
        if isinstance(content, list):
            for item in content:
                if isinstance(item, dict) and isinstance(item.get("text"), str):
                    parts.append(item["text"])
        if not parts and isinstance(result.get("structuredContent"), dict):
            parts.append(json.dumps(result["structuredContent"], sort_keys=True))
        return McpCallResult(
            tool=str(name),
            is_error=bool(result.get("isError")),
            text="\n".join(parts),
            raw=result,
        )
