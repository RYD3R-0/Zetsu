"""Real local process boundary for mock operation execution.

This module executes deterministic mock handlers in a separate Python process,
with a scrubbed environment, a temporary working directory, resource limits, and
a best-effort network-namespace attempt. It is used only for local mock
operations: the worker has no HTTP, browser, socket, DNS, or subprocess clients.

The network namespace cannot always be created without additional privileges.
The worker reports whether isolation was actually established so callers do not
mistake a failed namespace attempt for success.
"""
from __future__ import annotations

import ctypes
import json
import os
import platform
import resource
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from research_core.dispatch import require_dispatch_grant
from research_core.execution import RuntimeExchange

_WORKER = Path(__file__).with_name("_sandbox_worker.py")
_ALLOWED_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_KINDS = {
    "mock.http",
    "mock.access_control",
    "mock.browser",
    "mock.tool",
    "mock.script",
}


class SandboxUnavailable(RuntimeError):
    """Raised when the local process boundary cannot be established safely."""


def _parent_netns() -> int | None:
    try:
        return os.stat("/proc/self/ns/net").st_ino
    except OSError:
        return None


def _apply_seccomp_socket_filter() -> bool:
    """Best-effort seccomp filter denying socket creation in the worker."""
    if platform.machine() not in {"x86_64", "amd64"}:
        return False

    class SockFilter(ctypes.Structure):
        _fields_ = [
            ("code", ctypes.c_ushort),
            ("jt", ctypes.c_ubyte),
            ("jf", ctypes.c_ubyte),
            ("k", ctypes.c_uint32),
        ]

    class SockFprog(ctypes.Structure):
        _fields_ = [
            ("len", ctypes.c_ushort),
            ("filter", ctypes.POINTER(SockFilter)),
        ]

    # BPF: verify x86_64 arch, load syscall number, deny socket(41), allow all else.
    instructions = (SockFilter * 7)(
        SockFilter(0x20, 0, 0, 4),          # BPF_LD | BPF_W | BPF_ABS arch
        SockFilter(0x15, 1, 0, 0xC000003E), # JEQ AUDIT_ARCH_X86_64 -> +1
        SockFilter(0x06, 0, 0, 0x80000000), # KILL on unsupported arch
        SockFilter(0x20, 0, 0, 0),          # load syscall nr
        SockFilter(0x15, 0, 1, 41),         # JEQ socket -> next, else allow
        SockFilter(0x06, 0, 0, 0x00050001), # ERRNO EPERM
        SockFilter(0x06, 0, 0, 0x7FFF0000), # ALLOW
    )
    program = SockFprog(len(instructions), instructions)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        return False
    if libc.prctl(22, 2, ctypes.addressof(program), 0, 0) != 0:  # SECCOMP
        return False
    return True


def _apply_limits() -> None:
    """Child pre-exec hook: privileges, resources, fds, filesystem, netns."""
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_AS, (256 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (32, 32))
    resource.setrlimit(resource.RLIMIT_NPROC, (32, 32))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.umask(0o077)
    try:
        _apply_seccomp_socket_filter()
    except Exception:
        pass
    try:
        os.unshare(os.CLONE_NEWNET)  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        # Unprivileged namespaces may be disabled. The worker never calls a
        # network API; this only records that kernel-level egress denial was not
        # available in the current environment.
        pass


class LocalProcessBroker:
    """Executes an allowlisted mock kind in a separate, resource-limited process."""

    def __init__(
        self,
        *,
        allowed_origins: set[str] | None = None,
        timeout_seconds: float = 10.0,
        require_seccomp: bool = True,
    ):
        self.allowed_origins = set(allowed_origins or set())
        self.timeout_seconds = timeout_seconds
        self.require_seccomp = require_seccomp

    def execute(self, kind: str, intent) -> RuntimeExchange:
        require_dispatch_grant()
        if kind not in _KINDS:
            raise SandboxUnavailable(f"Unknown sandboxed operation kind: {kind}")
        # The sandbox executes read-only mock operations. Enforcing the method
        # alone was not enough: `POST`, `PUT`, `PATCH` and `DELETE` are in
        # `_ALLOWED_METHODS` so a *mock* may simulate them, but an intent that
        # declares itself STATE_CHANGING is asking for an effect this runtime
        # does not perform. Refusing the class makes the two agree instead of
        # letting a caller reach a mutating mock path by declaring a read-only
        # class while sending DELETE.
        if getattr(intent, "operation_class", None) is not None:
            from research_core.domain import OperationClass

            if intent.operation_class is not OperationClass.READ_ONLY:
                raise SandboxUnavailable(
                    "The sandbox performs read-only operations only; "
                    f"got {intent.operation_class}"
                )
        method = intent.method.upper()
        if method not in _ALLOWED_METHODS:
            raise SandboxUnavailable(f"Method is not allowed in the sandbox: {method}")
        parts = urlsplit(intent.url)
        origin = f"{parts.scheme}://{parts.netloc}"
        if self.allowed_origins and origin not in self.allowed_origins:
            raise SandboxUnavailable("Destination is not an allowed local mock origin")

        payload = json.dumps(
            {
                "kind": kind,
                "intent": {
                    "method": method,
                    "url": intent.url,
                    "account_context": intent.account_context,
                    "variation": intent.variation,
                },
            }
        )
        parent_netns = _parent_netns()
        with tempfile.TemporaryDirectory(prefix="zetsu-sandbox-") as working_dir:
            try:
                completed = subprocess.run(
                    [sys.executable, "-I", "-S", str(_WORKER)],
                    input=payload,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds,
                    env={"PATH": "/usr/bin:/bin", "PYTHONHASHSEED": "0"},
                    cwd=working_dir,
                    preexec_fn=_apply_limits,
                    close_fds=True,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                raise SandboxUnavailable(f"Sandbox process failed to run: {exc}") from exc
        if completed.returncode != 0:
            detail = (completed.stderr or "").strip().splitlines()[-1:] or ["unknown error"]
            raise SandboxUnavailable(f"Sandbox worker failed: {detail[0]}")
        try:
            output = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise SandboxUnavailable("Sandbox worker returned invalid JSON") from exc
        sandbox = output.get("sandbox", {})
        if self.require_seccomp and str(sandbox.get("seccomp", "0")) not in {"1", "2"}:
            raise SandboxUnavailable(
                "Required seccomp restriction is unavailable for this platform"
            )
        sandbox["process_boundary"] = True
        sandbox["network_namespace_isolated"] = (
            sandbox.get("netns_inode") is not None
            and parent_netns is not None
            and sandbox.get("netns_inode") != parent_netns
        )
        response = dict(output["response"])
        response["_sandbox"] = sandbox
        return RuntimeExchange(request=dict(output["request"]), response=response)


class SandboxedMockRuntime:
    """Mock runtime whose handler executes in the local process boundary."""

    def __init__(self, broker: LocalProcessBroker, *, kind: str):
        if kind not in _KINDS:
            raise ValueError("Unsupported sandboxed mock kind")
        self.broker = broker
        self.kind = kind

    def execute(self, intent) -> RuntimeExchange:
        return self.broker.execute(self.kind, intent)
