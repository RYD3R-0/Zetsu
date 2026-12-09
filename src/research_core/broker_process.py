"""Local authorization broker process.

The broker owns the Ed25519 private key and re-runs policy/scope checks in a
separate process. It exposes only a permission-restricted Unix domain socket and
never opens a network listener. Workers receive signed permits, not the private
key.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import signal
import socket
import sys
import time
import uuid
from pathlib import Path
from urllib.parse import urlparse

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from research_core.authority import operation_fingerprint
from research_core.domain import OperationClass, OperationIntent, PolicyOutcome
from research_core.egress import is_local_mock_destination
from research_core.graphql_protocol import validate_graphql_intent
from research_core.policy import PolicyEngine
from research_core.store import Store

_PERMIT_TTL_SECONDS = 30


def _canonical(payload: dict[str, object]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="")
    parser.add_argument("--socket", required=True)
    parser.add_argument(
        "--parent-pid",
        type=int,
        default=0,
        help=(
            "exit when this process disappears; the client that spawned the broker "
            "passes its own pid so an orphaned broker cannot outlive its owner"
        ),
    )
    args = parser.parse_args(argv)
    socket_path = Path(args.socket)
    socket_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if socket_path.exists():
        socket_path.unlink()
    token = secrets.token_urlsafe(32)
    token_path = socket_path.with_suffix(socket_path.suffix + ".token")
    descriptor = os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(token)
        stream.flush()
        os.fsync(stream.fileno())

    private_key = Ed25519PrivateKey.generate()
    public_key = _b64(
        private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    )
    stores: dict[str, tuple[Store, PolicyEngine]] = {}

    def policy_for(db_path: str):
        if not db_path:
            db_path = args.db
        if not db_path:
            raise ValueError("Broker request did not provide a database path")
        if db_path not in stores:
            store = Store(db_path)
            stores[db_path] = (store, PolicyEngine(store))
        return stores[db_path]

    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(socket_path))
    os.chmod(socket_path, 0o600)
    server.listen(4)
    print(
        json.dumps(
            {
                "status": "ready",
                "socket": str(socket_path),
                "token_path": str(token_path),
                "public_key": public_key,
            }
        ),
        flush=True,
    )

    def shutdown(signum, frame):  # pragma: no cover - signal path
        server.close()
        socket_path.unlink(missing_ok=True)
        token_path.unlink(missing_ok=True)
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    _die_with_parent(args.parent_pid)

    try:
        while True:
            server.settimeout(_ACCEPT_TIMEOUT_SECONDS)
            try:
                connection, _ = server.accept()
            except socket.timeout:
                # Between connections is the only safe place to check: a timeout on an
                # idle listener is normal, not an error.
                if _parent_is_gone(args.parent_pid):
                    break
                continue
            with connection:
                request = connection.makefile("rwb", buffering=0)
                line = request.readline()
                if not line:
                    continue
                try:
                    document = json.loads(line)
                    supplied = str(document.get("token", ""))
                    if not secrets.compare_digest(supplied, token):
                        response = {"denied": "Unauthorized broker IPC token"}
                    else:
                        response = _authorize(
                            document, policy_for, private_key, public_key
                        )
                except Exception as exc:  # fail closed
                    response = {"denied": f"Broker request failed: {type(exc).__name__}"}
                request.write(_canonical(response) + b"\n")
    finally:
        server.close()
        socket_path.unlink(missing_ok=True)
        token_path.unlink(missing_ok=True)


# How long `accept` waits before re-checking the parent. Short enough that an orphaned
# broker dies promptly, long enough not to spin.
_ACCEPT_TIMEOUT_SECONDS = 2.0


def _die_with_parent(parent_pid: int) -> None:
    """Arrange for this process to die when the process that spawned it dies.

    Measured problem: seventeen broker processes were alive on this machine, the oldest
    two days old. Each was spawned by a client that exited without calling `stop()`, and
    a broker that only listens for SIGTERM never learns that nobody is coming back. They
    are not merely untidy -- each holds a generated private key and an open socket, and
    each is a process nobody is tracking.

    Two mechanisms, because they fail differently:

      * `PR_SET_PDEATHSIG` (Linux) is immediate and exact: the kernel delivers SIGTERM
        the moment the parent thread exits. It is not portable, so it is attempted and
        its absence ignored.
      * A parent-pid check is portable and catches the case `PDEATHSIG` cannot: a parent
        that is still alive as a pid but is no longer running Zetsu.

    Neither is used when no parent was declared. A broker started by hand (a test, an
    operator) has no parent to follow, and inferring one would make it die for a reason
    nobody asked for.
    """
    if parent_pid <= 0:
        return
    try:  # Linux-only; absence is not a failure
        import ctypes

        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        PR_SET_PDEATHSIG = 1
        libc.prctl(PR_SET_PDEATHSIG, signal.SIGTERM)
    except Exception:
        pass
    # If the parent had already died before prctl ran, nothing would fire; check once
    # immediately so a race at startup does not leak a process.
    if _parent_is_gone(parent_pid):
        raise SystemExit(0)


def _parent_is_gone(parent_pid: int) -> bool:
    if parent_pid <= 0:
        return False
    try:
        os.kill(parent_pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
        # Exists but is not ours to signal: still alive.
        return False
    return False


def _authorize(document, policy_for, private_key, public_key) -> dict[str, object]:
    store, policy = policy_for(str(document.get("database_path", "")))
    intent_document = document["intent"]
    intent = OperationIntent(
        str(intent_document["engagement_id"]),
        str(intent_document["method"]),
        str(intent_document["url"]),
        OperationClass(str(intent_document["operation_class"])),
        str(intent_document["purpose"]),
        account_context=str(intent_document.get("account_context", "anonymous")),
        variation=str(intent_document.get("variation", "baseline")),
        session_id=intent_document.get("session_id"),
        agent_role=intent_document.get("agent_role"),
        idempotency_key=intent_document.get("idempotency_key"),
        request_headers=tuple(
            (str(pair[0]), str(pair[1]))
            for pair in intent_document.get("request_headers", [])
        ),
        protocol=str(intent_document.get("protocol", "")),
    )
    decision = policy.evaluate(intent)
    approval_id = document.get("approval_id")
    if decision.outcome is PolicyOutcome.REQUIRE_APPROVAL and approval_id:
        approval = store.get_approval(str(approval_id))
        if (
            approval is not None
            and approval["state"] == "CONSUMED"
            and approval["operation_fingerprint"] == operation_fingerprint(intent)
            and int(approval["policy_version"]) == int(decision.policy_version or 0)
        ):
            decision = type(decision)(
                outcome=PolicyOutcome.ALLOW,
                reason="Approved operation consumed for this exact context.",
                scope_status=decision.scope_status,
                testing_eligibility=decision.testing_eligibility,
                policy_version=decision.policy_version,
                policy_snapshot_id=decision.policy_snapshot_id,
            )
    if decision.outcome is not PolicyOutcome.ALLOW:
        return {"denied": decision.reason}
    if not is_local_mock_destination(intent.url):
        return {"denied": "Destination is not a reserved local mock destination"}
    payload = {
        "permit_id": str(uuid.uuid4()),
        "operation_id": str(document["operation_id"]),
        "engagement_id": intent.engagement_id,
        "fingerprint": operation_fingerprint(intent),
        "operation_class": intent.operation_class.value,
        "protocol": intent.protocol,
        "policy_version": int(decision.policy_version or 0),
        "policy_snapshot_id": decision.policy_snapshot_id,
        "expires_at": int(time.time()) + _PERMIT_TTL_SECONDS,
        "public_key": public_key,
    }
    if intent.method.upper() == "POST" and urlparse(intent.url).path == "/graphql":
        descriptor = validate_graphql_intent(intent)
        payload["graphql_operation_sha256"] = descriptor.document_sha256
        payload["graphql_operation_type"] = descriptor.operation_type.value
        payload["graphql_root_field"] = descriptor.root_field
    signature = private_key.sign(_canonical(payload))
    return {"permit": payload, "signature": _b64(signature), "public_key": public_key}


if __name__ == "__main__":
    raise SystemExit(main())
