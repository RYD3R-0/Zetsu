"""Client for the local authorization broker process."""
from __future__ import annotations

import base64
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from research_core.authority import operation_fingerprint
from research_core.domain import OperationIntent


class BrokerUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class SignedPermit:
    payload: dict[str, object]
    signature: str
    public_key: str

    def verify(self, intent: OperationIntent, *, operation_id: str) -> None:
        try:
            public = Ed25519PublicKey.from_public_bytes(
                base64.b64decode(self.public_key)
            )
            public.verify(
                base64.b64decode(self.signature),
                json.dumps(
                    self.payload, sort_keys=True, separators=(",", ":")
                ).encode("utf-8"),
            )
        except (InvalidSignature, ValueError) as exc:
            raise PermissionError("Broker permit signature is invalid") from exc
        if self.payload["operation_id"] != operation_id:
            raise PermissionError("Broker permit belongs to another operation")
        if self.payload["engagement_id"] != intent.engagement_id:
            raise PermissionError("Broker permit belongs to another Engagement")
        if self.payload["fingerprint"] != operation_fingerprint(intent):
            raise PermissionError("Broker permit does not match the intent")
        if str(self.payload.get("operation_class", "")) != intent.operation_class.value:
            raise PermissionError("Broker permit operation class does not match the intent")
        if int(self.payload["expires_at"]) < int(time.time()):
            raise PermissionError("Broker permit has expired")
        if str(self.payload.get("graphql_operation_sha256", "")):
            from urllib.parse import urlparse

            from research_core.graphql_protocol import validate_graphql_intent

            if intent.method.upper() != "POST" or urlparse(intent.url).path != "/graphql":
                raise PermissionError("Broker permit classification is not applicable")
            descriptor = validate_graphql_intent(intent)
            if self.payload["graphql_operation_sha256"] != descriptor.document_sha256:
                raise PermissionError(
                    "Broker permit GraphQL classification does not match the intent"
                )


class BrokerClient:
    def __init__(self, database_path: Path | None = None):
        self.database_path = Path(database_path) if database_path is not None else None
        self._temporary = tempfile.TemporaryDirectory(prefix="zetsu-broker-")
        self.socket_path = Path(self._temporary.name) / "broker.sock"
        self.process: subprocess.Popen | None = None
        self.token = ""
        self.public_key = ""

    def start(self) -> None:
        if self.process is not None:
            return
        command = [
            sys.executable,
            "-m",
            "research_core.broker_process",
            "--socket",
            str(self.socket_path),
        ]
        # The broker must not outlive this process. Passing our own pid lets it notice
        # we are gone; without it, a client that exits without calling stop() leaks a
        # broker holding a private key and a socket. Seventeen had accumulated here.
        command.extend(["--parent-pid", str(os.getpid())])
        if self.database_path is not None:
            command.extend(["--db", str(self.database_path)])
        # The broker is launched as ``python -m research_core.broker_process``.
        # Callers that run a script with the package only on in-process
        # ``sys.path`` (for example ``python scripts/verify_engines.py`` after
        # its own path setup) do not necessarily export PYTHONPATH. Without
        # this explicit package path the child cannot import the module, the
        # broker fails closed and every mock operation loses its Evidence.
        child_env = os.environ.copy()
        package_parent = str(Path(__file__).resolve().parent.parent)
        existing_pythonpath = child_env.get("PYTHONPATH", "")
        child_env["PYTHONPATH"] = (
            package_parent
            + (os.pathsep + existing_pythonpath if existing_pythonpath else "")
        )
        self.process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=child_env,
        )
        assert self.process.stdout is not None
        line = self.process.stdout.readline().strip()
        try:
            ready = json.loads(line)
        except json.JSONDecodeError as exc:
            self.stop()
            raise BrokerUnavailable("Broker did not become ready") from exc
        if ready.get("status") != "ready":
            self.stop()
            raise BrokerUnavailable("Broker failed to start")
        self.token = Path(ready["token_path"]).read_text(encoding="utf-8")
        self.public_key = str(ready["public_key"])

    def authorize(
        self,
        intent: OperationIntent,
        *,
        operation_id: str,
        approval_id: str | None = None,
        database_path: Path | str | None = None,
    ) -> SignedPermit:
        if self.process is None:
            raise BrokerUnavailable("Broker is not running")
        if self.process.poll() is not None:
            raise BrokerUnavailable("Broker process has exited")
        request = {
            "token": self.token,
            "operation_id": operation_id,
            "approval_id": approval_id,
            "database_path": str(database_path or self.database_path or ""),
            "intent": {
                "engagement_id": intent.engagement_id,
                "method": intent.method,
                "url": intent.url,
                "operation_class": intent.operation_class.value,
                "purpose": intent.purpose,
                "account_context": intent.account_context,
                "variation": intent.variation,
                "session_id": intent.session_id,
                "agent_role": intent.agent_role,
                "idempotency_key": intent.idempotency_key,
                "request_headers": [list(pair) for pair in intent.request_headers],
                "protocol": intent.protocol,
            },
        }
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(5.0)
                client.connect(str(self.socket_path))
                client.sendall(
                    json.dumps(request, sort_keys=True).encode("utf-8") + b"\n"
                )
                response = b""
                while not response.endswith(b"\n"):
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    response += chunk
        except OSError as exc:
            raise BrokerUnavailable("Broker IPC is unavailable") from exc
        document = json.loads(response.decode("utf-8") or "{}")
        if "denied" in document:
            raise PermissionError(str(document["denied"]))
        permit = SignedPermit(
            payload=dict(document["permit"]),
            signature=str(document["signature"]),
            public_key=str(document["public_key"]),
        )
        permit.verify(intent, operation_id=operation_id)
        return permit

    def stop(self) -> None:
        if self.process is not None:
            process = self.process
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    stream.close()
            self.process = None
        self._temporary.cleanup()


_BROKER_LOCK = __import__("threading").RLock()
_BROKER_CLIENT: BrokerClient | None = None
_ATEXIT_REGISTERED = False


def get_broker_client() -> BrokerClient:
    global _BROKER_CLIENT, _ATEXIT_REGISTERED
    with _BROKER_LOCK:
        if not _ATEXIT_REGISTERED:
            import atexit

            atexit.register(shutdown_broker_client)
            _ATEXIT_REGISTERED = True
        stale = (
            _BROKER_CLIENT is None
            or _BROKER_CLIENT.process is None
            or _BROKER_CLIENT.process.poll() is not None
        )
        if stale:
            if _BROKER_CLIENT is not None:
                _BROKER_CLIENT.stop()
            client = BrokerClient()
            client.start()
            _BROKER_CLIENT = client
        return _BROKER_CLIENT


def restart_broker_client() -> BrokerClient:
    global _BROKER_CLIENT
    with _BROKER_LOCK:
        if _BROKER_CLIENT is not None:
            _BROKER_CLIENT.stop()
        _BROKER_CLIENT = None
        return get_broker_client()


def shutdown_broker_client() -> None:
    global _BROKER_CLIENT
    with _BROKER_LOCK:
        if _BROKER_CLIENT is not None:
            _BROKER_CLIENT.stop()
            _BROKER_CLIENT = None
