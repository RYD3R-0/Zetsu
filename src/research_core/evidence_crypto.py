"""Authenticated encryption and key lifecycle for Evidence at rest.

Uses AES-256-GCM from the vetted ``cryptography`` package. Keys are local,
owner-only files. Versioned artifacts are self-describing so interrupted key
rotation leaves a mixed but readable set; each artifact is re-encrypted
atomically.

No network or key-escrow operation is performed.
"""
from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from research_core.store import EvidenceStore, _require_private_path

_MAGIC_V1 = b"ZETSENC1"
_MAGIC_V2 = b"ZETSENC2"
_NONCE_BYTES = 12
_KEY_BYTES = 32


class EvidenceEncryptionUnavailable(RuntimeError):
    """Raised when secure Evidence encryption cannot be initialised."""


class EvidenceKeyManager:
    """Creates and loads versioned local Evidence encryption keys."""

    def __init__(self, directory: Path):
        self.directory = Path(directory).expanduser().resolve()

    def _key_path(self, version: int) -> Path:
        if version <= 0:
            raise ValueError("Key version must be positive")
        return (
            self.directory / "evidence.key"
            if version == 1
            else self.directory / f"evidence.key.v{version}"
        )

    def _load_existing(self, path: Path) -> bytes:
        if path.is_symlink():
            raise PermissionError("Evidence key file must not be a symlink")
        _require_private_path(path, "Evidence key file", directory=False)
        key = path.read_bytes()
        if len(key) != _KEY_BYTES:
            raise EvidenceEncryptionUnavailable("Evidence key has an invalid length")
        return key

    def _create(self, path: Path) -> bytes:
        key = os.urandom(_KEY_BYTES)
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(key)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return key

    def get_key(self, version: int) -> bytes:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _require_private_path(self.directory, "Evidence key directory", directory=True)
        path = self._key_path(version)
        if path.exists():
            return self._load_existing(path)
        return self._create(path)

    def load_or_create(self) -> bytes:
        return self.get_key(1)

    def latest_version(self) -> int:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _require_private_path(self.directory, "Evidence key directory", directory=True)
        versions = [1] if (self.directory / "evidence.key").exists() else []
        for path in self.directory.glob("evidence.key.v*"):
            suffix = path.name.split(".v", 1)[1]
            if suffix.isdigit():
                versions.append(int(suffix))
        if not versions:
            return 1
        return max(versions)

    def create_next_key(self) -> tuple[int, bytes]:
        version = self.latest_version() + 1
        return version, self.get_key(version)


class EncryptedEvidenceStore(EvidenceStore):
    """Versioned AES-256-GCM Evidence store."""

    def __init__(self, root: Path, store, key_manager: EvidenceKeyManager):
        super().__init__(root, store)
        self.key_manager = key_manager
        self.key_version = key_manager.latest_version()
        self._aead = AESGCM(key_manager.get_key(self.key_version))

    def set_key_version(self, version: int) -> None:
        self.key_version = version
        self._aead = AESGCM(self.key_manager.get_key(version))

    @staticmethod
    def _v2_header(version: int) -> bytes:
        return _MAGIC_V2 + version.to_bytes(2, "big")

    def _encode_record(self, raw_bytes: bytes) -> tuple[bytes, dict[str, object]]:
        header = self._v2_header(self.key_version)
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = self._aead.encrypt(nonce, raw_bytes, header)
        return header + nonce + ciphertext, {
            "at_rest_encryption": "AES-256-GCM",
            "encryption_key_version": self.key_version,
        }

    def _decode_record(self, stored_bytes: bytes) -> bytes:
        if stored_bytes.startswith(_MAGIC_V2):
            if len(stored_bytes) < len(_MAGIC_V2) + 2 + _NONCE_BYTES:
                raise ValueError("Encrypted Evidence artifact is truncated")
            version = int.from_bytes(stored_bytes[len(_MAGIC_V2):len(_MAGIC_V2) + 2], "big")
            header = stored_bytes[:len(_MAGIC_V2) + 2]
            payload = stored_bytes[len(header):]
            nonce = payload[:_NONCE_BYTES]
            ciphertext = payload[_NONCE_BYTES:]
            return AESGCM(self.key_manager.get_key(version)).decrypt(
                nonce, ciphertext, header
            )
        if stored_bytes.startswith(_MAGIC_V1):
            payload = stored_bytes[len(_MAGIC_V1):]
            if len(payload) <= _NONCE_BYTES:
                raise ValueError("Encrypted Evidence artifact is truncated")
            nonce = payload[:_NONCE_BYTES]
            ciphertext = payload[_NONCE_BYTES:]
            return AESGCM(self.key_manager.get_key(1)).decrypt(
                nonce, ciphertext, _MAGIC_V1
            )
        # Backward-compatible read of legacy plaintext artifacts.
        return stored_bytes

    def reencrypt_evidence(self, evidence_id: str, target_version: int) -> str:
        record = self.store.get_evidence(evidence_id)
        if record is None:
            raise KeyError("Evidence record does not exist")
        relative = Path(str(record["artifact_path"]))
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Unsafe evidence artifact reference")
        artifact = (self.root / relative).resolve()
        if self.root not in artifact.parents:
            raise ValueError("Evidence artifact escaped its storage root")
        stored = artifact.read_bytes()
        plaintext = self._decode_record(stored)
        header = self._v2_header(target_version)
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = AESGCM(self.key_manager.get_key(target_version)).encrypt(
            nonce, plaintext, header
        )
        replacement = header + nonce + ciphertext
        temporary = artifact.with_name(artifact.name + f".rotate-{os.getpid()}")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(replacement)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, artifact)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        self.store.record_event(
            str(record["engagement_id"]),
            "EVIDENCE_REENCRYPTED",
            {"evidence_id": evidence_id, "key_version": target_version},
        )
        return str(record["sha256"])

    def rotate_keys(self, engagement_id: str | None = None) -> dict[str, object]:
        target_version, _ = self.key_manager.create_next_key()
        previous = self.key_version
        self.set_key_version(target_version)
        if engagement_id is None:
            records = self.store.list_all_evidence()
        else:
            records = self.store.list_evidence(engagement_id)
        rotated: list[str] = []
        for record in records:
            self.reencrypt_evidence(str(record["evidence_id"]), target_version)
            rotated.append(str(record["evidence_id"]))
        return {
            "previous_version": previous,
            "target_version": target_version,
            "rotated": len(rotated),
            "evidence_ids": rotated,
        }
