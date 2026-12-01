"""Authenticated encryption for Evidence at rest.

Uses AES-256-GCM from the vetted ``cryptography`` package. The encryption key is
created locally with owner-only permissions and never committed. Plaintext is
hashed for integrity before encryption; the stored artifact contains a version
marker, a random nonce, and the authenticated ciphertext.

This module performs no network or key-escrow operation. Key rotation and
hardware-backed key storage remain future work.
"""
from __future__ import annotations

import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from research_core.store import EvidenceStore, _require_private_path

_MAGIC = b"ZETSENC1"
_NONCE_BYTES = 12
_KEY_BYTES = 32


class EvidenceEncryptionUnavailable(RuntimeError):
    """Raised when secure Evidence encryption cannot be initialised."""


class EvidenceKeyManager:
    """Creates and loads the local Evidence encryption key."""

    def __init__(self, directory: Path):
        self.directory = Path(directory).expanduser().resolve()

    def load_or_create(self) -> bytes:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _require_private_path(self.directory, "Evidence key directory", directory=True)
        key_path = self.directory / "evidence.key"
        if key_path.is_symlink():
            raise PermissionError("Evidence key file must not be a symlink")
        if key_path.exists():
            _require_private_path(key_path, "Evidence key file", directory=False)
            key = key_path.read_bytes()
            if len(key) != _KEY_BYTES:
                raise EvidenceEncryptionUnavailable("Evidence key has an invalid length")
            return key
        key = os.urandom(_KEY_BYTES)
        descriptor = os.open(
            key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(key)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            key_path.unlink(missing_ok=True)
            raise
        return key


class EncryptedEvidenceStore(EvidenceStore):
    """EvidenceStore variant that encrypts artifacts with AES-256-GCM."""

    def __init__(self, root: Path, store, key_manager: EvidenceKeyManager):
        super().__init__(root, store)
        self._key = key_manager.load_or_create()
        self._aead = AESGCM(self._key)

    def _encode_record(self, raw_bytes: bytes) -> tuple[bytes, dict[str, object]]:
        nonce = os.urandom(_NONCE_BYTES)
        ciphertext = self._aead.encrypt(nonce, raw_bytes, _MAGIC)
        return _MAGIC + nonce + ciphertext, {
            "at_rest_encryption": "AES-256-GCM",
            "encryption_key_version": 1,
        }

    def _decode_record(self, stored_bytes: bytes) -> bytes:
        if not stored_bytes.startswith(_MAGIC):
            # Backward-compatible read of legacy plaintext artifacts.
            return stored_bytes
        payload = stored_bytes[len(_MAGIC):]
        if len(payload) <= _NONCE_BYTES:
            raise ValueError("Encrypted Evidence artifact is truncated")
        nonce = payload[:_NONCE_BYTES]
        ciphertext = payload[_NONCE_BYTES:]
        return self._aead.decrypt(nonce, ciphertext, _MAGIC)
