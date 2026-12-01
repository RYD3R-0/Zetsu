"""Encrypted Evidence backup and restore.

The backup is a local passphrase-protected AES-256-GCM package. It contains
plaintext evidence payloads inside the encrypted package, so the package file is
owner-only and must be protected. Restore verifies every SHA-256 before saving
new evidence records.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from research_core.store import EvidenceStore, Store

_MAGIC = b"ZETSBK1"
_SALT_BYTES = 16
_NONCE_BYTES = 12


def _derive(passphrase: str, salt: bytes) -> bytes:
    if len(passphrase) < 12:
        raise ValueError("Backup passphrase must be at least 12 characters")
    return hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), salt, 200_000, dklen=32
    )


class EvidenceBackup:
    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def backup(
        self,
        engagement_id: str,
        output_path: Path,
        *,
        passphrase: str,
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Backup Engagement does not exist")
        entries = []
        for record in self.store.list_evidence(engagement_id):
            raw = self.evidence_store.read_verified(
                str(record["evidence_id"]),
                accessor="evidence-backup",
                purpose="encrypted-backup",
            )
            entries.append(
                {
                    "evidence_id": record["evidence_id"],
                    "evidence_type": record["evidence_type"],
                    "sha256": record["sha256"],
                    "metadata": json.loads(str(record["metadata_json"])),
                    "payload": base64.b64encode(raw).decode("ascii"),
                }
            )
        document = {
            "format": "zetsu-evidence-backup-v1",
            "engagement_id": engagement_id,
            "entries": entries,
        }
        salt = os.urandom(_SALT_BYTES)
        nonce = os.urandom(_NONCE_BYTES)
        key = _derive(passphrase, salt)
        ciphertext = AESGCM(key).encrypt(
            nonce, json.dumps(document, sort_keys=True).encode("utf-8"), _MAGIC
        )
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(_MAGIC + salt + nonce + ciphertext)
            stream.flush()
            os.fsync(stream.fileno())
        return {
            "backup_path": str(output),
            "engagement_id": engagement_id,
            "entries": len(entries),
            "encrypted": True,
        }

    def restore(
        self,
        backup_path: Path,
        *,
        passphrase: str,
        target_engagement_id: str,
    ) -> dict[str, object]:
        blob = Path(backup_path).read_bytes()
        if not blob.startswith(_MAGIC):
            raise ValueError("Unrecognized Evidence backup format")
        payload = blob[len(_MAGIC):]
        if len(payload) <= _SALT_BYTES + _NONCE_BYTES:
            raise ValueError("Evidence backup is truncated")
        salt = payload[:_SALT_BYTES]
        nonce = payload[_SALT_BYTES:_SALT_BYTES + _NONCE_BYTES]
        ciphertext = payload[_SALT_BYTES + _NONCE_BYTES:]
        key = _derive(passphrase, salt)
        try:
            plaintext = AESGCM(key).decrypt(nonce, ciphertext, _MAGIC)
        except Exception as exc:
            raise ValueError("Evidence backup decryption failed") from exc
        document = json.loads(plaintext.decode("utf-8"))
        if document.get("format") != "zetsu-evidence-backup-v1":
            raise ValueError("Unsupported Evidence backup version")
        restored: list[str] = []
        for entry in document.get("entries", []):
            raw = base64.b64decode(str(entry["payload"]))
            if hashlib.sha256(raw).hexdigest() != entry["sha256"]:
                raise ValueError("Evidence backup entry failed integrity verification")
            evidence_id, digest = self.evidence_store.save(
                engagement_id=target_engagement_id,
                evidence_type=str(entry["evidence_type"]),
                raw_bytes=raw,
                metadata={**entry.get("metadata", {}), "restored_from_backup": True},
            )
            if self.evidence_store.read_verified(evidence_id) != raw:
                raise ValueError("Restored Evidence failed read-back verification")
            restored.append(evidence_id)
        return {
            "restored": len(restored),
            "evidence_ids": restored,
            "target_engagement_id": target_engagement_id,
            "integrity_verified": True,
        }
