"""Protected, audited Evidence viewing and redacted export."""
from __future__ import annotations

import html
import json
import re
from pathlib import Path

from research_core.access_control import EvidenceAccessController, PrincipalRegistry
from research_core.store import Store

_SECRET_PATTERNS = (
    re.compile(r"(?i)(authorization:\s*bearer\s+)([A-Za-z0-9._~-]{8,})"),
    re.compile(r"(?i)((?:token|access_token|code|session|sessionid)=)([A-Za-z0-9%._~-]{8,})"),
    re.compile(r"(?i)((?:set-cookie|cookie):\s*)([^\r\n]+)"),
    re.compile(r"([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})"),
)


def redact_text(text: str) -> str:
    redacted = text
    redacted = _SECRET_PATTERNS[0].sub(r"\1[REDACTED]", redacted)
    redacted = _SECRET_PATTERNS[1].sub(r"\1[REDACTED]", redacted)
    redacted = _SECRET_PATTERNS[2].sub(r"\1[REDACTED]", redacted)
    redacted = _SECRET_PATTERNS[3].sub(r"[REDACTED_EMAIL]", redacted)
    return redacted


class EvidenceViewer:
    def __init__(
        self,
        store: Store,
        evidence_store: object,
        access: EvidenceAccessController,
        registry: PrincipalRegistry,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.access = access
        self.registry = registry

    def view(
        self,
        *,
        principal_id: str,
        evidence_id: str,
        purpose: str,
        offset: int = 0,
        max_bytes: int = 4096,
        redact: bool = True,
    ) -> dict[str, object]:
        if offset < 0 or max_bytes <= 0:
            raise ValueError("Invalid Evidence view window")
        raw = self.access.read(
            principal_id=principal_id,
            evidence_id=evidence_id,
            purpose=purpose,
        )
        record = self.store.get_evidence(evidence_id)
        chunk = raw[offset:offset + max_bytes]
        text = chunk.decode("utf-8", errors="replace")
        if redact:
            text = redact_text(text)
        return {
            "evidence_id": evidence_id,
            "engagement_id": record["engagement_id"],
            "sha256": record["sha256"],
            "total_bytes": len(raw),
            "offset": offset,
            "max_bytes": max_bytes,
            "truncated": offset + max_bytes < len(raw),
            "redacted": redact,
            "content": text,
        }

    def render_html(self, view: dict[str, object]) -> str:
        return (
            "<pre>"
            + html.escape(str(view["content"]))
            + "</pre>"
        )

    def export_redacted(
        self,
        *,
        principal_id: str,
        engagement_id: str,
        output_path: Path,
        purpose: str = "evidence-export",
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        principal = self.registry.get(principal_id)
        if principal is None:
            raise PermissionError("Unknown Evidence principal")
        if "EVIDENCE_EXPORT" not in principal.roles:
            self.store.record_event(
                engagement_id,
                "EVIDENCE_EXPORT_DENIED",
                {"principal": principal_id},
            )
            raise PermissionError("Principal lacks Evidence export permission")
        entries = []
        for record in self.store.list_evidence(engagement_id):
            view = self.view(
                principal_id=principal_id,
                evidence_id=str(record["evidence_id"]),
                purpose=purpose,
                max_bytes=64 * 1024,
            )
            entries.append(
                {
                    "evidence_id": view["evidence_id"],
                    "sha256": view["sha256"],
                    "evidence_type": record["evidence_type"],
                    "redacted": True,
                    "content": view["content"],
                }
            )
        document = {
            "engagement_id": engagement_id,
            "exported_by": principal_id,
            "redacted": True,
            "entries": entries,
        }
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(document, indent=2, sort_keys=True), encoding="utf-8")
        output.chmod(0o600)
        self.store.record_event(
            engagement_id,
            "EVIDENCE_REDACTED_EXPORTED",
            {"principal": principal_id, "entries": len(entries)},
        )
        return {
            "output_path": str(output),
            "entries": len(entries),
            "redacted": True,
        }
