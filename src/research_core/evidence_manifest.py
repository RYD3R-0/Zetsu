"""Local Evidence manifest export without raw content."""
from __future__ import annotations

import json
import os
from pathlib import Path

from research_core.store import Store


class EvidenceManifest:
    def __init__(self, store: Store):
        self.store = store

    def export(self, engagement_id: str, output_path: Path) -> Path:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        evidence = self.store.list_evidence(engagement_id)
        manifest = {
            "engagement_id": engagement_id,
            "evidence_count": len(evidence),
            "entries": [
                {
                    "evidence_id": item["evidence_id"],
                    "sha256": item["sha256"],
                    "byte_length": item["byte_length"],
                    "evidence_type": item["evidence_type"],
                    "captured_at": item["captured_at"],
                    "artifact_path": item["artifact_path"],
                }
                for item in evidence
            ],
            "note": (
                "Manifest contains metadata and hashes only; it does not include "
                "raw Evidence content or credentials."
            ),
        }
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        os.chmod(output, 0o600)
        return output
