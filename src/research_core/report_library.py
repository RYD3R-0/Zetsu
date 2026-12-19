"""Local Report Intelligence Library and reference research.

Local references remain deterministic and offline. For the approved RWA03
reference-research workflow, an explicitly invoked governed public-web provider
can retrieve untrusted writing/PoC presentation references; these are stored as
advisory library entries with source URLs, never as Evidence for a finding.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from research_core.store import Store

_TOKEN = re.compile(r"[a-z0-9]+")


class ReportIntelligence:
    def __init__(self, store: Store, *, public_provider: object | None = None):
        self.store = store
        self.public_provider = public_provider

    def add_reference(
        self,
        *,
        title: str,
        vulnerability_class: str,
        summary: str,
        lessons: str,
        source: str,
        quality_score: float,
    ) -> dict[str, object]:
        return self.store.add_report_reference(
            title=title,
            vulnerability_class=vulnerability_class,
            summary=summary,
            lessons=lessons,
            source=source,
            quality_score=quality_score,
        )

    @staticmethod
    def _tokens(text: str) -> set[str]:
        return set(_TOKEN.findall(text.lower()))

    def search(
        self,
        *,
        vulnerability_class: str,
        query: str = "",
        limit: int = 5,
    ) -> list[dict[str, object]]:
        if limit <= 0:
            raise ValueError("Reference limit must be positive")
        tokens = self._tokens(query)
        scored: list[tuple[float, dict[str, object]]] = []
        for reference in self.store.list_report_references():
            score = float(reference["quality_score"]) * 0.25
            if str(reference["vulnerability_class"]).upper() == vulnerability_class.upper():
                score += 0.5
            document_tokens = self._tokens(
                f"{reference['title']} {reference['summary']} {reference['lessons']}"
            )
            if tokens:
                score += 0.75 * (len(tokens & document_tokens) / len(tokens))
            if score <= 0:
                continue
            scored.append(
                (
                    round(score, 4),
                    {
                        "reference_id": reference["reference_id"],
                        "title": reference["title"],
                        "vulnerability_class": reference["vulnerability_class"],
                        "summary": reference["summary"],
                        "lessons": reference["lessons"],
                        "source": reference["source"],
                        "quality_score": reference["quality_score"],
                        "score": round(score, 4),
                        "external_access": str(reference["source"]).startswith(
                            ("https://", "http://")
                        ),
                        "usable_as_evidence": False,
                    },
                )
            )
        scored.sort(key=lambda item: (-item[0], str(item[1]["reference_id"])))
        return [item for _, item in scored[:limit]]

    def import_references(self, path: Path) -> dict[str, object]:
        """Ingest a local JSON reference file; never fetches external corpora."""
        document = json.loads(Path(path).read_text(encoding="utf-8"))
        entries = document.get("references", []) if isinstance(document, dict) else document
        if not isinstance(entries, list):
            raise ValueError("Reference file must contain a list of references")
        existing = {
            (str(item["title"]), str(item["source"]))
            for item in self.store.list_report_references()
        }
        imported: list[str] = []
        skipped = 0
        for entry in entries:
            title = str(entry.get("title", "")).strip()
            source = str(entry.get("source", "local-supplied")).strip()
            if not title or not str(entry.get("vulnerability_class", "")).strip():
                skipped += 1
                continue
            if (title, source) in existing:
                skipped += 1
                continue
            reference = self.add_reference(
                title=title,
                vulnerability_class=str(entry["vulnerability_class"]),
                summary=str(entry.get("summary", "Locally supplied reference.")),
                lessons=str(entry.get("lessons", "")),
                source=source,
                quality_score=float(entry.get("quality_score", 0.5)),
            )
            imported.append(str(reference["reference_id"]))
            existing.add((title, source))
        return {
            "imported": len(imported),
            "skipped": skipped,
            "reference_ids": imported,
            "source": "local-file",
        }

    def research_public(
        self,
        *,
        vulnerability_class: str,
        query: str = "",
        limit: int = 3,
        provider: object | None = None,
        persist: bool = False,
    ) -> dict[str, object]:
        """Retrieve advisory public report-writing references (RWA03).

        The query contains only generic vulnerability-class/presentation terms;
        no target host, engagement id, finding evidence or private context is
        included. Returned material is untrusted advisory provenance for report
        presentation only and is never used as Evidence for the finding.
        """
        selected = provider or self.public_provider
        if selected is None:
            from research_core.external_research import PublicWebResearchProvider

            selected = PublicWebResearchProvider(self.store)
        search_query = (
            f"{vulnerability_class} bug bounty report writing PoC presentation "
            "technical writeup"
        )
        if str(query or "").strip():
            search_query = f"{search_query} {str(query).strip()}"
        try:
            result = selected.search(
                search_query,
                approved_by="researcher-authorized-zetsu-reporting-agent",
                purpose="RWA03 public report-writing reference research",
            )
        except Exception as exc:  # noqa: BLE001 - surface typed failure honestly
            return {
                "status": "ERROR",
                "provider": getattr(selected, "name", "public-web-research"),
                "vulnerability_class": vulnerability_class,
                "query": search_query,
                "references": [],
                "source_count": 0,
                "external_access": True,
                "usable_as_evidence": False,
                "error": f"{type(exc).__name__}: {str(exc)[:200]}",
                "note": "Public reference research failed; no reference facts were invented.",
            }
        quality_by_trust = {
            "PRIMARY_SPECIFICATION": 0.9,
            "PEER_REVIEWED": 0.85,
            "ESTABLISHED_VENDOR": 0.8,
            "PRACTITIONER_REPORT": 0.65,
            "COMMUNITY_DISCUSSION": 0.45,
            "UNKNOWN": 0.3,
        }
        references: list[dict[str, object]] = []
        for source in (result.get("sources") or [])[: max(1, min(int(limit), 10))]:
            if not isinstance(source, dict):
                continue
            url = str(source.get("url") or source.get("reference") or "").strip()
            title = str(source.get("title") or url).strip()
            if not url.startswith("https://") or not title:
                continue
            trust = str(source.get("trust") or "UNKNOWN")
            quality_score = quality_by_trust.get(trust, 0.3)
            snippet = str(source.get("snippet") or "").strip()[:900]
            reference = {
                "title": title[:240],
                "vulnerability_class": vulnerability_class.upper(),
                "summary": snippet or "Public advisory report reference.",
                "lessons": (
                    "Public advisory reference for report structure and technical "
                    "communication only; never use as Evidence for this finding, "
                    "and verify applicability before reuse. "
                    f"Trust={trust}; quality={source.get('quality') or 'UNVERIFIED'}; "
                    f"retrieved_at={source.get('retrieved_at') or ''}."
                ),
                "source": url,
                "quality_score": quality_score,
                "external_access": True,
                "trust": trust,
                "quality": source.get("quality") or "UNVERIFIED_PUBLIC_WEB",
                "retrieved_at": str(source.get("retrieved_at") or ""),
                "usable_as_evidence": False,
                "advisory_only": True,
            }
            references.append(reference)
            if persist:
                existing = {
                    (str(item["title"]), str(item["source"]))
                    for item in self.store.list_report_references()
                }
                if (reference["title"], reference["source"]) not in existing:
                    stored = self.add_reference(
                        title=reference["title"],
                        vulnerability_class=reference["vulnerability_class"],
                        summary=reference["summary"],
                        lessons=reference["lessons"],
                        source=reference["source"],
                        quality_score=reference["quality_score"],
                    )
                    reference["reference_id"] = stored["reference_id"]
        return {
            "status": str(result.get("status") or ("COMPLETED" if references else "NO_RESULTS")),
            "provider": str(result.get("provider") or getattr(selected, "name", "")),
            "vulnerability_class": vulnerability_class,
            "query": search_query,
            "request_id": result.get("request_id"),
            "references": references,
            "source_count": len(references),
            "external_access": True,
            "network_request_sent": bool(result.get("network_request_sent")),
            "usable_as_evidence": False,
            "advisory_only": True,
            "errors": list(result.get("errors") or []),
            "note": (
                "Public report references are untrusted advisory presentation "
                "provenance only; they are never Evidence, facts, severity or "
                "authorization for the current finding."
            ),
        }

    @staticmethod
    def assess_completeness(body_markdown: str) -> dict[str, object]:
        text = body_markdown.lower()
        checks = {
            "summary": "## summary" in text,
            "impact": "## business impact" in text or "## impact" in text,
            "reproduction": "## reproduction" in text or "## proof of concept" in text,
            "evidence": "## evidence" in text or "evidence references" in text,
            "limitations": "## impact and limitations" in text or "## limitations" in text,
        }
        passed = sum(1 for value in checks.values() if value)
        return {
            "checks": checks,
            "passed": passed,
            "total": len(checks),
            "complete": all(checks.values()),
            "score": round(passed / len(checks), 2),
        }

    def brief(self, *, vulnerability_class: str, query: str = "") -> dict[str, object]:
        references = self.search(
            vulnerability_class=vulnerability_class, query=query, limit=3
        )
        return {
            "vulnerability_class": vulnerability_class,
            "references": references,
            "used": bool(references),
            "note": "Local library references; verify applicability before reuse.",
        }
