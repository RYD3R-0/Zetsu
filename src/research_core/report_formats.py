"""Native report export formats for qualified Zetsu drafts.

All exports are renderings of an existing stored report, finding and triage
record. They never execute a test, change report lifecycle, submit a report, or
read raw Evidence. Every format applies the same bounded secret redaction used
by provider/rationale surfaces so a pasted credential cannot leak through an
export convenience.

Formats:

* ``markdown`` — the stored report body with known secret patterns redacted.
* ``json`` — the stable machine summary of report/finding/triage.
* ``html`` — the self-contained, escaped HTML print view.
* ``pdf`` — a small dependency-free, ASCII-safe PDF rendering of the report.
* ``sarif`` — SARIF 2.1.0 with one rule and one result for the report.
* ``csv`` — a single-row CSV including report/finding/triage metadata and body.
* ``junit`` — a single-testcase JUnit XML suite; open findings are failures and
  rejected/duplicate reports are skipped so CI can consume the export directly.
"""
from __future__ import annotations

import csv
import html
import io
import json
import re
import textwrap
import xml.etree.ElementTree as ET
from dataclasses import dataclass

from research_core.provider_readiness import redact_secrets
from research_core.report_render import render_markdown

REPORT_FORMATS = ("markdown", "json", "html", "pdf", "sarif", "csv", "junit")
_MEDIA_TYPES = {
    "markdown": "text/markdown; charset=utf-8",
    "json": "application/json; charset=utf-8",
    "html": "text/html; charset=utf-8",
    "pdf": "application/pdf",
    "sarif": "application/sarif+json; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "junit": "application/xml; charset=utf-8",
}
_EXTENSIONS = {
    "markdown": "md",
    "json": "json",
    "html": "html",
    "pdf": "pdf",
    "sarif": "sarif",
    "csv": "csv",
    "junit": "xml",
}
_SARIF_LEVELS = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}
_RULE_CLASS = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")
_CLOSED_REPORT_LIFECYCLES = frozenset({"REJECTED", "DUPLICATE"})
_CONFIRMED_QUALIFICATIONS = frozenset(
    {"CONFIRMED", "REPORTABLE", "EXPLOITABLE", "VERIFIED"}
)


@dataclass(frozen=True)
class ReportExport:
    format: str
    content: str
    media_type: str
    extension: str


def _string(value: object) -> str:
    return str(value or "")


def _safe_text(value: object) -> str:
    return redact_secrets(_string(value))


def _safe_body(body_markdown: object) -> str:
    return _safe_text(body_markdown)


def _severity(triage: dict[str, object] | None) -> str:
    if not triage:
        return ""
    return _string(triage.get("cvss_severity")).strip().upper()


def _sarif_level(triage: dict[str, object] | None, finding: dict[str, object]) -> str:
    severity = _severity(triage)
    if severity in _SARIF_LEVELS:
        return _SARIF_LEVELS[severity]
    qualification = _string(finding.get("qualification")).strip().upper()
    if qualification in _CONFIRMED_QUALIFICATIONS:
        return "warning"
    return "note"


def _rule_id(finding: dict[str, object]) -> str:
    raw = _string(finding.get("vulnerability_class")).strip()
    if not raw:
        return "ZETSU-REPORT"
    cleaned = raw if _RULE_CLASS.fullmatch(raw) else raw.replace(" ", "-")
    cleaned = re.sub(r"[^A-Za-z0-9_.-]", "-", cleaned).strip("-") or "REPORT"
    return f"ZETSU-{cleaned[:64]}"


def _json_payload(
    report: dict[str, object],
    finding: dict[str, object],
    triage: dict[str, object] | None,
) -> dict[str, object]:
    return {
        "report_id": report["report_id"],
        "engagement_id": report["engagement_id"],
        "finding_id": report["finding_id"],
        "title": _safe_text(report["title"]),
        "lifecycle": report["lifecycle"],
        "profile": report.get("profile", "default"),
        "body_markdown": _safe_body(report["body_markdown"]),
        "finding": {
            "vulnerability_class": finding.get("vulnerability_class"),
            "qualification": finding.get("qualification"),
            "impact": _safe_text(finding.get("impact")),
        },
        "triage": (
            {
                "cvss_version": triage.get("cvss_version"),
                "cvss_vector": triage.get("cvss_vector"),
                "cvss_base_score": triage.get("cvss_base_score"),
                "cvss_severity": triage.get("cvss_severity"),
                "assessed_by": triage.get("assessed_by"),
            }
            if triage is not None
            else None
        ),
    }


def render_report_html(
    report: dict[str, object], triage: dict[str, object] | None
) -> str:
    title = html.escape(_safe_text(report.get("title") or "Zetsu report"))
    body = render_markdown(_safe_body(report.get("body_markdown")))
    triage_line = ""
    if triage:
        try:
            score = float(triage.get("cvss_base_score") or 0)
        except (TypeError, ValueError):
            score = 0.0
        triage_line = (
            "<p class=\"triage\">CVSS "
            + html.escape(_string(triage.get("cvss_version")))
            + " "
            + html.escape(f"{score:.1f}")
            + " ("
            + html.escape(_string(triage.get("cvss_severity")))
            + ") &middot; "
            + html.escape(_string(triage.get("cvss_vector")))
            + "</p>"
        )
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{title}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:920px;"
        "margin:2rem auto;padding:0 1rem;line-height:1.55;color:#111}"
        "pre{background:#f4f4f4;padding:.7rem;overflow:auto}"
        "code{background:#f4f4f4;padding:.05rem .25rem}"
        "table{border-collapse:collapse}td,th{border:1px solid #bbb;padding:.3rem}"
        "@media print{body{margin:0;max-width:none}}</style></head><body>"
        f"<h1>{title}</h1>"
        f"<p class=\"meta\">Report {html.escape(_string(report.get('report_id')))} "
        f"&middot; {html.escape(_string(report.get('lifecycle')))} "
        f"&middot; profile {html.escape(_string(report.get('profile') or 'default'))}</p>"
        f"{triage_line}<hr><div class=\"report-body\">{body}</div></body></html>"
    )


def render_sarif(
    report: dict[str, object],
    finding: dict[str, object],
    triage: dict[str, object] | None,
) -> str:
    title = _safe_text(report.get("title") or "Zetsu report")
    rule_id = _rule_id(finding)
    properties: dict[str, object] = {
        "report_id": report.get("report_id"),
        "engagement_id": report.get("engagement_id"),
        "finding_id": report.get("finding_id"),
        "lifecycle": report.get("lifecycle"),
        "profile": report.get("profile", "default"),
        "vulnerability_class": finding.get("vulnerability_class"),
        "qualification": finding.get("qualification"),
    }
    if triage:
        properties.update(
            {
                "cvss_version": triage.get("cvss_version"),
                "cvss_vector": triage.get("cvss_vector"),
                "cvss_base_score": triage.get("cvss_base_score"),
                "cvss_severity": triage.get("cvss_severity"),
            }
        )
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Zetsu",
                        "informationUri": "https://github.com/zetsu",
                        "rules": [
                            {
                                "id": rule_id,
                                "name": _string(
                                    finding.get("vulnerability_class") or rule_id
                                ),
                                "shortDescription": {"text": title},
                                "properties": properties,
                            }
                        ],
                    }
                },
                "automationDetails": {
                    "id": (
                        "zetsu/"
                        + _string(report.get("engagement_id") or "local")
                        + "/"
                        + _string(report.get("report_id") or "report")
                    )
                },
                "results": [
                    {
                        "ruleId": rule_id,
                        "level": _sarif_level(triage, finding),
                        "message": {"text": _safe_body(report.get("body_markdown"))},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": "zetsu://reports/"
                                        + _string(report.get("report_id"))
                                    }
                                }
                            }
                        ],
                        "properties": properties,
                    }
                ],
            }
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def render_csv(
    report: dict[str, object],
    finding: dict[str, object],
    triage: dict[str, object] | None,
) -> str:
    fields = [
        "report_id",
        "engagement_id",
        "finding_id",
        "title",
        "lifecycle",
        "profile",
        "vulnerability_class",
        "qualification",
        "impact",
        "cvss_version",
        "cvss_vector",
        "cvss_base_score",
        "cvss_severity",
        "assessed_by",
        "body_markdown",
    ]
    row = {
        "report_id": report.get("report_id"),
        "engagement_id": report.get("engagement_id"),
        "finding_id": report.get("finding_id"),
        "title": _safe_text(report.get("title")),
        "lifecycle": report.get("lifecycle"),
        "profile": report.get("profile", "default"),
        "vulnerability_class": finding.get("vulnerability_class"),
        "qualification": finding.get("qualification"),
        "impact": _safe_text(finding.get("impact")),
        "cvss_version": triage.get("cvss_version") if triage else "",
        "cvss_vector": triage.get("cvss_vector") if triage else "",
        "cvss_base_score": triage.get("cvss_base_score") if triage else "",
        "cvss_severity": triage.get("cvss_severity") if triage else "",
        "assessed_by": triage.get("assessed_by") if triage else "",
        "body_markdown": _safe_body(report.get("body_markdown")),
    }
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=fields)
    writer.writeheader()
    writer.writerow(row)
    return buffer.getvalue()


def render_junit(
    report: dict[str, object],
    finding: dict[str, object],
    triage: dict[str, object] | None,
) -> str:
    title = _safe_text(report.get("title") or "Zetsu report")
    lifecycle = _string(report.get("lifecycle")).upper()
    severity = _severity(triage) or _string(
        finding.get("qualification") or "UNQUALIFIED"
    )
    skipped = lifecycle in _CLOSED_REPORT_LIFECYCLES
    suite = ET.Element(
        "testsuite",
        {
            "name": f"Zetsu report {_string(report.get('report_id'))}",
            "tests": "1",
            "failures": "0" if skipped else "1",
            "errors": "0",
            "skipped": "1" if skipped else "0",
        },
    )
    testcase = ET.SubElement(
        suite,
        "testcase",
        {
            "classname": _string(
                finding.get("vulnerability_class") or "ZetsuReport"
            ),
            "name": title,
        },
    )
    body = _safe_body(report.get("body_markdown"))
    if skipped:
        ET.SubElement(testcase, "skipped", {"message": f"report lifecycle {lifecycle}"})
    else:
        failure = ET.SubElement(
            testcase,
            "failure",
            {"type": severity or "FINDING", "message": title},
        )
        failure.text = body
    properties = ET.SubElement(testcase, "properties")
    for key, value in (
        ("report_id", report.get("report_id")),
        ("engagement_id", report.get("engagement_id")),
        ("finding_id", report.get("finding_id")),
        ("lifecycle", lifecycle),
        ("cvss_severity", _severity(triage)),
        ("cvss_vector", triage.get("cvss_vector") if triage else ""),
    ):
        ET.SubElement(
            properties,
            "property",
            {"name": key, "value": _string(value)},
        )
    return ET.tostring(suite, encoding="unicode", xml_declaration=True)


def _pdf_ascii(text: object) -> str:
    value = str(text or "").replace("\t", "    ").replace("\r", "")
    return value.encode("ascii", "replace").decode("ascii")


def _pdf_escape(line: str) -> str:
    return line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _pdf_lines(
    report: dict[str, object],
    finding: dict[str, object],
    triage: dict[str, object] | None,
) -> list[str]:
    lines: list[str] = []
    lines.append(_pdf_ascii(_safe_text(report.get("title") or "Zetsu report")))
    lines.append(
        _pdf_ascii(
            f"Report {report.get('report_id')} | lifecycle {report.get('lifecycle')} | "
            f"profile {report.get('profile') or 'default'}"
        )
    )
    if triage:
        lines.append(
            _pdf_ascii(
                f"CVSS {triage.get('cvss_version') or ''} "
                f"{float(triage.get('cvss_base_score') or 0):.1f} "
                f"({triage.get('cvss_severity') or ''}) "
                f"{triage.get('cvss_vector') or ''}"
            )
        )
    lines.append(
        _pdf_ascii(
            f"Finding: {finding.get('vulnerability_class') or ''} | "
            f"qualification {finding.get('qualification') or ''}"
        )
    )
    lines.append("")
    for raw in _safe_body(report.get("body_markdown")).splitlines():
        if not raw.strip():
            lines.append("")
            continue
        wrapped = textwrap.wrap(
            _pdf_ascii(raw),
            width=96,
            replace_whitespace=True,
            drop_whitespace=True,
        ) or [""]
        lines.extend(wrapped)
    return lines


def render_pdf(
    report: dict[str, object],
    finding: dict[str, object],
    triage: dict[str, object] | None,
) -> str:
    """Render a small, valid, ASCII-safe PDF without third-party dependencies."""
    lines = _pdf_lines(report, finding, triage)
    lines_per_page = 52
    pages = [
        lines[index : index + lines_per_page]
        for index in range(0, max(1, len(lines)), lines_per_page)
    ] or [["Zetsu report"]]
    objects: list[bytes] = []
    # Placeholder ids are computed: 1 catalog, 2 pages, then page/content pairs,
    # and one shared Helvetica font object at the end.
    page_count = len(pages)
    font_id = 3 + page_count * 2
    page_ids = [3 + index * 2 for index in range(page_count)]
    children = " ".join(f"{item} 0 R" for item in page_ids)
    objects.append(
        b"<< /Type /Catalog /Pages 2 0 R >>"
    )
    objects.append(
        f"<< /Type /Pages /Kids [{children}] /Count {page_count} >>".encode("ascii")
    )
    for index, page_lines in enumerate(pages):
        content_parts = ["q", "BT", "/F1 9 Tf", "12 TL", "50 780 Td"]
        for line in page_lines:
            if line:
                content_parts.append(f"({_pdf_escape(_pdf_ascii(line))}) Tj")
            content_parts.append("T*")
        content_parts.extend(["ET", "Q"])
        stream = "\n".join(content_parts).encode("ascii")
        objects.append(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                f"/Resources << /Font << /F1 {font_id} 0 R >> >> "
                f"/Contents {4 + index * 2} 0 R >>"
            ).encode("ascii")
        )
        objects.append(
            f"<< /Length {len(stream)} >>\nstream\n".encode("ascii")
            + stream
            + b"\nendstream"
        )
    objects.append(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"
    )
    output = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for number, body in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n".encode("ascii"))
        output.extend(body)
        output.extend(b"\nendobj\n")
    xref_offset = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets:
        output.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    output.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return output.decode("ascii")


def export_report(
    report: dict[str, object],
    finding: dict[str, object] | None,
    triage: dict[str, object] | None,
    fmt: str,
) -> ReportExport:
    """Render one stored report in the requested format. No side effects."""
    normalized = str(fmt or "").strip().lower()
    if normalized not in REPORT_FORMATS:
        raise ValueError(
            "unsupported report format; choose one of: " + ", ".join(REPORT_FORMATS)
        )
    finding_data = finding if isinstance(finding, dict) else {}
    if normalized == "markdown":
        content = _safe_body(report.get("body_markdown"))
    elif normalized == "json":
        content = json.dumps(
            _json_payload(report, finding_data, triage),
            indent=2,
            sort_keys=True,
        )
    elif normalized == "html":
        content = render_report_html(report, triage)
    elif normalized == "pdf":
        content = render_pdf(report, finding_data, triage)
    elif normalized == "sarif":
        content = render_sarif(report, finding_data, triage)
    elif normalized == "csv":
        content = render_csv(report, finding_data, triage)
    else:
        content = render_junit(report, finding_data, triage)
    return ReportExport(
        format=normalized,
        content=content,
        media_type=_MEDIA_TYPES[normalized],
        extension=_EXTENSIONS[normalized],
    )


__all__ = [
    "REPORT_FORMATS",
    "ReportExport",
    "export_report",
    "render_csv",
    "render_junit",
    "render_pdf",
    "render_report_html",
    "render_sarif",
]
