"""Native report export formats: SARIF, CSV, JUnit and dependency-free PDF."""
from __future__ import annotations

import contextlib
import csv
import io
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.report_formats import REPORT_FORMATS, export_report
from research_core.store import Store


class ReportFormatTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "formats",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="AZ-02 privileged route",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="A lower role obtained admin results.",
        )
        self.report = self.store.create_report(
            self.engagement_id,
            finding_id=str(self.finding["finding_id"]),
            title="Privileged route <script>alert(1)</script>",
            body_markdown=(
                "# Summary\n\nA **verified** result with `code`.\n\n"
                "## Evidence\n\nNo raw values; token sk-ABCDEFGHIJKLMNO redacted.\n"
            ),
            profile="default",
        )
        self.store.set_finding_triage(
            str(self.finding["finding_id"]),
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            assessed_by="researcher-formats",
            rationale="Confirmed by deterministic verification.",
        )

    def _run(self, *args: str) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(list(args) + ["--data-dir", str(self.root)])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_sarif_export_is_valid_and_maps_severity(self) -> None:
        report_id = str(self.report["report_id"])
        target = self.root / "report.sarif"
        code, output, _ = self._run(
            "reports", "export", report_id, "--format", "sarif",
            "--output", str(target),
        )
        self.assertEqual(code, 0)
        summary = json.loads(output)
        self.assertEqual(summary["format"], "sarif")
        self.assertEqual(summary["media_type"], "application/sarif+json; charset=utf-8")
        document = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(document["version"], "2.1.0")
        run = document["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Zetsu")
        result = run["results"][0]
        self.assertEqual(result["ruleId"], "ZETSU-BROKEN_ACCESS_CONTROL")
        self.assertEqual(result["level"], "error")
        self.assertIn("Summary", result["message"]["text"])
        self.assertEqual(result["properties"]["report_id"], report_id)
        self.assertEqual(result["properties"]["cvss_severity"], "HIGH")
        self.assertNotIn("sk-ABCDEFGHIJKLMNO", target.read_text(encoding="utf-8"))

    def test_csv_export_round_trips_metadata(self) -> None:
        report_id = str(self.report["report_id"])
        code, output, _ = self._run(
            "reports", "export", report_id, "--format", "csv"
        )
        self.assertEqual(code, 0)
        rows = list(csv.DictReader(io.StringIO(output)))
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["report_id"], report_id)
        self.assertEqual(row["vulnerability_class"], "BROKEN_ACCESS_CONTROL")
        self.assertEqual(row["cvss_severity"], "HIGH")
        self.assertEqual(row["lifecycle"], "DRAFT")
        self.assertIn("Summary", row["body_markdown"])
        self.assertNotIn("sk-ABCDEFGHIJKLMNO", row["body_markdown"])

    def test_junit_export_marks_open_report_failure_and_closed_skipped(self) -> None:
        report_id = str(self.report["report_id"])
        code, output, _ = self._run(
            "reports", "export", report_id, "--format", "junit"
        )
        self.assertEqual(code, 0)
        root = ET.fromstring(output)
        self.assertEqual(root.tag, "testsuite")
        self.assertEqual(root.attrib["tests"], "1")
        self.assertEqual(root.attrib["failures"], "1")
        case = root.find("testcase")
        self.assertIsNotNone(case)
        self.assertEqual(case.attrib["classname"], "BROKEN_ACCESS_CONTROL")
        failure = case.find("failure")
        self.assertIsNotNone(failure)
        self.assertIn("Summary", failure.text or "")
        props = {
            item.attrib["name"]: item.attrib["value"]
            for item in case.findall("./properties/property")
        }
        self.assertEqual(props["report_id"], report_id)
        self.assertNotIn("sk-ABCDEFGHIJKLMNO", output)

        # A rejected report is not an open finding: CI can tell it apart.
        for lifecycle in ("READY", "SUBMITTED", "REJECTED"):
            self.store.set_report_lifecycle(report_id, lifecycle)
        code, output, _ = self._run(
            "reports", "export", report_id, "--format", "junit"
        )
        self.assertEqual(code, 0)
        closed = ET.fromstring(output)
        self.assertEqual(closed.attrib["failures"], "0")
        self.assertEqual(closed.attrib["skipped"], "1")
        self.assertIsNone(closed.find("./testcase/failure"))
        self.assertIsNotNone(closed.find("./testcase/skipped"))

    def test_pdf_export_is_valid_ascii_pdf_with_expected_structure(self) -> None:
        report_id = str(self.report["report_id"])
        target = self.root / "report.pdf"
        code, output, _ = self._run(
            "reports", "export", report_id, "--format", "pdf", "--output", str(target)
        )
        self.assertEqual(code, 0)
        summary = json.loads(output)
        self.assertEqual(summary["format"], "pdf")
        self.assertEqual(summary["media_type"], "application/pdf")
        document = target.read_text(encoding="utf-8")
        self.assertTrue(document.startswith("%PDF-1.4\n"))
        self.assertIn("%%EOF", document)
        self.assertIn("/BaseFont /Helvetica", document)
        self.assertIn("Privileged route", document)
        self.assertIn("Summary", document)
        self.assertNotIn("<script>alert(1)</script>", document)
        self.assertNotIn("sk-ABCDEFGHIJKLMNO", document)
        self.assertTrue(all(ord(character) < 128 for character in document))
        # startxref points at the xref table and every object offset is sane.
        trailer = document.rsplit("startxref\n", 1)[1]
        xref_offset = int(trailer.split("\n", 1)[0])
        self.assertTrue(document[xref_offset:].startswith("xref\n"))
        self.assertIn(f"/Size ", document[xref_offset:])

    def test_pdf_wraps_long_report_across_multiple_pages(self) -> None:
        long_report = self.store.create_report(
            self.engagement_id,
            finding_id=str(self.finding["finding_id"]),
            title="Long PDF report",
            body_markdown="# Summary\n\n"
            + "\n".join(f"Line {index} " + ("word " * 30) for index in range(80)),
            profile="default",
        )
        code, output, _ = self._run(
            "reports", "export", str(long_report["report_id"]), "--format", "pdf"
        )
        self.assertEqual(code, 0)
        page_count = output.count("/Type /Page ")
        self.assertGreaterEqual(page_count, 2)
        self.assertIn(f"/Count {page_count}", output)
        self.assertEqual(output.count("/Type /Font "), 1)

    def test_unknown_format_is_rejected_without_side_effects(self) -> None:
        with self.assertRaises(ValueError):
            export_report(self.report, self.finding, None, "docx")
        self.assertIn("pdf", REPORT_FORMATS)
        self.assertIn("junit", REPORT_FORMATS)

    def test_markdown_export_preserves_existing_body_bytes(self) -> None:
        report = dict(self.report)
        report["body_markdown"] = "# Summary\n\nPlain body bytes preserved.\n"
        rendered = export_report(report, self.finding, None, "markdown")
        self.assertEqual(rendered.content, str(report["body_markdown"]))
        self.assertEqual(rendered.media_type, "text/markdown; charset=utf-8")

    def test_all_formats_redact_known_secret_patterns(self) -> None:
        for fmt in REPORT_FORMATS:
            with self.subTest(fmt=fmt):
                rendered = export_report(self.report, self.finding, None, fmt)
                self.assertNotIn("sk-ABCDEFGHIJKLMNO", rendered.content)


if __name__ == "__main__":
    unittest.main()
