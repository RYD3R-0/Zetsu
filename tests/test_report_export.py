"""Report export bundles: Markdown, structured JSON and safe HTML."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.store import Store


class ReportExportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "export",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="AZ-02 in /admin/users",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="A privileged function returned its result to a lower role.",
        )
        self.report = self.store.create_report(
            self.engagement_id,
            finding_id=str(self.finding["finding_id"]),
            title="AZ-02 <script>alert(1)</script> report",
            body_markdown="# Summary\n\nA **bold** claim with `code` and <script>alert(1)</script>.",
            profile="default",
        )
        self.store.set_finding_triage(
            str(self.finding["finding_id"]),
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            assessed_by="researcher-export",
            rationale="Confirmed via deterministic panel.",
        )

    def _run(self, *args: str) -> tuple[int, str, str]:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = main(list(args) + ["--data-dir", str(self.root)])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_markdown_export_prints_body_and_writes_file(self) -> None:
        report_id = str(self.report["report_id"])
        code, output, _stderr = self._run("reports", "export", report_id)
        self.assertEqual(code, 0)
        self.assertEqual(output.rstrip("\n"), str(self.report["body_markdown"]))
        target = self.root / "bundle.md"
        code, output, _stderr = self._run(
            "reports", "export", report_id, "--format", "markdown", "--output", str(target)
        )
        self.assertEqual(code, 0)
        summary = json.loads(output)
        self.assertEqual(summary["format"], "markdown")
        self.assertEqual(summary["exported"], str(target))
        self.assertEqual(target.read_text(encoding="utf-8"), str(self.report["body_markdown"]))

    def test_json_export_includes_finding_and_triage_metadata(self) -> None:
        report_id = str(self.report["report_id"])
        code, output, _stderr = self._run(
            "reports", "export", report_id, "--format", "json"
        )
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(payload["report_id"], report_id)
        self.assertEqual(payload["finding"]["vulnerability_class"], "BROKEN_ACCESS_CONTROL")
        self.assertEqual(payload["triage"]["cvss_severity"], "MEDIUM")
        self.assertEqual(payload["triage"]["assessed_by"], "researcher-export")
        self.assertIn("Summary", payload["body_markdown"])
        self.assertNotIn("Evidence bytes", output)
        for forbidden in ("evidence_ids", "cookie", "authorization"):
            self.assertNotIn(forbidden, payload)
        self.assertEqual(payload["lifecycle"], "DRAFT")

    def test_html_export_escapes_title_and_body_and_prints_safe_markup(self) -> None:
        report_id = str(self.report["report_id"])
        code, output, _stderr = self._run(
            "reports", "export", report_id, "--format", "html"
        )
        self.assertEqual(code, 0)
        self.assertTrue(output.startswith("<!doctype html>"))
        self.assertIn("AZ-02 &lt;script&gt;alert(1)&lt;/script&gt; report", output)
        self.assertIn("<strong>bold</strong>", output)
        self.assertIn("<code>code</code>", output)
        self.assertNotIn("<script>", output)
        self.assertIn("CVSS 3.1 6.1 (MEDIUM)", output)
        self.assertIn("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", output)

    def test_missing_report_returns_two_and_does_not_write(self) -> None:
        target = self.root / "missing.html"
        code, output, _stderr = self._run(
            "reports", "export", "missing-report", "--format", "html", "--output", str(target)
        )
        self.assertEqual(code, 2)
        self.assertIn("Report does not exist", output)
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
