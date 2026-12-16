"""Researcher-supplied CVSS 3.1 triage: validation, storage, report and CLI."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.cvss import parse_vector, score_vector, severity_for_score
from research_core.domain import ScopeRule
from research_core.reporting import ReportWriter
from research_core.store import Store


class CvssScoringTests(unittest.TestCase):
    def test_known_base_scores(self) -> None:
        cases = {
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": (9.8, "CRITICAL"),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": (6.1, "MEDIUM"),
            "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": (7.8, "HIGH"),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": (10.0, "CRITICAL"),
            "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": (2.0, "LOW"),
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": (0.0, "NONE"),
            # Raw 9.337571...: CVSS 3.1 Roundup yields 9.4, while Python
            # round(x, 1) would produce 9.3. Guards the 3.1 roundup rule.
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:L": (9.4, "CRITICAL"),
        }
        for vector, (expected_score, expected_severity) in cases.items():
            with self.subTest(vector=vector):
                result = score_vector(vector)
                self.assertEqual(result.base_score, expected_score)
                self.assertEqual(result.severity, expected_severity)
                self.assertEqual(result.vector, vector)

    def test_canonical_vector_and_30_compatibility(self) -> None:
        version, metrics, canonical = parse_vector(
            "CVSS:3.0/A:N/I:L/C:H/S:U/UI:N/PR:L/AC:L/AV:N"
        )
        self.assertEqual(version, "3.0")
        self.assertEqual(metrics["AV"], "N")
        self.assertEqual(
            canonical,
            "CVSS:3.0/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N",
        )

    def test_severity_thresholds(self) -> None:
        self.assertEqual(severity_for_score(0.0), "NONE")
        self.assertEqual(severity_for_score(0.1), "LOW")
        self.assertEqual(severity_for_score(3.9), "LOW")
        self.assertEqual(severity_for_score(4.0), "MEDIUM")
        self.assertEqual(severity_for_score(6.9), "MEDIUM")
        self.assertEqual(severity_for_score(7.0), "HIGH")
        self.assertEqual(severity_for_score(8.9), "HIGH")
        self.assertEqual(severity_for_score(9.0), "CRITICAL")

    def test_invalid_vectors_are_refused(self) -> None:
        invalid = [
            "",
            "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:2.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:N",
            "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",
        ]
        for vector in invalid:
            with self.subTest(vector=vector):
                with self.assertRaises(ValueError):
                    score_vector(vector)


class FindingTriageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "triage",
            [ScopeRule.from_origin("https://app.example.test", source_reference="test")],
        )
        self.engagement_id = engagement.engagement_id
        self.finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="INJ-04 SQL injection in /api/search",
            vulnerability_class="INJECTION",
            impact="An attacker can read arbitrary rows from the search database.",
        )

    def test_triage_is_validated_stored_updated_and_audited(self) -> None:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        record = self.store.set_finding_triage(
            str(self.finding["finding_id"]),
            cvss_vector=vector,
            assessed_by="researcher-a",
            rationale="Unauthenticated SQL injection.\n## Forged heading",
        )
        self.assertEqual(record["cvss_version"], "3.1")
        self.assertEqual(record["cvss_vector"], vector)
        self.assertEqual(record["cvss_base_score"], 9.8)
        self.assertEqual(record["cvss_severity"], "CRITICAL")
        self.assertEqual(record["assessed_by"], "researcher-a")
        self.assertNotIn("\n", record["rationale"])
        self.assertIn("## Forged heading", record["rationale"])
        self.assertEqual(
            self.store.get_finding_triage(str(self.finding["finding_id"]))["cvss_vector"],
            vector,
        )
        updated = self.store.set_finding_triage(
            str(self.finding["finding_id"]),
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N",
            assessed_by="researcher-b",
        )
        self.assertEqual(updated["assessed_by"], "researcher-b")
        self.assertEqual(
            len(self.store.list_finding_triages(self.engagement_id)), 1
        )
        events = [
            event
            for event in self.store.list_events(self.engagement_id)
            if event["event_type"] == "FINDING_TRIAGE_SET"
        ]
        self.assertEqual(len(events), 2)
        latest = json.loads(str(events[-1]["details_json"]))
        self.assertEqual(latest["previous_cvss_vector"], vector)

    def test_triage_does_not_change_report_readiness(self) -> None:
        writer = ReportWriter(self.store)
        finding_id = str(self.finding["finding_id"])
        before = writer.readiness(finding_id)
        self.store.set_finding_triage(
            finding_id,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            assessed_by="researcher-a",
        )
        after = writer.readiness(finding_id)
        self.assertEqual(before, after)

    def test_triage_list_is_engagement_scoped(self) -> None:
        other = self.store.create_engagement(
            "other",
            [ScopeRule.from_origin("https://other.example.test", source_reference="test")],
        )
        other_finding = self.store.create_finding(
            other.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="MIS-04 in /",
            vulnerability_class="MISCONFIGURATION",
            impact="Missing headers on the other engagement.",
        )
        self.store.set_finding_triage(
            str(self.finding["finding_id"]),
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            assessed_by="researcher-a",
        )
        self.assertEqual(
            [item["finding_id"] for item in self.store.list_finding_triages(self.engagement_id)],
            [str(self.finding["finding_id"])],
        )
        self.assertEqual(
            self.store.list_finding_triages(other.engagement_id), []
        )
        self.assertIsNone(
            self.store.get_finding_triage(str(other_finding["finding_id"]))
        )

    def test_invalid_vector_or_missing_finding_stores_nothing(self) -> None:
        before = self.store.get_finding_triage(str(self.finding["finding_id"]))
        self.assertIsNone(before)
        with self.assertRaises(ValueError):
            self.store.set_finding_triage(
                str(self.finding["finding_id"]),
                cvss_vector="not-a-vector",
                assessed_by="researcher-a",
            )
        with self.assertRaises(ValueError):
            self.store.set_finding_triage(
                str(self.finding["finding_id"]),
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                assessed_by="",
            )
        with self.assertRaises(KeyError):
            self.store.set_finding_triage(
                "missing-finding",
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                assessed_by="researcher-a",
            )
        self.assertIsNone(
            self.store.get_finding_triage(str(self.finding["finding_id"]))
        )

    def test_report_section_uses_researcher_triage_or_says_unassigned(self) -> None:
        writer = ReportWriter(self.store)
        finding = self.store.get_finding(str(self.finding["finding_id"]))
        verification = {"rationale": "Deterministic verification."}
        untriaged = writer._render(
            finding,
            verification,
            "[]",
            live=True,
            target_label="https://app.example.test",
        )
        self.assertIn("## Severity", untriaged)
        self.assertIn("CVSS: not assigned", untriaged)
        self.assertIn("Risk band: CRITICAL", untriaged)
        self.store.set_finding_triage(
            str(self.finding["finding_id"]),
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            assessed_by="researcher-a",
            rationale="Unauthenticated SQL injection.",
        )
        finding = self.store.get_finding(str(self.finding["finding_id"]))
        triaged = writer._render(
            finding,
            verification,
            "[]",
            live=True,
            target_label="https://app.example.test",
        )
        self.assertIn("CVSS 3.1 base score: 9.8 (CRITICAL)", triaged)
        self.assertIn(
            "CVSS vector: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`",
            triaged,
        )
        self.assertIn("Assessed by: researcher-a", triaged)

    def test_cli_set_get_list(self) -> None:
        import contextlib
        import io

        from research_core.cli import main

        finding_id = str(self.finding["finding_id"])
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "triage",
                    "set",
                    finding_id,
                    "--vector",
                    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    "--assessor",
                    "researcher-cli",
                    "--rationale",
                    "Reflected XSS over a GET endpoint.",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        summary = json.loads(output.getvalue())
        self.assertEqual(summary["cvss_base_score"], 6.1)
        self.assertEqual(summary["cvss_severity"], "MEDIUM")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "triage",
                    "get",
                    finding_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(output.getvalue())["cvss_vector"],
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "triage",
                    "list",
                    self.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(output.getvalue())), 1)

    def test_cli_errors_return_two_without_traceback(self) -> None:
        import contextlib
        import io

        from research_core.cli import main

        finding_id = str(self.finding["finding_id"])
        for args in (
            [
                "triage",
                "set",
                finding_id,
                "--vector",
                "not-a-vector",
                "--assessor",
                "researcher-cli",
            ],
            [
                "triage",
                "set",
                "missing-finding",
                "--vector",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "--assessor",
                "researcher-cli",
            ],
            [
                "triage",
                "set",
                finding_id,
                "--vector",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "--assessor",
                "   ",
            ],
        ):
            with self.subTest(args=args):
                stdout = io.StringIO()
                stderr = io.StringIO()
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(
                    stderr
                ):
                    code = main(args + ["--data-dir", str(self.root)])
                self.assertEqual(code, 2)
                self.assertNotIn("Traceback", stdout.getvalue())
                self.assertNotIn("Traceback", stderr.getvalue())
        self.assertIsNone(
            self.store.get_finding_triage(finding_id)
        )


if __name__ == "__main__":
    unittest.main()
