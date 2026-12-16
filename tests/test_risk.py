"""Risk-band rubric tests: deterministic, complete and evidence-derived."""
from __future__ import annotations

import json
import unittest

from research_core.risk import (
    RISK_BANDS,
    SUBCLASS_RISK,
    finding_subclass,
    highest_risk,
    risk_band_for_family,
    risk_band_for_finding,
    risk_band_for_subclass,
    summarize_risks,
)
from research_core.taxonomy import CLASSES


class RiskRubricTests(unittest.TestCase):
    def test_every_taxonomy_subclass_has_a_band(self) -> None:
        taxonomy_ids = {entry[0] for entry in CLASSES}
        self.assertEqual(set(SUBCLASS_RISK), taxonomy_ids)
        for band in SUBCLASS_RISK.values():
            self.assertIn(band, RISK_BANDS)

    def test_band_lookup_and_family_fallback(self) -> None:
        self.assertEqual(risk_band_for_subclass("AZ-02"), "HIGH")
        self.assertEqual(risk_band_for_subclass("MIS-04"), "INFO")
        self.assertEqual(risk_band_for_subclass("unknown"), "")
        self.assertEqual(risk_band_for_family("INJECTION"), "HIGH")
        self.assertEqual(risk_band_for_family("something-new"), "MEDIUM")

    def test_subclass_prefers_the_hypothesis_claim_scope(self) -> None:
        hypothesis = {
            "claim_scope_json": json.dumps(
                {"dimensions": {"subclass_ids": ["MIS-04"]}}
            )
        }
        finding = {
            "title": "Live check",
            "vulnerability_class": "MISCONFIGURATION",
        }
        self.assertEqual(finding_subclass(finding, hypothesis), "MIS-04")
        self.assertEqual(risk_band_for_finding(finding, hypothesis), "INFO")

    def test_subclass_falls_back_to_the_title_prefix_then_family(self) -> None:
        self.assertEqual(
            finding_subclass(
                {"title": "AZ-02 in /admin/users", "vulnerability_class": "X"}
            ),
            "AZ-02",
        )
        self.assertEqual(
            risk_band_for_finding(
                {"title": "Simulated thing", "vulnerability_class": "INJECTION"}
            ),
            "HIGH",
        )

    def test_a_non_taxonomy_title_prefix_is_not_a_subclass(self) -> None:
        for title in ("ACME-01 issue", "CVE-21-1234 in widget", "ID-42"):
            with self.subTest(title=title):
                self.assertEqual(
                    finding_subclass({"title": title, "vulnerability_class": "X"}),
                    "",
                )

    def test_malformed_claim_scope_falls_back_to_the_title(self) -> None:
        finding = {"title": "MIS-04 in /", "vulnerability_class": "MISCONFIGURATION"}
        for raw in ("not-json", "{}", '{"dimensions": {}}',
                    '{"dimensions": {"subclass_ids": []}}'):
            with self.subTest(raw=raw):
                self.assertEqual(
                    finding_subclass(finding, {"claim_scope_json": raw}),
                    "MIS-04",
                )

    def test_summary_and_highest_band(self) -> None:
        findings = [
            {"risk": "HIGH", "vulnerability_class": "X"},
            {"risk": "INFO", "vulnerability_class": "Y"},
            {"risk": "HIGH", "vulnerability_class": "Z"},
            {"vulnerability_class": "INJECTION"},
        ]
        summary = summarize_risks(findings)
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["counts"]["HIGH"], 3)
        self.assertEqual(summary["counts"]["INFO"], 1)
        self.assertEqual(highest_risk(findings), "HIGH")
        self.assertEqual(highest_risk([]), "")


if __name__ == "__main__":
    unittest.main()
