"""Tests for the full-class qualification lab and runner helpers."""
from __future__ import annotations

import http.client
import json
import tempfile
import unittest
from pathlib import Path

from lab.specialized_lab import SpecializedLabApp
from scripts.run_full_class_qualification import (
    _private_dir,
    _run_business_logic_scenarios,
    _run_parser_pair,
    _run_session_lifecycle,
    _run_xxe,
    _scenario_step,
)


class SpecializedLabTests(unittest.TestCase):
    def test_browser_account_identity_routes_are_distinct(self) -> None:
        lab = SpecializedLabApp()
        self.addCleanup(lab.close)
        for cookie, expected in (
            ("session=ops-alpha", "alpha-profile-only"),
            ("session=ops-beta", "beta-profile-only"),
        ):
            connection = http.client.HTTPConnection("127.0.0.1", lab.port, timeout=5)
            try:
                connection.request(
                    "GET", "/browser/account", headers={"Cookie": cookie}
                )
                response = connection.getresponse()
                body = response.read().decode("utf-8")
            finally:
                connection.close()
            self.assertEqual(response.status, 200)
            self.assertIn(expected, body)
        connection = http.client.HTTPConnection("127.0.0.1", lab.port, timeout=5)
        try:
            connection.request("GET", "/browser/account")
            response = connection.getresponse()
            response.read()
        finally:
            connection.close()
        self.assertEqual(response.status, 401)

    def test_scenario_step_converts_structured_body_to_bytes(self) -> None:
        step = _scenario_step(
            "http://127.0.0.1:1",
            "step-1",
            "POST",
            "/ops/race",
            body={"coupon": "SAVE10"},
        )
        self.assertIsInstance(step["body"], bytes)
        self.assertEqual(json.loads(step["body"].decode("utf-8")), {"coupon": "SAVE10"})
        self.assertEqual(step["headers"], [["Content-Type", "application/json"]])
        self.assertTrue(step["rollback_plan"])
        get_step = _scenario_step(
            "http://127.0.0.1:1", "check", "GET", "/ops/auth/check"
        )
        self.assertNotIn("body", get_step)
        self.assertNotIn("rollback_plan", get_step)

    def test_specialized_workflows_positive_and_negative_controls(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            work = _private_dir(Path(temp))
            lab = SpecializedLabApp()
            try:
                results: dict[str, dict] = {}
                results.update(_run_business_logic_scenarios(work, lab.origin))
                results["AUTH-05"] = _run_session_lifecycle(work, lab.origin)
                results["SRF-02"] = _run_xxe(work, lab.origin)
                results["BRW-05"] = _run_parser_pair(work)
            finally:
                lab.close()
            for subclass, result in results.items():
                self.assertEqual(result["status"], "COMPLETED", result)
                self.assertEqual(result["failures"], [], subclass)
                self.assertEqual(
                    result["positive_controls"][0]["verdict"],
                    "VULNERABLE",
                    subclass,
                )
                self.assertNotEqual(
                    result["negative_controls"][0]["verdict"],
                    "VULNERABLE",
                    subclass,
                )
                self.assertEqual(
                    result["approvals"]["states"].get("CONSUMED", 0),
                    result["approvals"]["total"],
                    subclass,
                )
                self.assertEqual(
                    result["evidence_integrity"]["verified_reads"],
                    result["evidence_integrity"]["evidence_records"],
                    subclass,
                )


if __name__ == "__main__":
    unittest.main()
