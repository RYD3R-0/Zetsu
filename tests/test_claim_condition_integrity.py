"""Claim conditions must match actual, type-correct observations."""
import unittest

from research_core.claim_integrity import classify_evidence_against_scope


class ClaimConditionIntegrityTests(unittest.TestCase):
    def _classify(self, baseline_body, alternate_body, expected):
        scope = {"conclusion_conditions": {"DISPROVEN": {
            "baseline": {"response.body.observed": expected},
            "alternate": {"response.body.observed": expected},
        }}}
        mapping = {
            "coverage_complete": True,
            "baseline": [{"_payload": {"response": {"body": baseline_body}}}],
            "alternate": [{"_payload": {"response": {"body": alternate_body}}}],
        }
        return classify_evidence_against_scope(scope, mapping)["negative_ready"]

    def test_missing_is_not_an_explicit_null(self):
        self.assertFalse(self._classify({}, {}, None))
        self.assertFalse(self._classify({"observed": None}, {}, None))
        self.assertTrue(self._classify({"observed": None}, {"observed": None}, None))

    def test_boolean_is_not_a_number(self):
        self.assertFalse(self._classify({"observed": 0}, {"observed": 0}, False))
        self.assertFalse(self._classify({"observed": 1}, {"observed": 1}, True))
        self.assertTrue(self._classify({"observed": False}, {"observed": False}, False))

    def test_empty_condition_does_not_establish_a_conclusion(self):
        scope = {"conclusion_conditions": {"DISPROVEN": {"baseline": {}, "alternate": {}}}}
        mapping = {"coverage_complete": True, "baseline": [{"_payload": {}}],
                   "alternate": [{"_payload": {}}]}
        self.assertFalse(classify_evidence_against_scope(scope, mapping)["negative_ready"])


if __name__ == "__main__":
    unittest.main()
