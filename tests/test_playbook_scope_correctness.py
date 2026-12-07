"""Scope-correctness guard for the sourced playbook set.

A playbook that claims a taxonomy class its methodology does not test makes the
technique layer propose the wrong mechanism for that class. That is a false-scope
claim, not a coverage win. These tests lock in the five corrections made after an
independent audit and add a real SRF-06 (file processing/parser flaw) technique.

The checks are deliberately narrow:

- only the corrected playbooks are matched against a small, explicit keyword map;
- every claimed class must exist in the taxonomy;
- a playbook that needs a capability the mock runtime does not provide must be
  listed explicitly, so the gap is visible rather than silently tolerated.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.factory import build_mock_system
from research_core.sourced_playbooks import sourced_playbooks
from research_core.store import Store
from research_core.taxonomy import CLASSES, SURFACES

# The pre-correction sourced count was 39. Exactly one playbook (the SRF-06
# parser differential) was added by this pass, so the total must be 40.
BASELINE_SOURCED_COUNT = 39
ADDED_PLAYBOOK_IDS = ("PB-WSTG-BUSL-09-PARSER-DIFFERENTIAL",)

# Capabilities named in the playbooks that the mock-only runtime does not
# provide (see hunting.TECHNIQUE_CAPABILITIES).
MOCK_UNSUPPORTED_CAPABILITIES = frozenset(
    {
        "browser_context",
        "oob_listener",
        "controlled_mailbox",
        "controlled_mfa",
        "cache_probe",
        "oauth_client_fixture",
    }
)

# Playbooks whose methodology depends on a capability the mock runtime lacks.
# Each entry is asserted to be real (not stale) and exhaustive (nothing hidden).
KNOWN_CAPABILITY_GAPS: dict[str, frozenset[str]] = {
    "PB-WSTG-INPV-01-REFLECTED-XSS": frozenset({"browser_context"}),
    "PB-WSTG-INPV-18-SSRF": frozenset({"oob_listener"}),
    "PB-WSTG-CLNT-07-CORS": frozenset({"browser_context"}),
    "PB-WSTG-CONFIG-14-CACHE-POISON": frozenset({"cache_probe"}),
    "PB-WSTG-ATHN-08-RESET": frozenset({"controlled_mailbox"}),
    "PB-WSTG-ATHN-10-MFA": frozenset({"controlled_mfa"}),
    "PB-WSTG-ATHZ-05-OAUTH": frozenset({"oauth_client_fixture"}),
    "PB-WSTG-INPV-21-PROTOTYPE-POLLUTION": frozenset({"browser_context"}),
}

# Narrow mechanism keywords for the five corrected playbooks. A claimed class
# must have at least one keyword present in the methodology text. The map is
# intentionally small and hand-written: it catches class/mechanism drift, it does
# not prove semantic coverage.
MECHANISM_KEYWORDS: dict[str, frozenset[str]] = {
    # Client-side data flow: prototype state must reach a sink.
    "INJ-10": frozenset({"prototype", "merge", "sink"}),
    # Reflected XSS: encoding for an output context, confirmed execution.
    "INJ-01": frozenset({"execution", "encode", "context"}),
    # BFLA: verb/method/function authorization.
    "AZ-02": frozenset({"verb", "method", "function", "role", "privilege"}),
    # Cache poisoning: unkeyed input served to another client.
    "BRW-07": frozenset({"cache", "unkeyed", "poisoned"}),
    # Shared-cache configuration/keying defect.
    "MIS-07": frozenset({"cache", "key", "unkeyed", "poisoned"}),
    # Object-level authorization.
    "AZ-01": frozenset({"object", "owner", "identifier", "identity"}),
    # Object/function/property authorization.
    "AZ-06": frozenset({"object", "authorization", "ownership", "identifier"}),
}


class PlaybookScopeCorrectnessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.entries = {entry.playbook_id: entry for entry in sourced_playbooks()}

    def _entry(self, playbook_id: str):
        entry = self.entries.get(playbook_id)
        self.assertIsNotNone(entry, f"missing playbook {playbook_id}")
        assert entry is not None
        return entry

    def test_mismatched_class_mappings_are_removed(self) -> None:
        prototype = self._entry("PB-WSTG-INPV-21-PROTOTYPE-POLLUTION")
        self.assertNotIn("INJ-05", prototype.class_ids)  # NoSQL injection
        self.assertNotIn("INJ-09", prototype.class_ids)  # HTML injection
        self.assertIn("INJ-10", prototype.class_ids)  # client-side data flow

        reflected = self._entry("PB-WSTG-INPV-01-REFLECTED-XSS")
        self.assertNotIn("INJ-09", reflected.class_ids)  # no script execution
        self.assertIn("INJ-01", reflected.class_ids)

        methods = self._entry("PB-WSTG-CONFIG-05-METHODS")
        self.assertNotIn("MIS-06", methods.class_ids)  # auth-default mistake
        self.assertEqual(methods.class_ids, ("AZ-02",))  # BFLA

        cache = self._entry("PB-WSTG-CONFIG-14-CACHE-POISON")
        self.assertNotIn("BRW-08", cache.class_ids)  # no deception step
        self.assertIn("BRW-07", cache.class_ids)
        self.assertIn("MIS-07", cache.class_ids)

        bola = self._entry("PB-WSTG-APIT-02-BOLA")
        self.assertNotIn("AZ-07", bola.class_ids)  # single interface only
        self.assertIn("AZ-01", bola.class_ids)
        self.assertIn("AZ-06", bola.class_ids)

    def test_every_claimed_class_is_mentioned_in_its_methodology(self) -> None:
        corrected = (
            "PB-WSTG-INPV-21-PROTOTYPE-POLLUTION",
            "PB-WSTG-INPV-01-REFLECTED-XSS",
            "PB-WSTG-CONFIG-05-METHODS",
            "PB-WSTG-CONFIG-14-CACHE-POISON",
            "PB-WSTG-APIT-02-BOLA",
        )
        for playbook_id in corrected:
            entry = self._entry(playbook_id)
            self.assertTrue(entry.class_ids, playbook_id)
            methodology = " ".join(entry.methodology).lower()
            for class_id in entry.class_ids:
                keywords = MECHANISM_KEYWORDS.get(class_id)
                self.assertIsNotNone(
                    keywords,
                    f"{playbook_id} claims {class_id} with no keyword entry",
                )
                assert keywords is not None
                self.assertTrue(
                    any(keyword in methodology for keyword in keywords),
                    f"{playbook_id} claims {class_id} but its methodology never "
                    f"mentions any of {sorted(keywords)}",
                )

    def test_srf06_playbook_exists_and_is_specific(self) -> None:
        claiming = [
            entry for entry in self.entries.values() if "SRF-06" in entry.class_ids
        ]
        self.assertEqual(len(claiming), 1, "SRF-06 needs exactly one real technique")
        entry = claiming[0]

        self.assertGreaterEqual(len(entry.methodology), 5, entry.playbook_id)
        text = " ".join(
            list(entry.methodology)
            + list(entry.description.split("."))
            + [entry.objective]
        ).lower()
        for concept in ("parser", "metadata", "type"):
            self.assertIn(
                concept,
                text,
                f"{entry.playbook_id} does not address {concept}",
            )
        self.assertTrue(
            set(entry.capabilities)
            <= {"read_only_execution", "file_fixture"},
            f"{entry.playbook_id} requires capabilities beyond the mock file fixture",
        )

    def test_all_playbooks_still_import_and_validate(self) -> None:
        entries = sourced_playbooks()
        self.assertEqual(
            len(entries),
            BASELINE_SOURCED_COUNT + len(ADDED_PLAYBOOK_IDS),
            "the sourced set must gain exactly the added playbooks",
        )
        ids = {entry.playbook_id for entry in entries}
        for playbook_id in ADDED_PLAYBOOK_IDS:
            self.assertIn(playbook_id, ids)

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = Store(root / "state.sqlite3")
            system = build_mock_system(store, root)  # imports and validates
            registry = system["playbooks"]
            result = registry.import_sourced_playbooks()
            self.assertTrue(result["created"] or result["skipped"])

            stored = {
                item["playbook_id"]: item
                for item in registry.list_playbooks()
                if str(item["playbook_id"]).startswith("PB-WSTG-")
            }
            self.assertEqual(set(stored), ids)
            for playbook_id, item in stored.items():
                self.assertEqual(item["status"], "DRAFT", playbook_id)
                self.assertTrue(item["integrity_ok"], playbook_id)

    def test_no_playbook_claims_a_class_it_cannot_test(self) -> None:
        taxonomy_ids = {str(entry[0]) for entry in CLASSES}
        surface_ids = {str(entry[0]) for entry in SURFACES}
        observed_gaps: dict[str, set[str]] = {}

        for entry in self.entries.values():
            for class_id in entry.class_ids:
                self.assertIn(
                    class_id,
                    taxonomy_ids,
                    f"{entry.playbook_id} claims unknown class {class_id}",
                )
            for surface_id in entry.surface_ids:
                self.assertIn(
                    surface_id,
                    surface_ids,
                    f"{entry.playbook_id} claims unknown surface {surface_id}",
                )
            unsupported = set(entry.capabilities) & MOCK_UNSUPPORTED_CAPABILITIES
            if unsupported:
                observed_gaps[entry.playbook_id] = unsupported

        documented = {
            playbook_id: set(capabilities)
            for playbook_id, capabilities in KNOWN_CAPABILITY_GAPS.items()
        }
        self.assertEqual(
            observed_gaps,
            documented,
            "capability gaps must be documented explicitly and stay current",
        )


if __name__ == "__main__":
    unittest.main()
