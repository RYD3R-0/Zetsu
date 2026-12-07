"""Citation-repair guard for the sourced playbook set.

These tests pin the repair described in
``docs/architecture/playbook-citation-verification.md``:

- all 40 OWASP WSTG citations were pointed at the verified current paths (the
  old ``owasp.org/.../latest/4-Web_Application_Security_Testing/...`` scheme
  silently 308-redirected every deep path to the guide index);
- the one fabricated WSTG path (LDAP) was replaced with the verified v5 path;
- six excerpt defects and five over-claims were trimmed to what the cited page
  actually says;
- one unsupported citation was removed outright.

Nothing here approves anything: every playbook must still be DRAFT and no
source snapshot may be REVIEWED.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.factory import build_mock_system
from research_core.sourced_playbooks import WSTG, sourced_playbooks
from research_core.store import Store
from research_core.taxonomy import CLASSES

# Section 3 of the verification document, per-row "Corrected:" values, keyed by
# playbook id. PB-WSTG-BUSL-09-PARSER-DIFFERENTIAL is the one row whose topic was
# verified only at the v4.2 path; the recorded terminal URL is used verbatim.
VERIFIED_WSTG_URLS: dict[str, str] = {
    "PB-WSTG-ATHZ-04-IDOR": "https://wstg.owasp.org/latest/09-Authorization/04-Insecure_Direct_Object_References",
    "PB-WSTG-ATHZ-02-AUTHZ-SCHEMA-BYPASS": "https://wstg.owasp.org/latest/09-Authorization/02-Bypassing_Authorization_Schema",
    "PB-WSTG-ATHZ-03-PRIV-ESC": "https://wstg.owasp.org/latest/09-Authorization/03-Privilege_Escalation",
    "PB-WSTG-INPV-04-SQLI": "https://wstg.owasp.org/latest/11-Injection/04-SQL_Injection",
    "PB-WSTG-INPV-01-REFLECTED-XSS": "https://wstg.owasp.org/latest/11-Injection/01-Reflected_Cross_Site_Scripting",
    "PB-WSTG-INPV-18-SSRF": "https://wstg.owasp.org/latest/11-Injection/18-Server-Side_Request_Forgery",
    "PB-WSTG-INPV-17-SSTI": "https://wstg.owasp.org/latest/11-Injection/17-Server-side_Template_Injection",
    "PB-WSTG-INPV-22-DESERIALIZATION": "https://wstg.owasp.org/latest/11-Injection/22-Insecure_Deserialization",
    "PB-WSTG-CLNT-07-CORS": "https://wstg.owasp.org/latest/15-Client-side/07-Cross_Origin_Resource_Sharing",
    "PB-WSTG-SESS-05-CSRF": "https://wstg.owasp.org/latest/10-Session_Management/05-Cross_Site_Request_Forgery",
    "PB-WSTG-SESS-10-JWT": "https://wstg.owasp.org/latest/10-Session_Management/10-JSON_Web_Tokens",
    "PB-WSTG-INPV-16-HOST-HEADER": "https://wstg.owasp.org/latest/11-Injection/16-Host_Header_Injection",
    "PB-WSTG-CONFIG-14-CACHE-POISON": "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/14-Web_Cache_Poisoning",
    "PB-WSTG-BUSLOGIC-06-WORKFLOW": "https://wstg.owasp.org/latest/14-Business_Logic/06-Circumvention_of_Work_Flows",
    "PB-WSTG-ATHN-08-RESET": "https://wstg.owasp.org/latest/08-Authentication/08-Weak_Password_Change_or_Reset_Functionalities",
    "PB-WSTG-ATHN-10-MFA": "https://wstg.owasp.org/latest/08-Authentication/10-Multi-Factor_Authentication",
    "PB-WSTG-APIT-02-BOLA": "https://wstg.owasp.org/latest/16-API_Testing/02-API_Broken_Object_Level_Authorization",
    "PB-WSTG-GRAPHQL": "https://wstg.owasp.org/latest/16-API_Testing/99-GraphQL",
    "PB-WSTG-ATHZ-05-OAUTH": "https://wstg.owasp.org/latest/09-Authorization/05-OAuth_Weaknesses",
    "PB-WSTG-CONFIG-03-BACKUP": "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/03-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information",
    "PB-WSTG-CONFIG-05-METHODS": "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/05-HTTP_Methods",
    "PB-WSTG-INPV-19-MASS-ASSIGNMENT": "https://wstg.owasp.org/latest/11-Injection/19-Mass_Assignment",
    "PB-WSTG-INPV-21-PROTOTYPE-POLLUTION": "https://wstg.owasp.org/latest/11-Injection/21-Prototype_Pollution",
    "PB-WSTG-INPV-11-CMDI": "https://wstg.owasp.org/latest/11-Injection/11-Command_Injection",
    "PB-WSTG-INPV-05-LDAP": "https://wstg.owasp.org/latest/11-Injection/05-LDAP_Injection",
    "PB-WSTG-IDNT-02-REGISTRATION": "https://wstg.owasp.org/latest/07-Identity_Management/02-User_Registration_Process",
    "PB-WSTG-BUSL-01-PRICE-MANIP": "https://wstg.owasp.org/latest/14-Business_Logic/01-Business_Logic_Data_Validation",
    "PB-WSTG-BUSL-04-RACE": "https://wstg.owasp.org/latest/14-Business_Logic/04-Process_Timing",
    "PB-WSTG-BUSL-03-TOCTOU": "https://wstg.owasp.org/latest/14-Business_Logic/03-Integrity_Checks",
    "PB-WSTG-BUSL-05-REPLAY": "https://wstg.owasp.org/latest/14-Business_Logic/05-Number_of_Times_a_Function_Can_Be_Used_Limits",
    "PB-WSTG-CLNT-04-OPEN-REDIRECT": "https://wstg.owasp.org/latest/15-Client-side/04-Client-side_URL_Redirect",
    "PB-WSTG-CLNT-11-ORIGIN-REFERER": "https://wstg.owasp.org/latest/15-Client-side/10-Web_Messaging",
    "PB-WSTG-INPV-02-STORED-XSS": "https://wstg.owasp.org/latest/11-Injection/02-Stored_Cross_Site_Scripting",
    "PB-WSTG-CONF-05-ADMIN-DEBUG": "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/04-Enumerate_Infrastructure_and_Application_Admin_Interfaces",
    "PB-WSTG-CONF-11-CLOUD-STORAGE": "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/09-Cloud_Storage",
    "PB-WSTG-CONF-07-HEADER-POLICY": "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/06-HTTP_Strict_Transport_Security",
    "PB-WSTG-INPV-07-XXE": "https://wstg.owasp.org/latest/11-Injection/06-XML_Injection",
    "PB-WSTG-ATHZ-01-PATH-TRAVERSAL": "https://wstg.owasp.org/latest/09-Authorization/01-Directory_Traversal_File_Include",
    "PB-WSTG-BUSL-08-FILE-UPLOAD": "https://wstg.owasp.org/latest/14-Business_Logic/08-Upload_of_Unexpected_File_Types",
    "PB-WSTG-BUSL-09-PARSER-DIFFERENTIAL": "https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/10-Business_Logic_Testing/09-Test_Upload_of_Malicious_Files/",
}

# The v4.2-only citation, split out so the "no legacy prefix" rule below can be
# applied to the 39 current-guide URLs that must all live under /latest/.
V42_PLAYBOOK_IDS = frozenset({"PB-WSTG-BUSL-09-PARSER-DIFFERENTIAL"})

# Excerpt-scope assertions: (playbook_id, source reference, forbidden phrase).
# Each phrase is the specific unsupported/over-broad wording named in section 6
# of the verification document.
UNSUPPORTED_PHRASES: tuple[tuple[str, str, str], ...] = (
    # General transport policy is not what the HSTS test says.
    ("PB-WSTG-CONF-07-HEADER-POLICY", "WSTG-CONF-07", "pages, redirects, and errors"),
    # CWE-650 is scoped to GET/no-state-change, not generic method trust.
    ("PB-WSTG-CONFIG-05-METHODS", "CWE-650", "Trusting HTTP permission methods on the server side."),
    # CWE-346 says nothing about Host/forwarded headers.
    ("PB-WSTG-INPV-16-HOST-HEADER", "CWE-346", "forged Host"),
    # CWE-942 says nothing about CORS.
    ("PB-WSTG-CLNT-07-CORS", "CWE-942", "Permissive cross-domain policy with untrusted domains."),
    # WSTG-ATHN-10 never discusses replay of MFA codes.
    ("PB-WSTG-ATHN-10-MFA", "WSTG-ATHN-11", "replayed"),
    # WSTG-BUSL-03 has no stale/replaced (check-then-change) framing.
    ("PB-WSTG-BUSL-03-TOCTOU", "WSTG-BUSL-03", "stale or replaced"),
    # WSTG-BUSL-05 does not mention one-time tokens.
    ("PB-WSTG-BUSL-05-REPLAY", "WSTG-BUSL-05", "one-time tokens"),
    # WSTG-CONF-11 does not discuss cross-tenant exposure.
    ("PB-WSTG-CONF-11-CLOUD-STORAGE", "WSTG-CONF-11", "cross-tenant"),
    # The PortSwigger GraphQL topic has no field-level authorization or batching.
    ("PB-WSTG-GRAPHQL", "graphql", "field-level"),
    ("PB-WSTG-GRAPHQL", "graphql", "batching"),
    # WSTG-BUSL-04 (Process Timing) must not carry a concurrency claim.
    ("PB-WSTG-BUSL-04-RACE", "WSTG-BUSL-04", "concurrency"),
    ("PB-WSTG-BUSL-04-RACE", "WSTG-BUSL-04", "requests overlap"),
)

BASELINE_PLAYBOOK_COUNT = 40


def _wstg_citations() -> dict[str, object]:
    return {
        entry.playbook_id: citation
        for entry in sourced_playbooks()
        for citation in entry.citations
        if citation.source_id == WSTG
    }


def _citation(playbook_id: str, reference: str):
    for entry in sourced_playbooks():
        if entry.playbook_id != playbook_id:
            continue
        for citation in entry.citations:
            if citation.reference == reference:
                return citation
    return None


class PlaybookCitationRepairTests(unittest.TestCase):
    def test_no_legacy_wstg_url_remains(self) -> None:
        citations = _wstg_citations()
        self.assertEqual(len(citations), BASELINE_PLAYBOOK_COUNT)
        for playbook_id, citation in citations.items():
            url = citation.url
            self.assertNotIn("v42/", url, f"{playbook_id} still uses the bad v42 alias")
            self.assertNotIn(
                "www-project-web-security-testing-guide",
                url,
                f"{playbook_id} still uses the owasp.org project-page scheme",
            )
            if playbook_id in V42_PLAYBOOK_IDS:
                # Single documented exception: the verification document recorded
                # this topic only at its v4.2 path, so the v4.2 URL is pinned
                # verbatim rather than guessed into a v5 path.
                self.assertEqual(url, VERIFIED_WSTG_URLS[playbook_id])
                continue
            self.assertTrue(
                url.startswith("https://wstg.owasp.org/latest/"),
                f"{playbook_id} must cite the current guide, got {url}",
            )
            self.assertNotIn(
                "4-Web_Application_Security_Testing",
                url,
                f"{playbook_id} still uses the v4.2-era URL segment",
            )

    def test_every_wstg_url_matches_the_verified_mapping(self) -> None:
        citations = _wstg_citations()
        self.assertEqual(
            {playbook_id: citation.url for playbook_id, citation in citations.items()},
            VERIFIED_WSTG_URLS,
            "WSTG URLs must match the verified section-3 mapping exactly",
        )

    def test_ldap_url_is_the_current_injection_path(self) -> None:
        citation = _wstg_citations()["PB-WSTG-INPV-05-LDAP"]
        self.assertEqual(
            citation.url,
            "https://wstg.owasp.org/latest/11-Injection/05-LDAP_Injection",
        )
        self.assertNotIn("07-Input_Validation_Testing", citation.url)
        # v4.2 reference numbering is kept for consistency across the file; the
        # URL is the current guide's grouping.
        self.assertEqual(citation.reference, "WSTG-INPV-06")

    def test_removed_unsupported_citations_are_gone(self) -> None:
        entries = {entry.playbook_id: entry for entry in sourced_playbooks()}
        bola = entries["PB-WSTG-APIT-02-BOLA"]
        self.assertNotIn(
            "https://portswigger.net/web-security/api-testing",
            {citation.url for citation in bola.citations},
        )
        self.assertNotIn("api-testing", {citation.reference for citation in bola.citations})
        # The WSTG-APIT-02 citation still carries the object-level authorization
        # claim, so the playbook is not left uncited.
        self.assertIn(
            "WSTG-APIT-02",
            {citation.reference for citation in bola.citations},
        )

        race = entries["PB-WSTG-BUSL-04-RACE"]
        race_wstg = [
            citation for citation in race.citations if citation.reference == "WSTG-BUSL-04"
        ]
        self.assertEqual(len(race_wstg), 1, "the process-timing citation must stay single")
        excerpt = race_wstg[0].excerpt.lower()
        for term in ("concurren", "race", "twice", "overlap", "simultaneous"):
            self.assertNotIn(
                term,
                excerpt,
                f"WSTG-BUSL-04 excerpt still makes a concurrency claim: {term}",
            )
        # The concurrency methodology is carried by the race-conditions citation.
        self.assertIn(
            "https://portswigger.net/web-security/race-conditions",
            {citation.url for citation in race.citations},
        )

    def test_excerpt_claims_are_consistent_with_their_source_scope(self) -> None:
        for playbook_id, reference, phrase in UNSUPPORTED_PHRASES:
            citation = _citation(playbook_id, reference)
            self.assertIsNotNone(
                citation, f"missing citation {playbook_id}/{reference}"
            )
            assert citation is not None
            self.assertNotIn(
                phrase,
                citation.excerpt,
                f"{playbook_id}/{reference} still claims {phrase!r}",
            )

        # The repaired excerpts must still state the supported claim.
        hsts = _citation("PB-WSTG-CONF-07-HEADER-POLICY", "WSTG-CONF-07")
        assert hsts is not None
        self.assertIn("Strict-Transport-Security", hsts.excerpt)

        methods = _citation("PB-WSTG-CONFIG-05-METHODS", "CWE-650")
        assert methods is not None
        self.assertIn("GET", methods.excerpt)
        self.assertIn("state change", methods.excerpt)

        cors = _citation("PB-WSTG-CLNT-07-CORS", "CWE-942")
        assert cors is not None
        self.assertIn("analogy", cors.excerpt.lower())
        self.assertIn("not the operative", cors.excerpt.lower())

    def test_all_playbooks_still_validate(self) -> None:
        entries = sourced_playbooks()
        self.assertEqual(len(entries), BASELINE_PLAYBOOK_COUNT)
        taxonomy_ids = {str(entry[0]) for entry in CLASSES}
        for entry in entries:
            self.assertTrue(entry.class_ids, entry.playbook_id)
            for class_id in entry.class_ids:
                self.assertIn(
                    class_id,
                    taxonomy_ids,
                    f"{entry.playbook_id} claims unknown class {class_id}",
                )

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
            self.assertEqual(set(stored), {entry.playbook_id for entry in entries})

    def test_review_state_is_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = Store(root / "state.sqlite3")
            system = build_mock_system(store, root)
            registry = system["playbooks"]
            for item in registry.list_playbooks():
                if not str(item["playbook_id"]).startswith("PB-WSTG-"):
                    continue
                self.assertEqual(item["status"], "DRAFT", item["playbook_id"])
                self.assertEqual(item["version"], 1, item["playbook_id"])
                for source in item["sources"]:
                    self.assertEqual(
                        source["source_review_state"],
                        "UNREVIEWED",
                        f"{item['playbook_id']} unexpectedly promoted a source snapshot",
                    )
            quality = registry.source_quality_report()
            self.assertEqual(quality["reviewed_snapshots"], 0)
            self.assertFalse(quality["external_access"])


if __name__ == "__main__":
    unittest.main()
