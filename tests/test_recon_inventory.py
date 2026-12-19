"""Offline recon inventory import: subdomains, DNS, httpx and Nmap XML."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.program_policy import ProgramPolicyIngestor
from research_core.recon_inventory import (
    ReconInventoryService,
    detect_inventory_kind,
    parse_inventory_artifact,
)
from research_core.store import Store

_GET_POLICY = """# Recon Lab
## In scope
- app.example.test
- lab.example.test
## Rules
- GET requests are permitted
- 600 requests per minute
"""


class ReconInventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "inventory",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="local test"
                ),
                ScopeRule.wildcard(
                    "*.lab.example.test", source_reference="local test"
                ),
            ],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.service = ReconInventoryService(
            self.store, self.system["evidence"]
        )

    def _write(self, name: str, content: str | bytes) -> Path:
        path = self.root / name
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        return path

    def _evidence_text(self, evidence_id: str) -> str:
        raw = self.system["evidence"].read_verified(
            evidence_id,
            accessor="test-recon-inventory",
            purpose="assertion",
        )
        return raw if isinstance(raw, str) else raw.decode("utf-8")

    def test_detection_and_subdomain_list_scope_filtering(self) -> None:
        artifact = self._write(
            "hosts.txt",
            "# comment\napi.lab.example.test\n"
            "evil.example.net\napp.example.test\n"
            "not a host\n",
        )
        self.assertEqual(
            detect_inventory_kind(artifact.read_bytes(), name="hosts.txt"),
            "subdomain_list",
        )
        summary = self.service.import_artifact(
            self.engagement_id, path=artifact, label="subdomain inventory"
        )
        self.assertEqual(summary["inventory_kind"], "subdomain_list")
        self.assertEqual(summary["entries_imported"], 2)
        self.assertEqual(summary["skipped"]["out_of_scope"], 1)
        self.assertEqual(summary["skipped"]["invalid"], 1)
        self.assertEqual(summary["assets"], 2)
        self.assertGreaterEqual(summary["features_mapped"], 2)
        self.assertGreaterEqual(summary["leads_created"], 2)
        self.assertFalse(summary["network_request_sent"])
        self.assertFalse(summary["observed_by_zetsu"])
        # In-scope hosts became assets; the out-of-scope host did not.
        origins = {item["origin"] for item in self.store.list_assets(self.engagement_id)}
        self.assertIn("https://api.lab.example.test", origins)
        self.assertNotIn("https://evil.example.net", origins)
        # Evidence is encrypted and contains only bounded normalized observations.
        payload = json.loads(self._evidence_text(summary["evidence_id"]))
        self.assertEqual(payload["source"], "operator-supplied-recon-artifact")
        self.assertFalse(payload["live_network_request_sent"])
        self.assertNotIn("evil.example.net", json.dumps(payload))
        self.assertTrue(self.store.list_events(self.engagement_id))
        self.assertTrue(
            self.store.list_system_events(
                self.engagement_id, event_type="RECON_INVENTORY_IMPORTED"
            )
        )

    def test_dns_records_json_keeps_txt_value_out_of_evidence(self) -> None:
        document = {
            "records": [
                {
                    "host": "app.example.test",
                    "record_type": "A",
                    "value": "203.0.113.10",
                },
                {
                    "host": "app.example.test",
                    "record_type": "AAAA",
                    "value": "2001:db8::10",
                },
                {
                    "host": "app.example.test",
                    "record_type": "CNAME",
                    "value": "origin.app.example.test",
                },
                {
                    "host": "app.example.test",
                    "record_type": "TXT",
                    "value": "verification-token-SUPER_SECRET",
                },
                {
                    "host": "outsider.example.net",
                    "record_type": "A",
                    "value": "203.0.113.99",
                },
            ]
        }
        path = self._write("dns.json", json.dumps(document))
        self.assertEqual(detect_inventory_kind(path.read_bytes(), name="dns.json"), "dns_json")
        summary = self.service.import_artifact(self.engagement_id, path=path)
        self.assertEqual(summary["counts"]["dns_records"], 4)
        self.assertEqual(summary["skipped"]["out_of_scope"], 1)
        evidence = self._evidence_text(summary["evidence_id"])
        self.assertNotIn("verification-token-SUPER_SECRET", evidence)
        payload = json.loads(evidence)
        txt_records = [
            item for item in payload["records"] if item.get("record_type") == "TXT"
        ]
        self.assertEqual(len(txt_records), 1)
        self.assertTrue(txt_records[0]["txt_present"])
        self.assertEqual(txt_records[0]["target"], "")
        self.assertEqual(txt_records[0]["txt_length"], len("verification-token-SUPER_SECRET"))
        feature_names = {
            item["name"] for item in self.store.list_features(self.engagement_id)
        }
        self.assertTrue(
            any("CNAME record for app.example.test" in name for name in feature_names)
        )
        self.assertTrue(
            any("TXT record for app.example.test" in name for name in feature_names)
        )

    def test_httpx_jsonl_maps_http_metadata_and_respects_method_policy(self) -> None:
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Recon Lab",
            source_reference="local test fixture",
            text=_GET_POLICY,
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="researcher-1",
            role="RESEARCHER",
            rationale="GET-only local policy",
        )
        lines = [
            {
                "url": "https://app.example.test/api/orders?status=open&token=QUERY_SECRET",
                "status_code": 200,
                "title": "Orders",
                "tech": ["Python", "Flask"],
                "webserver": "nginx/1.29",
                "content_length": 1234,
                "headers": {"Cookie": "session=HEADER_SECRET"},
                "body": "BODY_SECRET",
            },
            {
                "url": "https://app.example.test/admin",
                "method": "POST",
                "status_code": 403,
                "title": "Denied",
                "tech": ["Django"],
            },
            {
                "url": "https://outsider.example.net/",
                "status_code": 200,
                "title": "Outsider",
            },
        ]
        path = self._write(
            "httpx.jsonl", "\n".join(json.dumps(line) for line in lines)
        )
        self.assertEqual(
            detect_inventory_kind(path.read_bytes(), name="httpx.jsonl"),
            "httpx_jsonl",
        )
        summary = self.service.import_artifact(self.engagement_id, path=path)
        self.assertEqual(summary["inventory_kind"], "httpx_jsonl")
        self.assertEqual(summary["counts"]["http_endpoints"], 1)
        self.assertEqual(summary["skipped"]["policy_refused"], 1)
        self.assertEqual(summary["skipped"]["out_of_scope"], 1)
        evidence = self._evidence_text(summary["evidence_id"])
        for secret in ("QUERY_SECRET", "HEADER_SECRET", "BODY_SECRET"):
            self.assertNotIn(secret, evidence)
        payload = json.loads(evidence)
        http_records = [item for item in payload["records"] if item["kind"] == "http"]
        self.assertEqual(len(http_records), 1)
        self.assertEqual(http_records[0]["path"], "/api/orders")
        self.assertEqual(http_records[0]["status"], 200)
        self.assertEqual(http_records[0]["title"], "Orders")
        self.assertIn("Flask", http_records[0]["technologies"])
        self.assertEqual(http_records[0]["params"], ["status", "token"])
        applications = {
            item["name"]: item for item in self.store.list_applications(self.engagement_id)
        }
        self.assertIn("Python", applications["app.example.test"]["technology"])
        self.assertIn("nginx/1.29", applications["app.example.test"]["technology"])
        leads = self.store.list_leads(self.engagement_id)
        self.assertTrue(
            any(item["category"] == "RECON_INVENTORY_HTTP" for item in leads)
        )

    def test_nmap_xml_imports_open_services_and_skips_closed_ports(self) -> None:
        xml = b"""<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV app.example.test">
  <host>
    <status state="up"/>
    <address addr="203.0.113.10" addrtype="ipv4"/>
    <hostnames><hostname name="app.example.test" type="user"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.29"/>
        <script id="ssl-cert" output="SECRET_SCRIPT_OUTPUT"/>
      </port>
      <port protocol="tcp" portid="22">
        <state state="closed"/>
        <service name="ssh"/>
      </port>
    </ports>
  </host>
  <host>
    <status state="up"/>
    <address addr="198.51.100.9" addrtype="ipv4"/>
    <hostnames><hostname name="outsider.example.net" type="user"/></hostnames>
    <ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports>
  </host>
</nmaprun>
"""
        path = self._write("scan.xml", xml)
        self.assertEqual(detect_inventory_kind(path.read_bytes(), name="scan.xml"), "nmap_xml")
        summary = self.service.import_artifact(self.engagement_id, path=path)
        self.assertEqual(summary["inventory_kind"], "nmap_xml")
        self.assertEqual(summary["counts"]["services"], 1)
        self.assertEqual(summary["skipped"]["out_of_scope"], 1)
        self.assertGreaterEqual(summary["skipped"]["records_skipped"], 1)
        evidence = self._evidence_text(summary["evidence_id"])
        self.assertNotIn("SECRET_SCRIPT_OUTPUT", evidence)
        payload = json.loads(evidence)
        service_records = [
            item for item in payload["records"] if item["kind"] == "service"
        ]
        self.assertEqual(service_records[0]["port"], 443)
        self.assertEqual(service_records[0]["service"], "https")
        self.assertEqual(service_records[0]["product"], "nginx")
        self.assertEqual(service_records[0]["version"], "1.29")
        feature_names = {
            item["name"] for item in self.store.list_features(self.engagement_id)
        }
        self.assertIn("Service tcp/443 on app.example.test", feature_names)
        leads = self.store.list_leads(self.engagement_id)
        self.assertTrue(
            any(item["category"] == "RECON_INVENTORY_SERVICE" for item in leads)
        )

    def test_duplicate_import_is_idempotent_for_features_and_leads(self) -> None:
        path = self._write(
            "hosts.txt", "api.lab.example.test\napp.example.test\n"
        )
        first = self.service.import_artifact(self.engagement_id, path=path)
        features_after_first = len(self.store.list_features(self.engagement_id))
        leads_after_first = len(self.store.list_leads(self.engagement_id))
        second = self.service.import_artifact(self.engagement_id, path=path)
        self.assertGreater(first["features_mapped"], 0)
        self.assertEqual(second["features_mapped"], 0)
        self.assertEqual(second["leads_created"], 0)
        self.assertEqual(
            len(self.store.list_features(self.engagement_id)), features_after_first
        )
        self.assertEqual(
            len(self.store.list_leads(self.engagement_id)), leads_after_first
        )

    def test_cli_context_import_autodetects_inventory_and_triggers_reentry(self) -> None:
        path = self._write(
            "hosts.txt", "api.lab.example.test\napp.example.test\n"
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "context",
                    "import",
                    self.engagement_id,
                    str(path),
                    "--label",
                    "cli inventory",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        summary = json.loads(output.getvalue())
        self.assertEqual(summary["inventory_kind"], "subdomain_list")
        self.assertIn("research_reentry", summary)
        reentry = summary["research_reentry"]
        self.assertTrue(reentry["applied"])
        self.assertGreater(reentry["investigations_created"], 0)
        self.assertGreater(reentry["hypotheses_created"], 0)
        self.assertEqual(reentry["execution_authorized"], False)
        investigations = self.store.list_feature_investigations(self.engagement_id)
        self.assertGreaterEqual(len(investigations), 1)
        self.assertGreaterEqual(
            len(self.store.list_hypotheses(self.engagement_id)), 1
        )

    def test_invalid_or_unsupported_artifacts_are_refused(self) -> None:
        with self.assertRaises(ValueError):
            parse_inventory_artifact(b"not json", kind="httpx_json")
        path = self._write("bad.json", "{broken")
        self.assertEqual(
            detect_inventory_kind(path.read_bytes(), name="bad.json"), ""
        )
        with self.assertRaises(ValueError):
            self.service.import_artifact(self.engagement_id, path=path)
        # DTD/entity XML is refused before parsing.
        evil = self._write(
            "evil.xml",
            b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><nmaprun>&e;</nmaprun>',
        )
        self.assertEqual(detect_inventory_kind(evil.read_bytes(), name="evil.xml"), "nmap_xml")
        with self.assertRaises(ValueError):
            parse_inventory_artifact(evil.read_bytes(), kind="nmap_xml")


if __name__ == "__main__":
    unittest.main()
