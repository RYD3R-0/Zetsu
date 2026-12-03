"""Safe local class-specific vulnerability fixtures.

The runtime simulates server-side security semantics for approved vulnerability
classes without sending traffic, opening sockets, parsing untrusted files, or
executing commands. Payloads are fixed synthetic markers, not arbitrary input.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from research_core.domain import OperationIntent
from research_core.dispatch import require_dispatch_grant
from research_core.execution import RuntimeExchange


@dataclass(frozen=True)
class ClassFixture:
    class_key: str
    vulnerability_class: str
    subclass_id: str
    path: str
    payload: str
    observation: str
    impact: str


CLASS_FIXTURES: dict[str, ClassFixture] = {
    "sql_injection": ClassFixture(
        class_key="sql_injection",
        vulnerability_class="INJECTION",
        subclass_id="INJ-04",
        path="/synthetic/sql",
        payload="synthetic-sqli-marker",
        observation="query_semantics_changed",
        impact="Synthetic query predicate was altered by untrusted input.",
    ),
    "reflected_xss": ClassFixture(
        class_key="reflected_xss",
        vulnerability_class="INJECTION",
        subclass_id="INJ-01",
        path="/synthetic/xss",
        payload="synthetic-xss-marker",
        observation="rendered_unescaped",
        impact="Synthetic markup was rendered without output encoding.",
    ),
    "ssrf": ClassFixture(
        class_key="ssrf",
        vulnerability_class="SSRF",
        subclass_id="SRF-01",
        path="/synthetic/fetch",
        payload="http://169.254.169.254/latest/meta-data/",
        observation="internal_request_allowed",
        impact="Synthetic server-side fetch reached an internal metadata destination.",
    ),
    "xxe": ClassFixture(
        class_key="xxe",
        vulnerability_class="XXE",
        subclass_id="SRF-02",
        path="/synthetic/xml",
        payload="synthetic-xxe-entity",
        observation="entity_resolved",
        impact="A synthetic external entity was resolved by the parser.",
    ),
    "path_traversal": ClassFixture(
        class_key="path_traversal",
        vulnerability_class="PATH_TRAVERSAL",
        subclass_id="SRF-03",
        path="/synthetic/file",
        payload="../../etc/passwd",
        observation="path_escaped",
        impact="Synthetic file read escaped the intended storage root.",
    ),
    "deserialization": ClassFixture(
        class_key="deserialization",
        vulnerability_class="DESERIALIZATION",
        subclass_id="SRF-07",
        path="/synthetic/deserialize",
        payload="synthetic-serialized-object",
        observation="object_instantiated",
        impact="A synthetic serialized object crossed a trust boundary.",
    ),
    "cache_poisoning": ClassFixture(
        class_key="cache_poisoning",
        vulnerability_class="CACHE_POISONING",
        subclass_id="BRW-07",
        path="/synthetic/cache",
        payload="synthetic-cache-key-marker",
        observation="cache_stored_shared",
        impact="Synthetic unkeyed input was stored in a shared cache.",
    ),
    "security_header": ClassFixture(
        class_key="security_header",
        vulnerability_class="MISCONFIGURATION",
        subclass_id="MIS-04",
        path="/synthetic/headers",
        payload="synthetic-header-marker",
        observation="security_header_missing",
        impact="A required browser security header was absent.",
    ),
    "command_injection": ClassFixture(
        class_key="command_injection",
        vulnerability_class="INJECTION",
        subclass_id="INJ-06",
        path="/synthetic/command",
        payload="synthetic-command-marker",
        observation="command_executed",
        impact="A synthetic command marker reached an OS command execution path.",
    ),
    "ssti": ClassFixture(
        class_key="ssti",
        vulnerability_class="INJECTION",
        subclass_id="INJ-07",
        path="/synthetic/template",
        payload="synthetic-template-expression",
        observation="template_evaluated",
        impact="A synthetic template expression was evaluated server-side.",
    ),
    "ldap_injection": ClassFixture(
        class_key="ldap_injection",
        vulnerability_class="INJECTION",
        subclass_id="INJ-08",
        path="/synthetic/ldap",
        payload="synthetic-ldap-filter",
        observation="filter_semantics_changed",
        impact="Synthetic directory-filter semantics were altered by untrusted input.",
    ),
    "open_redirect": ClassFixture(
        class_key="open_redirect",
        vulnerability_class="OPEN_REDIRECT",
        subclass_id="BRW-04",
        path="/synthetic/redirect",
        payload="https://synthetic.example.invalid/redirect-target",
        observation="external_redirect_followed",
        impact="A synthetic untrusted destination was accepted for redirection.",
    ),
    "csrf": ClassFixture(
        class_key="csrf",
        vulnerability_class="CSRF",
        subclass_id="BRW-01",
        path="/synthetic/csrf",
        payload="synthetic-csrf-marker",
        observation="state_change_without_token",
        impact="A synthetic state change completed without an anti-CSRF token.",
    ),
    "debug_exposure": ClassFixture(
        class_key="debug_exposure",
        vulnerability_class="MISCONFIGURATION",
        subclass_id="MIS-02",
        path="/synthetic/debug",
        payload="synthetic-debug-marker",
        observation="debug_interface_exposed",
        impact="A synthetic debug interface was reachable in the application context.",
    ),
    "parser_processing": ClassFixture(
        class_key="parser_processing",
        vulnerability_class="FILE_HANDLING",
        subclass_id="SRF-06",
        path="/synthetic/parser",
        payload="synthetic-parser-metadata",
        observation="parser_metadata_evaluated",
        impact="Synthetic parser metadata was evaluated outside the safe metadata boundary.",
    ),
}



def fixture_for(class_key: str) -> ClassFixture:
    fixture = CLASS_FIXTURES.get(class_key)
    if fixture is None:
        raise ValueError(f"Unknown synthetic class fixture: {class_key}")
    return fixture


class SyntheticClassRuntime:
    """Deterministic, networkless class-specific runtime."""

    def __init__(self, *, secure: bool = False):
        self.secure = secure
        self.calls = 0

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        require_dispatch_grant()
        self.calls += 1
        headers = {
            str(name).lower(): str(value)
            for name, value in intent.request_headers
        }
        class_key = headers.get("x-mock-class", "").strip()
        payload = headers.get("x-mock-payload", "").strip()
        fixture = CLASS_FIXTURES.get(class_key)
        body: dict[str, object] = {
            "fixture": "synthetic-class-security",
            "synthetic": True,
            "network": "not-used",
            "api_surface": "CLASS_FIXTURE",
            "class_key": class_key or "unknown",
            "payload_accepted": False,
            "observed": False,
            "vulnerable": False,
            "blocked": True,
            "impact": "",
        }
        status = 200
        if fixture is None:
            status = 404
            body.update({"reason": "unknown_class_fixture"})
        elif payload != fixture.payload:
            status = 400
            body.update({"reason": "invalid_synthetic_payload_marker"})
        else:
            body.update(
                {
                    "payload_accepted": True,
                    "observed": True,
                    "vulnerability_class": fixture.vulnerability_class,
                    "subclass_id": fixture.subclass_id,
                    "observation": fixture.observation,
                    "impact": fixture.impact,
                }
            )
            if self.secure:
                body.update(
                    {
                        "vulnerable": False,
                        "blocked": True,
                        "secure_control": "ENFORCED",
                    }
                )
            else:
                body.update(
                    {
                        "vulnerable": True,
                        "blocked": False,
                        fixture.observation: True,
                    }
                )
                if class_key == "ssrf":
                    body["synthetic_destination"] = "169.254.169.254"
                    body["metadata_exposed"] = True
                elif class_key == "path_traversal":
                    body["synthetic_file"] = "synthetic-passwd-content"
                elif class_key == "sql_injection":
                    body["synthetic_rows"] = ["synthetic-row-1", "synthetic-row-2"]
                elif class_key == "reflected_xss":
                    body["rendered_marker"] = "<script>synthetic-marker</script>"
                elif class_key == "xxe":
                    body["synthetic_entity_value"] = "synthetic-secret"
                elif class_key == "deserialization":
                    body["synthetic_object_type"] = "SyntheticGadget"
                elif class_key == "cache_poisoning":
                    body["synthetic_victim_response"] = "poisoned"
                elif class_key == "command_injection":
                    body["synthetic_command_output"] = "synthetic-command-result"
                elif class_key == "ssti":
                    body["synthetic_template_output"] = "synthetic-template-result"
                elif class_key == "ldap_injection":
                    body["synthetic_directory_rows"] = ["synthetic-directory-row"]
                elif class_key == "open_redirect":
                    body["synthetic_location"] = "https://synthetic.example.invalid/redirect-target"
                elif class_key == "csrf":
                    body["synthetic_state_change"] = True
                elif class_key == "debug_exposure":
                    body["synthetic_debug_data"] = {"build": "synthetic", "trace": "fixture"}
                elif class_key == "parser_processing":
                    body["synthetic_parser_result"] = "metadata-evaluated"
        return RuntimeExchange(
            request={
                "method": intent.method.upper(),
                "url": intent.url,
                "account_context": intent.account_context,
                "variation": intent.variation,
                "class_key": class_key,
                "synthetic_payload": payload,
                "api_surface": "CLASS_FIXTURE",
            },
            response={
                "status": status,
                "headers": {"content-type": "application/json"},
                "body": json.dumps(body, sort_keys=True),
            },
        )
