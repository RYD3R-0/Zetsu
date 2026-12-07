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
    # Evidence fields emitted by the fixture in vulnerable mode. Keeping these on
    # the fixture removes a growing if/elif chain from the runtime and makes
    # adding a subclass a pure-data change.
    evidence: tuple[tuple[str, object], ...] = ()
    # Human-readable control that must block the payload in secure mode.
    secure_control: str = "ENFORCED"
    # If the caller supplies this control header value, the fixture models the
    # secure implementation and blocks the payload. The result is therefore a
    # function of the requested test condition, not a fixed instance flag, so a
    # single runtime can exercise both the vulnerable and the secure case for
    # the same class and be compared.
    secure_control_value: str = "enforced"


CLASS_FIXTURES: dict[str, ClassFixture] = {
    "sql_injection": ClassFixture(
        class_key="sql_injection",
        vulnerability_class="INJECTION",
        subclass_id="INJ-04",
        path="/synthetic/sql",
        payload="synthetic-sqli-marker",
        observation="query_semantics_changed",
        impact="Synthetic query predicate was altered by untrusted input.",
        evidence=(("synthetic_rows", ["synthetic-row-1", "synthetic-row-2"]),),
    ),
    "reflected_xss": ClassFixture(
        class_key="reflected_xss",
        vulnerability_class="INJECTION",
        subclass_id="INJ-01",
        path="/synthetic/xss",
        payload="synthetic-xss-marker",
        observation="rendered_unescaped",
        impact="Synthetic markup was rendered without output encoding.",
        evidence=(("rendered_marker", "<script>synthetic-marker</script>"),),
    ),
    "ssrf": ClassFixture(
        class_key="ssrf",
        vulnerability_class="SSRF",
        subclass_id="SRF-01",
        path="/synthetic/fetch",
        payload="http://169.254.169.254/latest/meta-data/",
        observation="internal_request_allowed",
        impact="Synthetic server-side fetch reached an internal metadata destination.",
        evidence=(
            ("synthetic_destination", "169.254.169.254"),
            ("metadata_exposed", True),
        ),
    ),
    "xxe": ClassFixture(
        class_key="xxe",
        vulnerability_class="XXE",
        subclass_id="SRF-02",
        path="/synthetic/xml",
        payload="synthetic-xxe-entity",
        observation="entity_resolved",
        impact="A synthetic external entity was resolved by the parser.",
        evidence=(("synthetic_entity_value", "synthetic-secret"),),
    ),
    "path_traversal": ClassFixture(
        class_key="path_traversal",
        vulnerability_class="PATH_TRAVERSAL",
        subclass_id="SRF-03",
        path="/synthetic/file",
        payload="../../etc/passwd",
        observation="path_escaped",
        impact="Synthetic file read escaped the intended storage root.",
        evidence=(("synthetic_file", "synthetic-passwd-content"),),
    ),
    "deserialization": ClassFixture(
        class_key="deserialization",
        vulnerability_class="DESERIALIZATION",
        subclass_id="SRF-07",
        path="/synthetic/deserialize",
        payload="synthetic-serialized-object",
        observation="object_instantiated",
        impact="A synthetic serialized object crossed a trust boundary.",
        evidence=(("synthetic_object_type", "SyntheticGadget"),),
    ),
    "cache_poisoning": ClassFixture(
        class_key="cache_poisoning",
        vulnerability_class="CACHE_POISONING",
        subclass_id="BRW-07",
        path="/synthetic/cache",
        payload="synthetic-cache-key-marker",
        observation="cache_stored_shared",
        impact="Synthetic unkeyed input was stored in a shared cache.",
        evidence=(("synthetic_victim_response", "poisoned"),),
    ),
    "security_header": ClassFixture(
        class_key="security_header",
        vulnerability_class="MISCONFIGURATION",
        subclass_id="MIS-04",
        path="/synthetic/headers",
        payload="synthetic-header-marker",
        observation="security_header_missing",
        impact="A required browser security header was absent.",
        evidence=(("synthetic_missing_header", "content-security-policy"),),
    ),
    "command_injection": ClassFixture(
        class_key="command_injection",
        vulnerability_class="INJECTION",
        subclass_id="INJ-06",
        path="/synthetic/command",
        payload="synthetic-command-marker",
        observation="command_executed",
        impact="A synthetic command marker reached an OS command execution path.",
        evidence=(("synthetic_command_output", "synthetic-command-result"),),
    ),
    "ssti": ClassFixture(
        class_key="ssti",
        vulnerability_class="INJECTION",
        subclass_id="INJ-07",
        path="/synthetic/template",
        payload="synthetic-template-expression",
        observation="template_evaluated",
        impact="A synthetic template expression was evaluated server-side.",
        evidence=(("synthetic_template_output", "synthetic-template-result"),),
    ),
    "ldap_injection": ClassFixture(
        class_key="ldap_injection",
        vulnerability_class="INJECTION",
        subclass_id="INJ-08",
        path="/synthetic/ldap",
        payload="synthetic-ldap-filter",
        observation="filter_semantics_changed",
        impact="Synthetic directory-filter semantics were altered by untrusted input.",
        evidence=(("synthetic_directory_rows", ["synthetic-directory-row"]),),
    ),
    "open_redirect": ClassFixture(
        class_key="open_redirect",
        vulnerability_class="OPEN_REDIRECT",
        subclass_id="BRW-04",
        path="/synthetic/redirect",
        payload="https://synthetic.example.invalid/redirect-target",
        observation="external_redirect_followed",
        impact="A synthetic untrusted destination was accepted for redirection.",
        evidence=(
            ("synthetic_location", "https://synthetic.example.invalid/redirect-target"),
        ),
    ),
    "csrf": ClassFixture(
        class_key="csrf",
        vulnerability_class="CSRF",
        subclass_id="BRW-01",
        path="/synthetic/csrf",
        payload="synthetic-csrf-marker",
        observation="state_change_without_token",
        impact="A synthetic state change completed without an anti-CSRF token.",
        evidence=(("synthetic_state_change", True),),
    ),
    "debug_exposure": ClassFixture(
        class_key="debug_exposure",
        vulnerability_class="MISCONFIGURATION",
        subclass_id="MIS-02",
        path="/synthetic/debug",
        payload="synthetic-debug-marker",
        observation="debug_interface_exposed",
        impact="A synthetic debug interface was reachable in the application context.",
        evidence=(
            ("synthetic_debug_data", {"build": "synthetic", "trace": "fixture"}),
        ),
    ),
    "parser_processing": ClassFixture(
        class_key="parser_processing",
        vulnerability_class="FILE_HANDLING",
        subclass_id="SRF-06",
        path="/synthetic/parser",
        payload="synthetic-parser-metadata",
        observation="parser_metadata_evaluated",
        impact="Synthetic parser metadata was evaluated outside the safe metadata boundary.",
        evidence=(("synthetic_parser_result", "metadata-evaluated"),),
    ),
    # --- Server-side subclasses that are deterministically mock-representable ---
    "stored_xss": ClassFixture(
        class_key="stored_xss",
        vulnerability_class="INJECTION",
        subclass_id="INJ-02",
        path="/synthetic/stored-xss",
        payload="synthetic-stored-xss-marker",
        observation="persisted_markup_rendered",
        impact="Persisted synthetic markup was served to a later reader unescaped.",
        evidence=(
            ("synthetic_persisted_marker", "<script>synthetic-stored</script>"),
        ),
    ),
    "html_injection": ClassFixture(
        class_key="html_injection",
        vulnerability_class="INJECTION",
        subclass_id="INJ-09",
        path="/synthetic/html-injection",
        payload="synthetic-html-marker",
        observation="markup_rendered_unescaped",
        impact="Synthetic markup was rendered into the response without escaping.",
        evidence=(("rendered_html", "<b>synthetic-html</b>"),),
    ),
    "nosql_injection": ClassFixture(
        class_key="nosql_injection",
        vulnerability_class="INJECTION",
        subclass_id="INJ-05",
        path="/synthetic/nosql",
        payload="synthetic-nosql-operator",
        observation="nosql_query_semantics_changed",
        impact="A synthetic query operator changed document-store query semantics.",
        evidence=(("synthetic_documents", ["synthetic-doc-1"]),),
    ),
    "cors_misconfiguration": ClassFixture(
        class_key="cors_misconfiguration",
        vulnerability_class="BROWSER_SECURITY",
        subclass_id="BRW-02",
        path="/synthetic/cors",
        payload="https://synthetic.example.invalid",
        observation="arbitrary_origin_reflected",
        impact="A synthetic untrusted Origin was reflected with credentials allowed.",
        evidence=(
            ("synthetic_allow_origin", "https://synthetic.example.invalid"),
            ("synthetic_allow_credentials", True),
        ),
    ),
    "cache_deception": ClassFixture(
        class_key="cache_deception",
        vulnerability_class="BROWSER_SECURITY",
        subclass_id="BRW-08",
        path="/synthetic/cache-deception",
        payload="synthetic-cache-deception-marker",
        observation="authenticated_content_cached",
        impact="Synthetic authenticated content was stored under a cacheable path.",
        evidence=(("synthetic_cached_private", True),),
    ),
    "host_header_injection": ClassFixture(
        class_key="host_header_injection",
        vulnerability_class="BROWSER_SECURITY",
        subclass_id="BRW-06",
        path="/synthetic/host-header",
        payload="synthetic.invalid-host.example",
        observation="forwarded_host_trusted",
        impact="A synthetic untrusted Host value reached a trusted URL construction.",
        evidence=(
            ("synthetic_trusted_host", "synthetic.invalid-host.example"),
            ("synthetic_absolute_url", "https://synthetic.invalid-host.example/reset"),
        ),
    ),
    "referer_validation": ClassFixture(
        class_key="referer_validation",
        vulnerability_class="BROWSER_SECURITY",
        subclass_id="BRW-09",
        path="/synthetic/referer",
        payload="https://synthetic.example.invalid/page",
        observation="foreign_referer_accepted",
        impact="A synthetic foreign Referer was accepted as a trusted origin.",
        evidence=(("synthetic_accepted_referer", "https://synthetic.example.invalid/page"),),
    ),
    "backup_exposure": ClassFixture(
        class_key="backup_exposure",
        vulnerability_class="MISCONFIGURATION",
        subclass_id="MIS-05",
        path="/synthetic/backup",
        payload="synthetic-backup-marker",
        observation="backup_artifact_served",
        impact="A synthetic backup artifact was served over the application surface.",
        evidence=(("synthetic_backup_contents", "synthetic-backup-config"),),
    ),
    "auth_configuration": ClassFixture(
        class_key="auth_configuration",
        vulnerability_class="MISCONFIGURATION",
        subclass_id="MIS-06",
        path="/synthetic/auth-config",
        payload="synthetic-auth-config-marker",
        observation="unsafe_auth_default",
        impact="A synthetic unsafe authentication default weakened the control.",
        evidence=(("synthetic_default_credential", "synthetic-default"),),
    ),
    "infrastructure_cache": ClassFixture(
        class_key="infrastructure_cache",
        vulnerability_class="MISCONFIGURATION",
        subclass_id="MIS-07",
        path="/synthetic/infra-cache",
        payload="synthetic-infra-cache-marker",
        observation="shared_cache_mixed_contexts",
        impact="A synthetic shared cache mixed responses from different contexts.",
        evidence=(("synthetic_cache_key_omitted", True),),
    ),
    "transaction_manipulation": ClassFixture(
        class_key="transaction_manipulation",
        vulnerability_class="BUSINESS_LOGIC",
        subclass_id="BL-02",
        path="/synthetic/transaction",
        payload="synthetic-negative-quantity",
        observation="client_controlled_value_accepted",
        impact="A synthetic client-supplied economic value was accepted unchecked.",
        evidence=(("synthetic_accepted_total", -1),),
    ),
    "toctou": ClassFixture(
        class_key="toctou",
        vulnerability_class="BUSINESS_LOGIC",
        subclass_id="BL-04",
        path="/synthetic/toctou",
        payload="synthetic-toctou-marker",
        observation="state_changed_between_check_and_use",
        impact="A synthetic check and its use observed different state.",
        evidence=(("synthetic_used_after_check", True),),
    ),
    "privilege_escalation": ClassFixture(
        class_key="privilege_escalation",
        vulnerability_class="BROKEN_ACCESS_CONTROL",
        subclass_id="AZ-03",
        path="/synthetic/privilege",
        payload="synthetic-role-marker",
        observation="privilege_escalated",
        impact="A synthetic identity gained a role it was not authorized to hold.",
        evidence=(("synthetic_granted_role", "administrator"),),
    ),
    "cross_api_authorization": ClassFixture(
        class_key="cross_api_authorization",
        vulnerability_class="BROKEN_ACCESS_CONTROL",
        subclass_id="AZ-07",
        path="/synthetic/cross-api",
        payload="synthetic-cross-api-marker",
        observation="authorization_inconsistent_across_interfaces",
        impact="Equivalent synthetic resources were authorized differently across interfaces.",
        evidence=(("synthetic_rest_denied", True), ("synthetic_rest_denied_graphql_allowed", True)),
    ),
    "account_takeover": ClassFixture(
        class_key="account_takeover",
        vulnerability_class="AUTHENTICATION",
        subclass_id="AUTH-02",
        path="/synthetic/account-takeover",
        payload="synthetic-identity-transfer-marker",
        observation="identity_ownership_transferred",
        impact="Synthetic identity ownership moved without authorization.",
        evidence=(("synthetic_new_owner", "account-b"),),
    ),
    "oauth_flaw": ClassFixture(
        class_key="oauth_flaw",
        vulnerability_class="AUTHENTICATION",
        subclass_id="AUTH-06",
        path="/synthetic/oauth",
        payload="https://synthetic.example.invalid/callback",
        observation="redirect_uri_accepted_untracked",
        impact="A synthetic unregistered redirect target was accepted by the authorization flow.",
        evidence=(("synthetic_accepted_redirect", "https://synthetic.example.invalid/callback"),),
    ),
    "registration_flaw": ClassFixture(
        class_key="registration_flaw",
        vulnerability_class="AUTHENTICATION",
        subclass_id="AUTH-07",
        path="/synthetic/registration",
        payload="synthetic-unverified-lifecycle-marker",
        observation="lifecycle_verified_without_proof",
        impact="A synthetic identity was activated without its verification step.",
        evidence=(("synthetic_verified_without_proof", True),),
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
        # The secure variant is a property of the requested test condition, not
        # of the runtime instance. This lets one runtime produce both outcomes
        # so baseline and controlled-secure comparisons are possible.
        requested_control = headers.get("x-mock-control", "").strip().lower()
        fixture = CLASS_FIXTURES.get(class_key)
        secure = self.secure or (
            fixture is not None
            and requested_control == fixture.secure_control_value
        )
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
            if secure:
                body.update(
                    {
                        "vulnerable": False,
                        "blocked": True,
                        "secure_control": fixture.secure_control,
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
                for key, value in fixture.evidence:
                    body[key] = value
        return RuntimeExchange(
            request={
                "method": intent.method.upper(),
                "url": intent.url,
                "account_context": intent.account_context,
                "variation": intent.variation,
                "class_key": class_key,
                "synthetic_payload": payload,
                "requested_control": requested_control or "default",
                "api_surface": "CLASS_FIXTURE",
            },
            response={
                "status": status,
                "headers": {"content-type": "application/json"},
                "body": json.dumps(body, sort_keys=True),
            },
        )
