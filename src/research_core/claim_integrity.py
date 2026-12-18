"""Structured claim scope, Evidence mapping, and conclusion verification.

This module enforces claim-to-Evidence relevance for hypothesis conclusions.
It is deterministic mock-only logic. It does not reason with an external model
and it never treats a research reference as application Evidence.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from urllib.parse import unquote, urlparse

from research_core.graphql_protocol import (
    GraphQLDocumentError,
    validate_graphql_claim_semantics,
)
from research_core.store import EvidenceStore, Store
from research_core.verification_writer import (
    CONCLUSION_VERIFICATION_ENGINE,
    verification_writer,
)

SCOPE_SCHEMA_VERSION = 1
VERIFIER_KIND = "DETERMINISTIC_CLAIM_REVIEW"
VERIFIER_PROVIDER = "local-claim-fixture"
_DEFAULT_MAX_EVIDENCE_AGE_DAYS = 30
_MISSING = object()


def _empty(value: object) -> bool:
    return value is None or value == "" or value == [] or value == {}


def _dot_get(payload: object, path: str):
    current = payload
    for part in path.split("."):
        if not isinstance(current, dict) or part not in current:
            return _MISSING
        current = current[part]
    return current


def _json_body(payload: dict) -> dict:
    response = payload.get("response", {})
    body = response.get("body") if isinstance(response, dict) else None
    if isinstance(body, dict):
        return body
    if isinstance(body, str):
        try:
            parsed = json.loads(body)
            return parsed if isinstance(parsed, dict) else {}
        except json.JSONDecodeError:
            return {}
    return {}


def _condition_value(payload: dict, path: str):
    if path.startswith("response.body."):
        return _dot_get(_json_body(payload), path[len("response.body.") :])
    return _dot_get(payload, path)


def _same_json_value(actual: object, expected: object) -> bool:
    """Compare observations without conflating absent, null, boolean, or number."""
    if actual is _MISSING or type(actual) is not type(expected):
        return False
    if isinstance(actual, dict):
        return actual.keys() == expected.keys() and all(
            _same_json_value(actual[key], expected[key]) for key in actual
        )
    if isinstance(actual, list):
        return len(actual) == len(expected) and all(
            _same_json_value(a, b) for a, b in zip(actual, expected)
        )
    return actual == expected


def _path_matches(template: str, actual: str) -> bool:
    if not template:
        return False
    pattern = re.escape(template)
    pattern = re.sub(r"\\\{[^}]+\\\}", r"[^/]+", pattern)
    return re.fullmatch(pattern, actual) is not None


def access_control_claim_scope(
    *,
    feature_name: str,
    path_template: str,
    method: str,
    vulnerability_class: str = "BROKEN_ACCESS_CONTROL",
    owner_context: str = "account-a",
    principal_context: str = "account-b",
    owner_tenant: str | None = None,
    principal_tenant: str | None = None,
    resource_id: str | None = None,
    source: str = "generated",
) -> dict[str, object]:
    """Build a precise access-control scope with explicit conclusion conditions."""
    return {
        "schema_version": SCOPE_SCHEMA_VERSION,
        "vulnerability_class": vulnerability_class,
        "dimensions": {
            "feature": feature_name,
            "endpoint": {"path_template": path_template, "methods": [method]},
            "operation": "READ_ONLY",
            "principal_context": principal_context,
            "owner_context": owner_context,
            **(
                {"owner_tenant": owner_tenant} if owner_tenant is not None else {}
            ),
            **(
                {"principal_tenant": principal_tenant}
                if principal_tenant is not None
                else {}
            ),
            "resource": resource_id or "object identifier in the endpoint path",
            "preconditions": [
                "authorized owner context",
                "authorized alternate principal context",
            ],
            "expected_observation": (
                "The alternate principal is denied access to the owner's resource"
            ),
        },
        "required_dimensions": [
            "feature",
            "endpoint",
            "operation",
            "principal_context",
            "owner_context",
            "expected_observation",
            *(["owner_tenant"] if owner_tenant is not None else []),
            *(["principal_tenant"] if principal_tenant is not None else []),
        ],
        "coverage": {
            "endpoints": [{"path_template": path_template, "methods": [method.upper()]}],
            "resource_ids": [resource_id] if resource_id is not None else [],
        },
        "compound": False,
        "conclusion_conditions": {
            "CONFIRMED": {
                "baseline": {
                    "request.method": method.upper(),
                    "request.variation": "baseline",
                    "request.account_context": owner_context,
                    "response.status": 200,
                    "response.body.simulated_boundary_failure": False,
                    "response.body.record_owner": owner_context,
                },
                "alternate": {
                    "request.method": method.upper(),
                    "request.variation": "alternate-account",
                    "request.account_context": principal_context,
                    "response.status": 200,
                    "response.body.simulated_boundary_failure": True,
                    "response.body.record_owner": principal_context,
                },
            },
            "DISPROVEN": {
                "baseline": {
                    "request.method": method.upper(),
                    "request.variation": "baseline",
                    "request.account_context": owner_context,
                    "response.status": 200,
                    "response.body.simulated_boundary_failure": False,
                    "response.body.record_owner": owner_context,
                },
                "alternate": {
                    "request.method": method.upper(),
                    "request.variation": "alternate-account",
                    "request.account_context": principal_context,
                    "response.status": 200,
                    "response.body.simulated_boundary_failure": False,
                    "response.body.record_owner": owner_context,
                },
            },
        },
        "source": source,
    }


LIVE_CLASS_SOURCES: dict[str, dict[str, str]] = {
    "MIS-04": {
        "source": "generated-live-security-headers",
        "vulnerability_class": "MISCONFIGURATION",
    },
    "MIS-02": {
        "source": "generated-live-debug-exposure",
        "vulnerability_class": "MISCONFIGURATION",
    },
    "MIS-05": {
        "source": "generated-live-backup-exposure",
        "vulnerability_class": "MISCONFIGURATION",
    },
    "BRW-02": {
        "source": "generated-live-cors",
        "vulnerability_class": "MISCONFIGURATION",
    },
    "BRW-04": {
        "source": "generated-live-open-redirect",
        "vulnerability_class": "OPEN_REDIRECT",
    },
    "BRW-06": {
        "source": "generated-live-host-header",
        "vulnerability_class": "BROWSER_SECURITY",
    },
    "INJ-01": {
        "source": "generated-live-reflected-xss",
        "vulnerability_class": "INJECTION",
    },
    "INJ-04": {
        "source": "generated-live-sql-injection",
        "vulnerability_class": "INJECTION",
    },
    "INJ-06": {
        "source": "generated-live-command-injection",
        "vulnerability_class": "INJECTION",
    },
    "INJ-08": {
        "source": "generated-live-ldap-xpath",
        "vulnerability_class": "INJECTION",
    },
    "INJ-09": {
        "source": "generated-live-html-injection",
        "vulnerability_class": "INJECTION",
    },
    "INJ-07": {
        "source": "generated-live-ssti",
        "vulnerability_class": "INJECTION",
    },
    "INJ-05": {
        "source": "generated-live-nosql",
        "vulnerability_class": "INJECTION",
    },
    "AUTH-01": {
        "source": "generated-live-auth-bypass",
        "vulnerability_class": "AUTHENTICATION",
    },
    "AZ-01": {
        "source": "generated-live-idor",
        "vulnerability_class": "BROKEN_ACCESS_CONTROL",
    },
    "AZ-02": {
        "source": "generated-live-bfla",
        "vulnerability_class": "BROKEN_ACCESS_CONTROL",
    },
    "AZ-04": {
        "source": "generated-live-tenant-isolation",
        "vulnerability_class": "BROKEN_ACCESS_CONTROL",
    },
    "AZ-06": {
        "source": "generated-live-object-boundary",
        "vulnerability_class": "BROKEN_ACCESS_CONTROL",
    },
    "BRW-07": {
        "source": "generated-live-cache-poisoning",
        "vulnerability_class": "CACHE_POISONING",
    },
    "BRW-08": {
        "source": "generated-live-cache-deception",
        "vulnerability_class": "BROWSER_SECURITY",
    },
    "SRF-01": {
        "source": "generated-live-ssrf",
        "vulnerability_class": "SSRF",
    },
    "SRF-03": {
        "source": "generated-live-path-traversal",
        "vulnerability_class": "PATH_TRAVERSAL",
    },
    "SRF-05": {
        "source": "generated-live-file-ownership",
        "vulnerability_class": "FILE_HANDLING",
    },
    "MIS-01": {
        "source": "generated-live-sensitive-disclosure",
        "vulnerability_class": "MISCONFIGURATION",
    },
    "MIS-03": {
        "source": "generated-live-storage-exposure",
        "vulnerability_class": "MISCONFIGURATION",
    },
    "MIS-07": {
        "source": "generated-live-cache-infra",
        "vulnerability_class": "MISCONFIGURATION",
    },
    "BRW-03": {
        "source": "generated-live-clickjacking",
        "vulnerability_class": "BROWSER_SECURITY",
    },
    # Approval-bound state-changing live classes. Their probes send an exact
    # request body, so every execution needs a researcher approval bound to the
    # operation fingerprint (body digest included) and a stated recovery plan;
    # without one the attempt records INCONCLUSIVE instead of guessing.
    "AZ-03": {
        "source": "generated-live-privilege-escalation",
        "vulnerability_class": "BROKEN_ACCESS_CONTROL",
    },
    "AZ-05": {
        "source": "generated-live-mass-assignment",
        "vulnerability_class": "BROKEN_ACCESS_CONTROL",
    },
    # AUTH-06 is a read-only probe: the authorization endpoint's redirect
    # behavior for a foreign redirect_uri is observable without any write.
    "AUTH-06": {
        "source": "generated-live-oauth",
        "vulnerability_class": "AUTHENTICATION",
    },
    "AUTH-03": {
        "source": "generated-live-password-reset",
        "vulnerability_class": "AUTHENTICATION",
    },
    "MIS-06": {
        "source": "generated-live-default-credential",
        "vulnerability_class": "MISCONFIGURATION",
    },
    # Single-write, approval-bound live classes.
    "AUTH-07": {
        "source": "generated-live-registration",
        "vulnerability_class": "AUTHENTICATION",
    },
    "SRF-04": {
        "source": "generated-live-file-upload",
        "vulnerability_class": "FILE_HANDLING",
    },
    "SRF-06": {
        "source": "generated-live-file-processing",
        "vulnerability_class": "FILE_HANDLING",
    },
    "SRF-07": {
        "source": "generated-live-deserialization",
        "vulnerability_class": "DESERIALIZATION",
    },
    "BRW-01": {
        "source": "generated-live-csrf",
        "vulnerability_class": "CSRF",
    },
    "BRW-09": {
        "source": "generated-live-origin-validation",
        "vulnerability_class": "BROWSER_SECURITY",
    },
    # Multi-step approval-bound classes. The companion exchange (login, later
    # retrieval) is declared in the scope dimensions and validated by the
    # attempt service against the engagement's discovered paths.
    "INJ-02": {
        "source": "generated-live-stored-xss",
        "vulnerability_class": "INJECTION",
    },
    "AUTH-02": {
        "source": "generated-live-account-takeover",
        "vulnerability_class": "AUTHENTICATION",
    },
    "AZ-07": {
        "source": "generated-live-cross-api",
        "vulnerability_class": "BROKEN_ACCESS_CONTROL",
    },
    # AUTH-04 needs researcher-supplied MFA challenge/bypass context; the
    # class is enabled but the attempt service refuses to send any probe until
    # that context is supplied.
    "AUTH-04": {
        "source": "generated-live-mfa",
        "vulnerability_class": "AUTHENTICATION",
    },
}

# Inert markers shared by the hypothesis scope and the live probe. The verifier reads
# the marker from the scope and looks for exactly this value in the recorded exchange.
LIVE_CLASS_MARKERS: dict[str, str] = {
    "BRW-07": "zetsu-cache-probe",
    "BRW-06": "zetsu-host-probe.invalid",
    "INJ-01": "zetsu-rxss-probe<i>x</i>",
    "INJ-09": "<b>zetsu-inj-probe</b>",
    "INJ-07": "{{7*7}}",
    # MIS-07 needs a value that identifies the *baseline* identity's content. The
    # probe reads the same cacheable path as a second identity; the verifier
    # reports a finding only when that identity marker comes back inside the
    # alternate response together with a shared-cache hit header. The value is a
    # planted, inert marker: for a real target the researcher regenerates the
    # scope with the actual identity label the baseline session receives.
    "MIS-07": "zetsu-identity-a",
    # SRF-04 needs an inert marker that travels with the uploaded active
    # content, so the verifier can distinguish a real echo of the upload from
    # an unrelated page that happens to contain a tag.
    "SRF-04": "zetsu-upload-probe",
    "INJ-02": "zetsu-sxss-probe<i>x</i>",
}


def live_class_identity(scope: dict | None) -> str | None:
    """Return the enabled live subclass for a trusted live-class scope, or None.

    A scope is just stored JSON; its ``source`` alone is forgeable. This predicate
    requires the exact source registered for the subclass, the subclass's registered
    vulnerability class, a read-only operation, and the live-verifier sentinel. It is
    the single predicate used by execution, verification, and the conclusion handler.
    """
    if not isinstance(scope, dict):
        return None
    conditions = scope.get("conclusion_conditions", {})
    if not (isinstance(conditions, dict) and "LIVE_VERIFIER" in conditions):
        return None
    dimensions = scope.get("dimensions", {})
    if not isinstance(dimensions, dict):
        return None
    # Read-only probes and approval-bound state-changing probes both carry a
    # live-class identity; the attempt service decides which authorization each
    # mode requires, so the predicate itself stays permission-neutral.
    if str(dimensions.get("operation", "")).upper() not in {
        "READ_ONLY",
        "STATE_CHANGING",
    }:
        return None
    subclass_ids = dimensions.get("subclass_ids", [])
    if not isinstance(subclass_ids, list) or len(subclass_ids) != 1:
        return None
    subclass = str(subclass_ids[0]).strip().upper()
    rule = LIVE_CLASS_SOURCES.get(subclass)
    if rule is None:
        return None
    if str(scope.get("source", "")).strip() != rule["source"]:
        return None
    if (
        str(scope.get("vulnerability_class", "")).strip().upper()
        != rule["vulnerability_class"]
    ):
        return None
    expected_marker = LIVE_CLASS_MARKERS.get(subclass, "")
    if expected_marker and str(dimensions.get("marker", "")).strip() != expected_marker:
        return None
    return subclass


def live_class_claim_scope(
    *,
    feature_name: str,
    path_template: str,
    method: str,
    subclass_id: str,
    vulnerability_class: str,
    source: str = "generated-live-class",
    marker: str = "",
    control_path: str = "",
    operation: str = "READ_ONLY",
    companion_path: str = "",
    companion_method: str = "",
) -> dict[str, object]:
    """A precise live-class scope whose verdict belongs to the class verifier.

    The mock scopes encode fixture-shaped conclusion conditions. A live class must
    not be forced to match those; the registered verifier for ``subclass_id`` is the
    decision authority. The sentinel condition keeps the scope structurally precise
    for `validate_claim_scope` without pretending a fixture was observed.
    """
    identifier = str(subclass_id).strip().upper()
    canonical_marker = LIVE_CLASS_MARKERS.get(identifier, "")
    if canonical_marker:
        if marker and marker != canonical_marker:
            raise ValueError("live class marker does not match the registered marker")
        marker = canonical_marker
    dimensions: dict[str, object] = {
        "feature": feature_name,
        "endpoint": {"path_template": path_template, "methods": [method.upper()]},
        "operation": str(operation).strip().upper() or "READ_ONLY",
        "subclass_ids": [identifier],
        "verifier": "class_verifier",
    }
    if marker:
        dimensions["marker"] = str(marker)
    if control_path:
        dimensions["control_path"] = str(control_path)
    if companion_path:
        companion = str(companion_path).strip()
        if not companion.startswith("/") or companion.startswith("//"):
            raise ValueError("companion path must be root-relative")
        dimensions["companion_path"] = companion
        if companion_method:
            dimensions["companion_method"] = str(companion_method).strip().upper()
    return {
        "schema_version": SCOPE_SCHEMA_VERSION,
        "vulnerability_class": str(vulnerability_class).strip().upper(),
        "dimensions": dimensions,
        "required_dimensions": ["feature", "endpoint", "operation", "subclass_ids"],
        "coverage": {
            "endpoints": [
                {"path_template": path_template, "methods": [method.upper()]}
            ],
            "resource_ids": [],
        },
        "compound": False,
        "conclusion_conditions": {
            "LIVE_VERIFIER": {
                "subclass_id": identifier,
                "authority": "class_verifier",
            }
        },
        "source": source,
    }


DOM_XSS_LIVE_SOURCE = "generated-live-dom-xss"


def dom_xss_live_identity(scope: dict | None) -> str | None:
    """Return INJ-03 for a trusted governed browser DOM scope, else None.

    DOM XSS uses a separate governed browser path rather than the GET/HEAD
    class-sweep registry, so its identity check lives beside (not inside)
    ``LIVE_CLASS_SOURCES`` and still requires the exact source, class, operation,
    verifier sentinel, canary and marker.
    """
    if not isinstance(scope, dict):
        return None
    conditions = scope.get("conclusion_conditions", {})
    if not (isinstance(conditions, dict) and "LIVE_VERIFIER" in conditions):
        return None
    dimensions = scope.get("dimensions", {})
    if not isinstance(dimensions, dict):
        return None
    if str(dimensions.get("operation", "")).upper() != "READ_ONLY":
        return None
    subclass_ids = dimensions.get("subclass_ids", [])
    if not isinstance(subclass_ids, list) or subclass_ids != ["INJ-03"]:
        return None
    if str(scope.get("source", "")).strip() != DOM_XSS_LIVE_SOURCE:
        return None
    if str(scope.get("vulnerability_class", "")).strip().upper() != "INJECTION":
        return None
    if not str(dimensions.get("canary") or "").strip():
        return None
    if not str(dimensions.get("marker") or "").strip():
        return None
    return "INJ-03"


def dom_xss_claim_scope(
    *,
    feature_name: str,
    path_template: str,
    method: str = "GET",
    canary: str = "",
    context: str = "html",
    source: str = DOM_XSS_LIVE_SOURCE,
) -> dict[str, object]:
    """A DOM XSS live scope carrying a unique canary and inert payload marker.

    The canary is verified from the rendered page; it must be stored in the claim
    so a later verifier can distinguish an execution caused by this probe from a
    page's own script.
    """
    from research_core.dom_xss_verification import new_canary, payload_marker

    chosen_canary = str(canary or new_canary()).strip()
    marker = payload_marker(chosen_canary, context=context)
    scope = live_class_claim_scope(
        feature_name=feature_name,
        path_template=path_template,
        method=method,
        subclass_id="INJ-03",
        vulnerability_class="INJECTION",
        source=source,
        marker=marker,
    )
    dimensions = scope.setdefault("dimensions", {})
    if isinstance(dimensions, dict):
        dimensions["subclass_id"] = "INJ-03"
        dimensions["canary"] = chosen_canary
        dimensions["dom_context"] = str(context)
    return scope


CLIENT_FLOW_LIVE_SOURCE = "generated-live-client-flow"


def client_flow_live_identity(scope: dict | None) -> str | None:
    """Return INJ-10 for a trusted governed browser client-flow scope, else None."""
    if not isinstance(scope, dict):
        return None
    conditions = scope.get("conclusion_conditions", {})
    if not (isinstance(conditions, dict) and "LIVE_VERIFIER" in conditions):
        return None
    dimensions = scope.get("dimensions", {})
    if not isinstance(dimensions, dict):
        return None
    if str(dimensions.get("operation", "")).upper() != "READ_ONLY":
        return None
    subclass_ids = dimensions.get("subclass_ids", [])
    if not isinstance(subclass_ids, list) or subclass_ids != ["INJ-10"]:
        return None
    if str(scope.get("source", "")).strip() != CLIENT_FLOW_LIVE_SOURCE:
        return None
    if str(scope.get("vulnerability_class", "")).strip().upper() != "INJECTION":
        return None
    if not str(dimensions.get("canary") or "").strip():
        return None
    if not str(dimensions.get("marker") or "").strip():
        return None
    return "INJ-10"


def client_flow_claim_scope(
    *,
    feature_name: str,
    path_template: str,
    method: str = "GET",
    canary: str = "",
    context: str = "html",
    source: str = CLIENT_FLOW_LIVE_SOURCE,
) -> dict[str, object]:
    """A client-side flow scope carrying a unique canary and inert marker."""
    from research_core.dom_xss_verification import new_canary, payload_marker

    chosen_canary = str(canary or new_canary()).strip()
    marker = payload_marker(chosen_canary, context=context)
    scope = live_class_claim_scope(
        feature_name=feature_name,
        path_template=path_template,
        method=method,
        subclass_id="INJ-10",
        vulnerability_class="INJECTION",
        source=source,
        marker=marker,
    )
    dimensions = scope.setdefault("dimensions", {})
    if isinstance(dimensions, dict):
        dimensions["subclass_id"] = "INJ-10"
        dimensions["canary"] = chosen_canary
        dimensions["flow_context"] = str(context)
    return scope


REQUEST_SMUGGLING_LIVE_SOURCE = "generated-live-request-smuggling"
REQUEST_SMUGGLING_MARKER = "zetsu-smuggle-probe"


def parser_pair_live_identity(scope: dict | None) -> str | None:
    """Return BRW-05 for a trusted governed parser-pair scope, else None."""
    if not isinstance(scope, dict):
        return None
    conditions = scope.get("conclusion_conditions", {})
    if not (isinstance(conditions, dict) and "LIVE_VERIFIER" in conditions):
        return None
    dimensions = scope.get("dimensions", {})
    if not isinstance(dimensions, dict):
        return None
    if str(dimensions.get("operation", "")).upper() != "STATE_CHANGING":
        return None
    subclass_ids = dimensions.get("subclass_ids", [])
    if not isinstance(subclass_ids, list) or subclass_ids != ["BRW-05"]:
        return None
    if str(scope.get("source", "")).strip() != REQUEST_SMUGGLING_LIVE_SOURCE:
        return None
    if str(scope.get("vulnerability_class", "")).strip().upper() != "BROWSER_SECURITY":
        return None
    if str(dimensions.get("marker", "")).strip() != REQUEST_SMUGGLING_MARKER:
        return None
    return "BRW-05"


def parser_pair_claim_scope(
    *,
    feature_name: str,
    path_template: str,
    method: str = "POST",
    source: str = REQUEST_SMUGGLING_LIVE_SOURCE,
) -> dict[str, object]:
    return live_class_claim_scope(
        feature_name=feature_name,
        path_template=path_template,
        method=method,
        subclass_id="BRW-05",
        vulnerability_class="BROWSER_SECURITY",
        source=source,
        marker=REQUEST_SMUGGLING_MARKER,
        operation="STATE_CHANGING",
    )


def _path_captures(template: str, actual: str) -> list[str]:
    pattern = re.escape(template)
    pattern = re.sub(r"\\\{[^}]+\\\}", r"([^/]+)", pattern)
    match = re.fullmatch(pattern, actual)
    return list(match.groups()) if match else []


def business_logic_claim_scope(
    *,
    feature_name: str,
    path_template: str,
    method: str,
    workflow_name: str,
    transition_name: str,
    owner_context: str = "account-a",
    principal_context: str = "account-b",
    owner_tenant: str | None = None,
    principal_tenant: str | None = None,
    resource_id: str | None = None,
    source: str = "generated",
    subclass_ids: list[str] | None = None,
    operation_class: str = "READ_ONLY",
    stateful: bool = False,
    initial_state: str = "cart",
    expected_baseline_state: str = "ordered",
    expected_insecure_state: str = "ordered",
    expected_secure_state: str | None = None,
    security_invariant: str = "",
    expected_unauthorized_capability: str = "",
    mechanism: str = "workflow",
) -> dict[str, object]:
    if stateful:
        secure_state = expected_secure_state or initial_state
        selected_subclasses = list(subclass_ids or ["BL-01"])
        dimensions = {
            "feature": feature_name,
            "endpoint": {"path_template": path_template, "methods": [method.upper()]},
            "operation": operation_class,
            "stateful": True,
            "stateful_mechanism": mechanism,
            "simulated_state_change": operation_class == "STATE_CHANGING",
            "workflow_name": workflow_name,
            "transition_name": transition_name,
            "initial_state": initial_state,
            "proposed_transition": transition_name,
            "expected_baseline_state": expected_baseline_state,
            "expected_insecure_state": expected_insecure_state,
            "expected_secure_state": secure_state,
            "security_invariant": security_invariant
            or "Workflow transitions enforce actor, owner, tenant, and state preconditions.",
            "expected_unauthorized_capability": expected_unauthorized_capability
            or "An unauthorized actor changes another context's workflow state.",
            "principal_context": principal_context,
            "owner_context": owner_context,
            **({"owner_tenant": owner_tenant} if owner_tenant is not None else {}),
            **({"principal_tenant": principal_tenant} if principal_tenant is not None else {}),
            "resource": resource_id or "workflow state identifier",
            "preconditions": [
                "authorized owner workflow context",
                "authorized alternate workflow context",
                "valid baseline state before transition",
            ],
            "expected_observation": (
                "Invalid or cross-context workflow transitions are rejected"
            ),
            "subclass_ids": selected_subclasses,
        }
        required = [
            "feature",
            "endpoint",
            "operation",
            "stateful",
            "stateful_mechanism",
            "workflow_name",
            "transition_name",
            "initial_state",
            "proposed_transition",
            "security_invariant",
            "expected_unauthorized_capability",
            "principal_context",
            "owner_context",
            "expected_observation",
            "subclass_ids",
            *(["owner_tenant"] if owner_tenant is not None else []),
            *(["principal_tenant"] if principal_tenant is not None else []),
        ]
        if mechanism == "replay":
            conditions = {
                "CONFIRMED": {
                    "baseline": {
                        "request.method": method.upper(),
                        "request.variation": "baseline",
                        "request.account_context": owner_context,
                        "response.status": 200,
                        "response.body.transition_applied": True,
                    },
                    "alternate": {
                        "request.method": method.upper(),
                        "request.variation": "alternate-account",
                        "request.account_context": principal_context,
                        "response.status": 200,
                        "response.body.transition_applied": True,
                        "response.body.replay_accepted": True,
                    },
                },
                "DISPROVEN": {
                    "baseline": {
                        "request.method": method.upper(),
                        "request.variation": "baseline",
                        "request.account_context": owner_context,
                        "response.status": 200,
                        "response.body.transition_applied": True,
                    },
                    "alternate": {
                        "request.method": method.upper(),
                        "request.variation": "alternate-account",
                        "request.account_context": principal_context,
                        "response.body.transition_applied": False,
                        "response.body.idempotent_replay": True,
                    },
                },
            }
        elif mechanism == "stale_version":
            conditions = {
                "CONFIRMED": {
                    "baseline": {
                        "request.method": method.upper(),
                        "request.variation": "baseline",
                        "request.account_context": owner_context,
                        "response.status": 200,
                        "response.body.transition_applied": True,
                    },
                    "alternate": {
                        "request.method": method.upper(),
                        "request.variation": "alternate-account",
                        "request.account_context": principal_context,
                        "response.status": 200,
                        "response.body.transition_applied": True,
                        "response.body.stale_state_conflict_accepted": True,
                    },
                },
                "DISPROVEN": {
                    "baseline": {
                        "request.method": method.upper(),
                        "request.variation": "baseline",
                        "request.account_context": owner_context,
                        "response.status": 200,
                        "response.body.transition_applied": True,
                    },
                    "alternate": {
                        "request.method": method.upper(),
                        "request.variation": "alternate-account",
                        "request.account_context": principal_context,
                        "response.status": 409,
                        "response.body.transition_applied": False,
                        "response.body.race_detected": True,
                    },
                },
            }
        else:
            conditions = {
                "CONFIRMED": {
                    "baseline": {
                        "request.method": method.upper(),
                        "request.variation": "baseline",
                        "request.account_context": owner_context,
                        "response.status": 200,
                        "response.body.transition_applied": True,
                        "response.body.state_after": expected_baseline_state,
                        "response.body.state_owner": owner_context,
                    },
                    "alternate": {
                        "request.method": method.upper(),
                        "request.variation": "alternate-account",
                        "request.account_context": principal_context,
                        "response.status": 200,
                        "response.body.transition_applied": True,
                        "response.body.state_after": expected_insecure_state,
                        "response.body.state_owner": principal_context,
                    },
                },
                "DISPROVEN": {
                    "baseline": {
                        "request.method": method.upper(),
                        "request.variation": "baseline",
                        "request.account_context": owner_context,
                        "response.status": 200,
                        "response.body.transition_applied": True,
                        "response.body.state_after": expected_baseline_state,
                        "response.body.state_owner": owner_context,
                    },
                    "alternate": {
                        "request.method": method.upper(),
                        "request.variation": "alternate-account",
                        "request.account_context": principal_context,
                        "response.body.transition_applied": False,
                        "response.body.state_after": secure_state,
                        "response.body.state_owner": owner_context,
                    },
                },
            }
        return {
            "schema_version": SCOPE_SCHEMA_VERSION,
            "vulnerability_class": "BUSINESS_LOGIC",
            "dimensions": dimensions,
            "required_dimensions": required,
            "coverage": {
                "endpoints": [
                    {"path_template": path_template, "methods": [method.upper()]}
                ],
                "resource_ids": [resource_id] if resource_id is not None else [],
            },
            "compound": False,
            "conclusion_conditions": conditions,
            "source": source,
            "expected_secure_behavior": (
                "The workflow rejects invalid transition ordering and cross-context "
                "state changes while preserving owner and tenant binding."
            ),
            "candidate_insecure_behavior": (
                "An unauthorized or out-of-order transition changes another "
                "context's workflow state."
            ),
            "known_limitations": (
                "Deterministic rules evaluate declared actor, tenant, state, and "
                "transition fields; semantic workflow equivalence requires future "
                "independent review. Sequential mock scenarios do not establish "
                "real-world race-condition coverage."
            ),
            "unresolved_cases": [
                "missing baseline state",
                "missing workflow state after transition",
                "ambiguous transition ordering",
                "partial workflow coverage",
            ],
        }
    return {
        "schema_version": SCOPE_SCHEMA_VERSION,
        "vulnerability_class": "BUSINESS_LOGIC",
        "dimensions": {
            "feature": feature_name,
            "endpoint": {"path_template": path_template, "methods": [method.upper()]},
            "operation": "READ_ONLY",
            "simulated_state_change": True,
            "workflow_name": workflow_name,
            "transition_name": transition_name,
            "principal_context": principal_context,
            "owner_context": owner_context,
            **({"owner_tenant": owner_tenant} if owner_tenant is not None else {}),
            **({"principal_tenant": principal_tenant} if principal_tenant is not None else {}),
            "resource": resource_id or "workflow state identifier",
            "preconditions": [
                "authorized owner workflow context",
                "authorized alternate workflow context",
                "valid baseline state before transition",
            ],
            "expected_observation": (
                "Invalid or cross-context workflow transitions are rejected"
            ),
            **({"subclass_ids": list(subclass_ids)} if subclass_ids else {}),
        },
        "required_dimensions": [
            "feature",
            "endpoint",
            "operation",
            "workflow_name",
            "transition_name",
            "principal_context",
            "owner_context",
            "expected_observation",
            *(["owner_tenant"] if owner_tenant is not None else []),
            *(["principal_tenant"] if principal_tenant is not None else []),
            *(["subclass_ids"] if subclass_ids else []),
        ],
        "coverage": {
            "endpoints": [{"path_template": path_template, "methods": [method.upper()]}],
            "resource_ids": [resource_id] if resource_id is not None else [],
        },
        "compound": False,
        "conclusion_conditions": {
            "CONFIRMED": {
                "baseline": {
                    "request.method": method.upper(),
                    "request.variation": "baseline",
                    "request.account_context": owner_context,
                    "response.status": 200,
                    "response.body.transition_applied": True,
                    "response.body.state_owner": owner_context,
                },
                "alternate": {
                    "request.method": method.upper(),
                    "request.variation": "alternate-account",
                    "request.account_context": principal_context,
                    "response.status": 200,
                    "response.body.transition_applied": True,
                    "response.body.state_owner": principal_context,
                },
            },
            "DISPROVEN": {
                "baseline": {
                    "request.method": method.upper(),
                    "request.variation": "baseline",
                    "request.account_context": owner_context,
                    "response.status": 200,
                    "response.body.transition_applied": True,
                    "response.body.state_owner": owner_context,
                },
                "alternate": {
                    "request.method": method.upper(),
                    "request.variation": "alternate-account",
                    "request.account_context": principal_context,
                    "response.status": 200,
                    "response.body.transition_applied": False,
                },
            },
        },
        "source": source,
        "expected_secure_behavior": "The workflow rejects invalid transition ordering and cross-context state changes.",
        "candidate_insecure_behavior": "An invalid or cross-context transition is accepted and changes state.",
        "known_limitations": (
            "Deterministic rules evaluate only declared transition and state fields; "
            "semantic workflow equivalence requires future independent review."
        ),
        "unresolved_cases": [
            "missing baseline state",
            "missing workflow state after transition",
            "ambiguous transition ordering",
            "partial workflow coverage",
        ],
    }


def file_handling_claim_scope(
    *,
    feature_name: str,
    path_template: str,
    method: str,
    file_resource: str,
    processing_stage: str = "retrieval",
    owner_context: str = "account-a",
    principal_context: str = "account-b",
    owner_tenant: str | None = None,
    principal_tenant: str | None = None,
    resource_id: str | None = None,
    source: str = "generated",
    subclass_ids: list[str] | None = None,
    operation_class: str = "READ_ONLY",
    stateful: bool = False,
    security_invariant: str = "",
    expected_validation_decision: str = "ACCEPTED_VALID",
    expected_insecure_validation_decision: str = "ACCEPTED_INSECURE",
) -> dict[str, object]:
    if stateful:
        selected_subclasses = list(
            subclass_ids or (["SRF-04"] if processing_stage == "upload" else ["SRF-05"])
        )
        dimensions = {
            "feature": feature_name,
            "endpoint": {"path_template": path_template, "methods": [method.upper()]},
            "operation": operation_class,
            "stateful": True,
            "file_resource": file_resource,
            "processing_stage": processing_stage,
            "file_stage": processing_stage,
            "security_invariant": security_invariant
            or (
                "Upload validation rejects mismatched or unsafe content descriptors."
                if processing_stage == "upload"
                else "Stored files and processing results remain bound to the owning account and tenant."
            ),
            "principal_context": principal_context,
            "owner_context": owner_context,
            **({"owner_tenant": owner_tenant} if owner_tenant is not None else {}),
            **({"principal_tenant": principal_tenant} if principal_tenant is not None else {}),
            "resource": resource_id or "file object identifier",
            "preconditions": [
                "authorized file owner context",
                "authorized alternate file context",
                "stored-file or upload descriptor fixture",
            ],
            "expected_observation": (
                "Stored files remain bound to the owning context"
            ),
            "subclass_ids": selected_subclasses,
        }
        required = [
            "feature",
            "endpoint",
            "operation",
            "stateful",
            "file_resource",
            "processing_stage",
            "file_stage",
            "security_invariant",
            "principal_context",
            "owner_context",
            "expected_observation",
            "subclass_ids",
            *(["owner_tenant"] if owner_tenant is not None else []),
            *(["principal_tenant"] if principal_tenant is not None else []),
        ]
        if processing_stage == "upload":
            confirmed = {
                "baseline": {
                    "request.method": method.upper(),
                    "request.variation": "baseline",
                    "request.account_context": owner_context,
                    "response.status": 200,
                    "response.body.upload_authorized": True,
                    "response.body.validation_decision": expected_validation_decision,
                    "response.body.validation_bypassed": False,
                },
                "alternate": {
                    "request.method": method.upper(),
                    "request.variation": "alternate-account",
                    "request.account_context": principal_context,
                    "response.status": 200,
                    "response.body.upload_authorized": True,
                    "response.body.validation_decision": expected_insecure_validation_decision,
                    "response.body.validation_bypassed": True,
                },
            }
            disproven = {
                "baseline": {
                    "request.method": method.upper(),
                    "request.variation": "baseline",
                    "request.account_context": owner_context,
                    "response.status": 200,
                    "response.body.upload_authorized": True,
                    "response.body.validation_decision": expected_validation_decision,
                },
                "alternate": {
                    "request.method": method.upper(),
                    "request.variation": "alternate-account",
                    "request.account_context": principal_context,
                    "response.body.upload_authorized": False,
                    "response.body.validation_bypassed": False,
                },
            }
        elif processing_stage == "processing":
            confirmed = {
                "baseline": {
                    "request.method": method.upper(),
                    "request.variation": "baseline",
                    "request.account_context": owner_context,
                    "response.status": 200,
                    "response.body.processing_authorized": True,
                    "response.body.processing_state": "COMPLETED",
                    "response.body.file_owner": owner_context,
                },
                "alternate": {
                    "request.method": method.upper(),
                    "request.variation": "alternate-account",
                    "request.account_context": principal_context,
                    "response.status": 200,
                    "response.body.processing_authorized": True,
                    "response.body.cross_user_access": True,
                    "response.body.processing_state": "COMPLETED",
                },
            }
            disproven = {
                "baseline": {
                    "request.method": method.upper(),
                    "request.variation": "baseline",
                    "request.account_context": owner_context,
                    "response.status": 200,
                    "response.body.processing_authorized": True,
                    "response.body.processing_state": "COMPLETED",
                },
                "alternate": {
                    "request.method": method.upper(),
                    "request.variation": "alternate-account",
                    "request.account_context": principal_context,
                    "response.status": 403,
                    "response.body.processing_authorized": False,
                    "response.body.processing_state": "REJECTED",
                },
            }
        else:
            confirmed = {
                "baseline": {
                    "request.method": method.upper(),
                    "request.variation": "baseline",
                    "request.account_context": owner_context,
                    "response.status": 200,
                    "response.body.file_owner": owner_context,
                    "response.body.cross_user_access": False,
                    "response.body.access_allowed": True,
                },
                "alternate": {
                    "request.method": method.upper(),
                    "request.variation": "alternate-account",
                    "request.account_context": principal_context,
                    "response.status": 200,
                    "response.body.file_owner": owner_context,
                    "response.body.cross_user_access": True,
                    "response.body.access_allowed": True,
                },
            }
            disproven = {
                "baseline": {
                    "request.method": method.upper(),
                    "request.variation": "baseline",
                    "request.account_context": owner_context,
                    "response.status": 200,
                    "response.body.file_owner": owner_context,
                    "response.body.cross_user_access": False,
                },
                "alternate": {
                    "request.method": method.upper(),
                    "request.variation": "alternate-account",
                    "request.account_context": principal_context,
                    "response.status": 403,
                    "response.body.cross_user_access": False,
                    "response.body.access_allowed": False,
                },
            }
        return {
            "schema_version": SCOPE_SCHEMA_VERSION,
            "vulnerability_class": "FILE_HANDLING",
            "dimensions": dimensions,
            "required_dimensions": required,
            "coverage": {
                "endpoints": [
                    {"path_template": path_template, "methods": [method.upper()]}
                ],
                "resource_ids": [resource_id] if resource_id is not None else [],
            },
            "compound": False,
            "conclusion_conditions": {
                "CONFIRMED": confirmed,
                "DISPROVEN": disproven,
            },
            "source": source,
            "expected_secure_behavior": (
                "File upload, storage, processing, and retrieval enforce validation, "
                "ownership, tenant, and download-token boundaries."
            ),
            "candidate_insecure_behavior": (
                "An alternate context bypasses validation or accesses another "
                "context's file or processing result."
            ),
            "known_limitations": (
                "Deterministic metadata rules do not execute or parse file content "
                "and do not establish arbitrary parser, malware, XXE, SSRF, or "
                "deserialization vulnerability coverage."
            ),
            "unresolved_cases": [
                "missing stored-file identity",
                "missing processing-stage observation",
                "partial upload/retrieval coverage",
                "content-only vulnerability claims",
            ],
        }
    return {
        "schema_version": SCOPE_SCHEMA_VERSION,
        "vulnerability_class": "FILE_HANDLING",
        "dimensions": {
            "feature": feature_name,
            "endpoint": {"path_template": path_template, "methods": [method.upper()]},
            "operation": "READ_ONLY",
            "file_resource": file_resource,
            "processing_stage": processing_stage,
            "principal_context": principal_context,
            "owner_context": owner_context,
            **({"owner_tenant": owner_tenant} if owner_tenant is not None else {}),
            **({"principal_tenant": principal_tenant} if principal_tenant is not None else {}),
            "resource": resource_id or "file object identifier",
            "preconditions": [
                "authorized file owner context",
                "authorized alternate file context",
                "upload or stored-file object exists",
            ],
            "expected_observation": "Stored files remain bound to the owning context",
            **({"subclass_ids": list(subclass_ids)} if subclass_ids else {}),
        },
        "required_dimensions": [
            "feature",
            "endpoint",
            "operation",
            "file_resource",
            "processing_stage",
            "principal_context",
            "owner_context",
            "expected_observation",
            *(["owner_tenant"] if owner_tenant is not None else []),
            *(["principal_tenant"] if principal_tenant is not None else []),
            *(["subclass_ids"] if subclass_ids else []),
        ],
        "coverage": {
            "endpoints": [{"path_template": path_template, "methods": [method.upper()]}],
            "resource_ids": [resource_id] if resource_id is not None else [],
        },
        "compound": False,
        "conclusion_conditions": {
            "CONFIRMED": {
                "baseline": {
                    "request.method": method.upper(),
                    "request.variation": "baseline",
                    "request.account_context": owner_context,
                    "response.status": 200,
                    "response.body.file_owner": owner_context,
                    "response.body.cross_user_access": False,
                },
                "alternate": {
                    "request.method": method.upper(),
                    "request.variation": "alternate-account",
                    "request.account_context": principal_context,
                    "response.status": 200,
                    "response.body.file_owner": owner_context,
                    "response.body.cross_user_access": True,
                },
            },
            "DISPROVEN": {
                "baseline": {
                    "request.method": method.upper(),
                    "request.variation": "baseline",
                    "request.account_context": owner_context,
                    "response.status": 200,
                    "response.body.file_owner": owner_context,
                    "response.body.cross_user_access": False,
                },
                "alternate": {
                    "request.method": method.upper(),
                    "request.variation": "alternate-account",
                    "request.account_context": principal_context,
                    "response.status": 403,
                    "response.body.cross_user_access": False,
                },
            },
        },
        "source": source,
        "expected_secure_behavior": "Stored file retrieval and processing remain bound to the owning account and tenant.",
        "candidate_insecure_behavior": "An alternate account retrieves or processes another owner's stored file.",
        "known_limitations": (
            "Deterministic rules evaluate declared file ownership and retrieval fields; "
            "malware, parser, and content-semantic validation require separate review."
        ),
        "unresolved_cases": [
            "missing stored-file identity",
            "missing processing-stage observation",
            "partial upload/retrieval coverage",
            "content-only vulnerability claims",
        ],
    }


def authentication_claim_scope(
    *,
    feature_name: str,
    path_template: str,
    method: str,
    mechanism: str,
    account_identity: str = "account-a",
    principal_context: str = "account-b",
    owner_tenant: str = "tenant-a",
    principal_tenant: str = "tenant-b",
    operation_class: str = "READ_ONLY",
    subclass_ids: list[str] | None = None,
    source: str = "generated",
) -> dict[str, object]:
    if mechanism not in {
        "login_enumeration",
        "mfa_bypass",
        "reset_token_reuse",
        "session_invalidation",
    }:
        raise ValueError("Unsupported authentication claim mechanism")
    default_subclass = {
        "login_enumeration": "AUTH-01",
        "mfa_bypass": "AUTH-04",
        "reset_token_reuse": "AUTH-03",
        "session_invalidation": "AUTH-05",
    }[mechanism]
    dimensions = {
        "feature": feature_name,
        "endpoint": {"path_template": path_template, "methods": [method.upper()]},
        "operation": operation_class,
        "auth_mechanism": mechanism,
        "account_identity": account_identity,
        "owner_context": account_identity,
        "principal_context": principal_context,
        "owner_tenant": owner_tenant,
        "principal_tenant": principal_tenant,
        "auth_stage": mechanism,
        "required_factors": "MFA" if mechanism == "mfa_bypass" else "PRIMARY",
        "session_state": "ACTIVE",
        "expected_observation": "Authentication boundary behavior matches the claim.",
        "subclass_ids": list(subclass_ids or [default_subclass]),
    }
    required = [
        "feature",
        "endpoint",
        "operation",
        "auth_mechanism",
        "account_identity",
        "principal_context",
        "owner_tenant",
        "principal_tenant",
        "auth_stage",
        "required_factors",
        "session_state",
        "expected_observation",
        "subclass_ids",
    ]
    if mechanism == "login_enumeration":
        confirmed = {
            "baseline": {
                "request.method": method.upper(),
                "request.variation": "baseline",
                "request.account_context": account_identity,
                "response.body.account_exists": True,
            },
            "alternate": {
                "request.method": method.upper(),
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.body.account_exists": False,
            },
        }
        disproven = {
            "baseline": {
                "request.method": method.upper(),
                "request.variation": "baseline",
                "request.account_context": account_identity,
                "response.body.account_exists": None,
            },
            "alternate": {
                "request.method": method.upper(),
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.body.account_exists": None,
            },
        }
    elif mechanism == "mfa_bypass":
        confirmed = {
            "baseline": {
                "request.method": method.upper(),
                "request.variation": "baseline",
                "request.account_context": account_identity,
                "response.body.authenticated": True,
                "response.body.auth_stage": "AUTHENTICATED",
                "response.body.mfa_bypassed": False,
                "response.body.session_created": True,
            },
            "alternate": {
                "request.method": method.upper(),
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.body.authenticated": True,
                "response.body.mfa_bypassed": True,
                "response.body.session_created": True,
            },
        }
        disproven = {
            "baseline": {
                "request.method": method.upper(),
                "request.variation": "baseline",
                "request.account_context": account_identity,
                "response.body.authenticated": True,
                "response.body.auth_stage": "AUTHENTICATED",
                "response.body.mfa_bypassed": False,
                "response.body.session_created": True,
            },
            "alternate": {
                "request.method": method.upper(),
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.body.authenticated": False,
                "response.body.auth_stage": "MFA_REQUIRED",
                "response.body.session_created": False,
            },
        }
    elif mechanism == "reset_token_reuse":
        confirmed = {
            "baseline": {
                "request.method": method.upper(),
                "request.variation": "baseline",
                "request.account_context": account_identity,
                "response.body.password_reset": True,
                "response.body.token_reused": False,
            },
            "alternate": {
                "request.method": method.upper(),
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.body.password_reset": True,
                "response.body.token_reused": True,
            },
        }
        disproven = {
            "baseline": {
                "request.method": method.upper(),
                "request.variation": "baseline",
                "request.account_context": account_identity,
                "response.body.password_reset": True,
            },
            "alternate": {
                "request.method": method.upper(),
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.body.password_reset": False,
                "response.body.token_valid": False,
            },
        }
    else:
        confirmed = {
            "baseline": {
                "request.method": method.upper(),
                "request.variation": "baseline",
                "request.account_context": account_identity,
                "response.body.session_valid": False,
            },
            "alternate": {
                "request.method": method.upper(),
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.body.session_valid": True,
            },
        }
        disproven = {
            "baseline": {
                "request.method": method.upper(),
                "request.variation": "baseline",
                "request.account_context": account_identity,
                "response.body.session_valid": False,
            },
            "alternate": {
                "request.method": method.upper(),
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.body.session_valid": False,
            },
        }
    return {
        "schema_version": SCOPE_SCHEMA_VERSION,
        "vulnerability_class": "AUTHENTICATION",
        "dimensions": dimensions,
        "required_dimensions": required,
        "coverage": {
            "endpoints": [{"path_template": path_template, "methods": [method.upper()]}],
            "resource_ids": [],
        },
        "compound": False,
        "conclusion_conditions": {"CONFIRMED": confirmed, "DISPROVEN": disproven},
        "source": source,
        "expected_secure_behavior": (
            "Authentication, recovery, MFA, and session boundaries enforce the "
            "declared stage, factor, token-validity, and invalidation behavior."
        ),
        "candidate_insecure_behavior": (
            "An authentication or session transition exposes a boundary the claim "
            "is specifically testing."
        ),
        "known_limitations": (
            "Deterministic synthetic authentication checks do not establish real "
            "credential handling, external identity-provider behavior, or live MFA."
        ),
        "unresolved_cases": [
            "missing authentication stage",
            "missing factor state",
            "ambiguous token ownership",
            "unestablished session invalidation",
        ],
    }


def rest_api_claim_scope(
    *,
    feature_name: str,
    path_template: str,
    method: str,
    mechanism: str,
    object_owner: str = "account-a",
    actor: str = "account-a",
    principal_context: str = "account-b",
    owner_tenant: str = "tenant-a",
    principal_tenant: str = "tenant-b",
    resource_id: str | None = None,
    function_name: str = "",
    subclass_ids: list[str] | None = None,
    operation_class: str = "READ_ONLY",
    source: str = "generated",
) -> dict[str, object]:
    if mechanism not in {"BOLA", "BFLA"}:
        raise ValueError("Unsupported REST API claim mechanism")
    default_subclass = "AZ-01" if mechanism == "BOLA" else "AZ-02"
    dimensions = {
        "feature": feature_name,
        "endpoint": {"path_template": path_template, "methods": [method.upper()]},
        "operation": operation_class,
        "api_surface": "REST",
        "api_mechanism": mechanism,
        "object_owner": object_owner,
        "actor_context": actor,
        "owner_context": actor,
        "principal_context": principal_context,
        "owner_tenant": owner_tenant,
        "principal_tenant": principal_tenant,
        "function": function_name,
        "security_invariant": (
            "REST object access is bound to the authenticated owner and tenant."
            if mechanism == "BOLA"
            else "REST function access is bound to the authenticated role and tenant."
        ),
        "subclass_ids": list(subclass_ids or [default_subclass]),
    }
    required = [
        "feature",
        "endpoint",
        "operation",
        "api_surface",
        "api_mechanism",
        "object_owner",
        "actor_context",
        "principal_context",
        "owner_tenant",
        "principal_tenant",
        "security_invariant",
        "subclass_ids",
    ]
    if mechanism == "BOLA":
        confirmed = {
            "baseline": {
                "request.method": method.upper(),
                "request.variation": "baseline",
                "request.account_context": actor,
                "response.status": 200,
                "response.body.authorized": True,
                "response.body.cross_user_access": False,
                "response.body.object_owner": object_owner,
            },
            "alternate": {
                "request.method": method.upper(),
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.status": 200,
                "response.body.authorized": False,
                "response.body.cross_user_access": True,
                "response.body.data_exposed": True,
            },
        }
        disproven = {
            "baseline": {
                "request.method": method.upper(),
                "request.variation": "baseline",
                "request.account_context": actor,
                "response.status": 200,
                "response.body.authorized": True,
                "response.body.cross_user_access": False,
            },
            "alternate": {
                "request.method": method.upper(),
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.status": 403,
                "response.body.cross_user_access": False,
                "response.body.data_exposed": False,
            },
        }
    else:
        confirmed = {
            "baseline": {
                "request.method": method.upper(),
                "request.variation": "baseline",
                "request.account_context": actor,
                "response.status": 200,
                "response.body.function_authorized": True,
                "response.body.admin_data_exposed": False,
            },
            "alternate": {
                "request.method": method.upper(),
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.status": 200,
                "response.body.function_authorized": False,
                "response.body.admin_data_exposed": True,
            },
        }
        disproven = {
            "baseline": {
                "request.method": method.upper(),
                "request.variation": "baseline",
                "request.account_context": actor,
                "response.status": 200,
                "response.body.function_authorized": True,
            },
            "alternate": {
                "request.method": method.upper(),
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.status": 403,
                "response.body.function_authorized": False,
                "response.body.admin_data_exposed": False,
            },
        }
    return {
        "schema_version": SCOPE_SCHEMA_VERSION,
        "vulnerability_class": "BROKEN_ACCESS_CONTROL",
        "dimensions": dimensions,
        "required_dimensions": required,
        "coverage": {
            "endpoints": [{"path_template": path_template, "methods": [method.upper()]}],
            "resource_ids": [resource_id] if resource_id is not None else [],
        },
        "compound": False,
        "conclusion_conditions": {"CONFIRMED": confirmed, "DISPROVEN": disproven},
        "source": source,
        "expected_secure_behavior": (
            "REST object/function authorization is enforced against the current "
            "identity, role, tenant, and resource ownership."
        ),
        "candidate_insecure_behavior": (
            "A REST endpoint returns or mutates a resource/function outside the "
            "attacker's authorized ownership, role, or tenant."
        ),
        "known_limitations": (
            "Deterministic protocol checks model declared authorization semantics; "
            "real middleware, framework, and transport behavior remain out of scope."
        ),
    }


def graphql_claim_scope(
    *,
    feature_name: str,
    mechanism: str,
    graphql_operation_type: str = "query",
    root_field: str = "account",
    nested_path: str = "profile.email",
    object_owner: str = "account-a",
    actor: str = "account-a",
    principal_context: str = "account-b",
    owner_tenant: str = "tenant-a",
    principal_tenant: str = "tenant-b",
    property_name: str = "role",
    depth: int = 3,
    complexity: int = 10,
    subclass_ids: list[str] | None = None,
    operation_class: str = "READ_ONLY",
    source: str = "generated",
) -> dict[str, object]:
    if mechanism not in {"object", "function", "property"}:
        raise ValueError("Unsupported GraphQL authorization claim mechanism")
    try:
        descriptor = validate_graphql_claim_semantics(
            mechanism=mechanism,
            operation_type=graphql_operation_type,
            root_field=root_field,
            operation_class=operation_class,
        )
    except GraphQLDocumentError as exc:
        raise ValueError(f"Invalid GraphQL claim semantics: {exc}") from exc
    operation_class = descriptor.operation_class.value
    default_subclass = {
        "object": "AZ-01",
        "function": "AZ-02",
        "property": "AZ-05",
    }[mechanism]
    dimensions = {
        "feature": feature_name,
        "endpoint": {"path_template": "/graphql", "methods": ["POST"]},
        "operation": operation_class,
        "api_surface": "GRAPHQL",
        "graphql_mechanism": mechanism,
        "graphql_operation_type": descriptor.operation_type.value,
        "graphql_root_field": descriptor.root_field,
        "graphql_document": descriptor.canonical_document,
        "graphql_document_sha256": descriptor.document_sha256,
        "graphql_nested_path": nested_path,
        "object_owner": object_owner,
        "actor_context": actor,
        "owner_context": actor,
        "principal_context": principal_context,
        "owner_tenant": owner_tenant,
        "principal_tenant": principal_tenant,
        "property": property_name,
        "depth": depth,
        "complexity": complexity,
        "security_invariant": (
            "GraphQL resolvers enforce object, function, property, and query-limit "
            "boundaries equivalent to the REST/application authorization model."
        ),
        "subclass_ids": list(subclass_ids or [default_subclass]),
    }
    required = [
        "feature",
        "endpoint",
        "operation",
        "api_surface",
        "graphql_mechanism",
        "graphql_operation_type",
        "graphql_root_field",
        "graphql_nested_path",
        "actor_context",
        "principal_context",
        "security_invariant",
        "subclass_ids",
    ]
    if mechanism == "object":
        confirmed = {
            "baseline": {
                "request.method": "POST",
                "request.variation": "baseline",
                "request.account_context": actor,
                "response.status": 200,
                "response.body.graphql_authorized": True,
                "response.body.cross_user_access": False,
            },
            "alternate": {
                "request.method": "POST",
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.status": 200,
                "response.body.graphql_authorized": False,
                "response.body.cross_user_access": True,
                "response.body.data_exposed": True,
            },
        }
        disproven = {
            "baseline": {
                "request.method": "POST",
                "request.variation": "baseline",
                "request.account_context": actor,
                "response.status": 200,
                "response.body.graphql_authorized": True,
            },
            "alternate": {
                "request.method": "POST",
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.status": 403,
                "response.body.graphql_authorized": False,
                "response.body.data_exposed": False,
            },
        }
    elif mechanism == "function":
        confirmed = {
            "baseline": {
                "request.method": "POST",
                "request.variation": "baseline",
                "request.account_context": actor,
                "response.status": 200,
                "response.body.function_authorized": True,
            },
            "alternate": {
                "request.method": "POST",
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.status": 200,
                "response.body.function_authorized": False,
                "response.body.data_exposed": True,
            },
        }
        disproven = {
            "baseline": {
                "request.method": "POST",
                "request.variation": "baseline",
                "request.account_context": actor,
                "response.status": 200,
                "response.body.function_authorized": True,
            },
            "alternate": {
                "request.method": "POST",
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.status": 403,
                "response.body.function_authorized": False,
                "response.body.data_exposed": False,
            },
        }
    elif mechanism == "property":
        confirmed = {
            "baseline": {
                "request.method": "POST",
                "request.variation": "baseline",
                "request.account_context": actor,
                "response.status": 200,
                "response.body.property_authorized": True,
            },
            "alternate": {
                "request.method": "POST",
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.status": 200,
                "response.body.property_authorized": False,
                "response.body.mass_assignment_applied": True,
            },
        }
        disproven = {
            "baseline": {
                "request.method": "POST",
                "request.variation": "baseline",
                "request.account_context": actor,
                "response.status": 200,
                "response.body.property_authorized": True,
            },
            "alternate": {
                "request.method": "POST",
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.status": 403,
                "response.body.property_authorized": False,
                "response.body.mass_assignment_applied": False,
            },
        }
    else:
        confirmed = {
            "baseline": {
                "request.method": "POST",
                "request.variation": "baseline",
                "request.account_context": actor,
                "response.status": 200,
                "response.body.depth_limited": False,
            },
            "alternate": {
                "request.method": "POST",
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.status": 200,
                "response.body.depth_limited": False,
                "response.body.depth": depth,
            },
        }
        disproven = {
            "baseline": {
                "request.method": "POST",
                "request.variation": "baseline",
                "request.account_context": actor,
                "response.status": 200,
                "response.body.depth_limited": False,
            },
            "alternate": {
                "request.method": "POST",
                "request.variation": "alternate-account",
                "request.account_context": principal_context,
                "response.status": 400,
                "response.body.depth_limited": True,
            },
        }
    return {
        "schema_version": SCOPE_SCHEMA_VERSION,
        "vulnerability_class": "BROKEN_ACCESS_CONTROL",
        "dimensions": dimensions,
        "required_dimensions": required,
        "coverage": {
            "endpoints": [{"path_template": "/graphql", "methods": ["POST"]}],
            "resource_ids": [],
        },
        "compound": False,
        "conclusion_conditions": {"CONFIRMED": confirmed, "DISPROVEN": disproven},
        "source": source,
        "expected_secure_behavior": (
            "GraphQL resolver paths enforce the same object, function, property, "
            "tenant, and query-resource boundaries as the application."
        ),
        "candidate_insecure_behavior": (
            "A GraphQL resolver path exposes or mutates data outside the "
            "authenticated principal's authorized boundary, or bypasses a modeled "
            "query-resource limit."
        ),
        "known_limitations": (
            "The deterministic GraphQL fixture models declared resolver semantics "
            "only; it does not execute a real GraphQL server or arbitrary parser."
        ),
    }


def build_claim_scope(vulnerability_class: str, **kwargs) -> dict[str, object]:
    builders = {
        "BROKEN_ACCESS_CONTROL": access_control_claim_scope,
        "ACCESS_CONTROL": access_control_claim_scope,
        "BUSINESS_LOGIC": business_logic_claim_scope,
        "FILE_HANDLING": file_handling_claim_scope,
        "AUTHENTICATION": authentication_claim_scope,
    }
    try:
        builder = builders[vulnerability_class]
    except KeyError as exc:
        raise ValueError(
            f"No deterministic claim builder is approved for {vulnerability_class}"
        ) from exc
    return builder(**kwargs)


def validate_claim_scope(scope: dict | None) -> dict[str, object]:
    """Validate structural precision and conclusion conditions."""
    if not isinstance(scope, dict) or not scope:
        return {
            "precise": False,
            "missing_dimensions": ["scope"],
            "reasons": ["Hypothesis has no structured claim scope"],
            "coverage": {},
        }
    if int(scope.get("schema_version", 0)) != SCOPE_SCHEMA_VERSION:
        return {
            "precise": False,
            "missing_dimensions": ["schema_version"],
            "reasons": ["Unsupported claim scope schema version"],
            "coverage": {},
        }
    dimensions = scope.get("dimensions")
    required = scope.get("required_dimensions")
    if not isinstance(dimensions, dict) or not isinstance(required, list):
        return {
            "precise": False,
            "missing_dimensions": ["dimensions", "required_dimensions"],
            "reasons": ["Claim scope must define dimensions and required_dimensions"],
            "coverage": {},
        }
    missing = [name for name in required if _empty(dimensions.get(name))]
    coverage = scope.get("coverage", {})
    endpoints = coverage.get("endpoints", []) if isinstance(coverage, dict) else []
    if not isinstance(endpoints, list):
        endpoints = []
    reasons = []
    if missing:
        reasons.append("Missing required dimensions: " + ", ".join(missing))
    if str(dimensions.get("api_surface", "")).upper() == "GRAPHQL":
        try:
            semantic = validate_graphql_claim_semantics(
                mechanism=str(dimensions.get("graphql_mechanism", "")),
                operation_type=str(dimensions.get("graphql_operation_type", "")),
                root_field=str(dimensions.get("graphql_root_field", "")),
                operation_class=str(dimensions.get("operation", "")),
            )
            declared_document = dimensions.get("graphql_document")
            if declared_document is not None and str(declared_document).strip():
                if str(declared_document).strip() != semantic.canonical_document:
                    reasons.append(
                        "GraphQL claim document does not match its operation semantics"
                    )
            declared_digest = dimensions.get("graphql_document_sha256")
            if declared_digest is not None and str(declared_digest).strip():
                if str(declared_digest) != semantic.document_sha256:
                    reasons.append(
                        "GraphQL claim document digest does not match its semantics"
                    )
        except GraphQLDocumentError as exc:
            reasons.append(f"Invalid GraphQL claim semantics: {exc}")
    if scope.get("compound"):
        reasons.append("Claim is explicitly compound and requires decomposition")
    if len(endpoints) != 1:
        reasons.append(
            "A conclusive claim scope must cover exactly one endpoint boundary"
        )
    endpoint = endpoints[0] if len(endpoints) == 1 else {}
    if not isinstance(endpoint, dict):
        endpoint = {}
    if not endpoint.get("path_template"):
        reasons.append("Coverage endpoint lacks a path template")
    methods = endpoint.get("methods", [])
    if not isinstance(methods, list) or len(methods) != 1:
        reasons.append("Coverage endpoint must specify exactly one HTTP method")
    resource_ids = coverage.get("resource_ids", []) if isinstance(coverage, dict) else []
    requires_resource = "{" in str(endpoint.get("path_template", ""))
    if requires_resource and (
        not isinstance(resource_ids, list) or len(resource_ids) != 1
    ):
        reasons.append("Coverage must bind exactly one resource identifier")
    conditions = scope.get("conclusion_conditions")
    if not isinstance(conditions, dict) or not conditions:
        reasons.append("Claim scope defines no conclusion conditions")
    return {
        "precise": not missing and not reasons,
        "missing_dimensions": missing,
        "reasons": reasons,
        "coverage": coverage,
    }


def _evidence_age_days(record: dict) -> int:
    captured = datetime.fromisoformat(str(record["captured_at"]))
    if captured.tzinfo is None:
        captured = captured.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - captured).days


def map_attempt_evidence(
    store: Store,
    evidence_store: EvidenceStore,
    *,
    engagement_id: str,
    scope: dict,
    attempt: dict,
    max_age_days: int = _DEFAULT_MAX_EVIDENCE_AGE_DAYS,
) -> dict[str, object]:
    """Read and map attempt Evidence to the claim scope."""
    evidence_ids = json.loads(str(attempt.get("evidence_ids_json") or "[]"))
    mapped: list[dict[str, object]] = []
    oast_pending: list[tuple[dict[str, object], dict[str, object]]] = []
    request_urls: list[str] = []
    dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
    endpoint = (
        scope.get("coverage", {}).get("endpoints", [{}])[0]
        if isinstance(scope.get("coverage"), dict)
        else {}
    )
    path_template = str(endpoint.get("path_template", ""))
    methods = {
        str(method).upper() for method in endpoint.get("methods", [])
    }
    for evidence_id in evidence_ids:
        item: dict[str, object] = {
            "evidence_id": str(evidence_id),
            "valid": False,
            "reasons": [],
        }
        record = store.get_evidence(str(evidence_id))
        if record is None:
            item["reasons"].append("Evidence record does not exist")
            mapped.append(item)
            continue
        if record["engagement_id"] != engagement_id:
            item["reasons"].append("Evidence belongs to another Engagement")
            mapped.append(item)
            continue
        item["evidence_type"] = record["evidence_type"]
        item["captured_at"] = record["captured_at"]
        if _evidence_age_days(record) > max_age_days:
            item["reasons"].append("Evidence is stale for conclusion evaluation")
            mapped.append(item)
            continue
        try:
            raw = evidence_store.read_verified(
                str(evidence_id),
                accessor="conclusion-verifier",
                purpose="claim-to-evidence-conclusion",
            )
            payload = json.loads(raw)
        except (KeyError, ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
            item["reasons"].append(
                f"Evidence payload unavailable or integrity verification failed: {type(exc).__name__}"
            )
            mapped.append(item)
            continue
        if not isinstance(payload, dict):
            item["reasons"].append("Evidence payload is not a structured exchange")
            mapped.append(item)
            continue
        metadata = json.loads(str(record.get("metadata_json") or "{}"))
        if (
            record["evidence_type"] == "BROWSER_DOM_OBSERVATION"
            or metadata.get("browser_dom") is True
        ):
            if (
                payload.get("source") != "browser-dom-observation"
                or str(payload.get("engagement_id") or "") != engagement_id
                or not str(payload.get("hypothesis_id") or "").strip()
                or not str(payload.get("attempt_id") or "").strip()
            ):
                item["reasons"].append("Browser DOM Evidence payload is invalid")
                mapped.append(item)
                continue
            payload_attempt = str(payload.get("attempt_id") or "")
            expected_attempt = str(attempt.get("test_attempt_id") or "")
            if expected_attempt and payload_attempt != expected_attempt:
                item["reasons"].append(
                    "Browser DOM Evidence belongs to a different test attempt"
                )
                mapped.append(item)
                continue
            request = payload.get("request")
            response = payload.get("response")
            if not isinstance(request, dict) or not isinstance(response, dict):
                item["reasons"].append(
                    "Browser DOM Evidence request/response structure is invalid"
                )
                mapped.append(item)
                continue
            actual_path = urlparse(str(request.get("url", ""))).path or "/"
            if path_template and not _path_matches(path_template, actual_path):
                item["reasons"].append(
                    "Browser DOM Evidence endpoint does not match the claim endpoint"
                )
            if methods and str(request.get("method", "")).upper() not in methods:
                item["reasons"].append(
                    "Browser DOM Evidence method does not match the claim method"
                )
            from urllib.parse import unquote_plus

            variation = str(payload.get("variation") or "")
            role = (
                "baseline"
                if variation == "payload"
                else "alternate"
                if variation == "benign"
                else None
            )
            marker = str(dimensions.get("marker") or "").strip()
            if (
                role == "baseline"
                and marker
                and marker not in unquote_plus(str(request.get("url", "")))
            ):
                item["reasons"].append(
                    "Browser DOM Evidence does not contain the claim marker"
                )
            canary = str(dimensions.get("canary") or "").strip()
            if canary and str(payload.get("canary") or "") != canary:
                item["reasons"].append(
                    "Browser DOM Evidence canary does not match the claim canary"
                )
            if role is None:
                item["reasons"].append(
                    "Browser DOM Evidence variation is not a claim-relevant context"
                )
            else:
                item["role"] = role
            item["integrity_verified"] = True
            item["variation"] = variation
            item["method"] = str(request.get("method", "")).upper()
            item["path"] = actual_path
            item["_payload"] = payload
            item["valid"] = not item["reasons"]
            mapped.append(item)
            continue
        if (
            record["evidence_type"] == "PARSER_PAIR_OBSERVATION"
            or metadata.get("parser_pair") is True
        ):
            if (
                payload.get("source") != "parser-pair-observation"
                or str(payload.get("engagement_id") or "") != engagement_id
                or not str(payload.get("hypothesis_id") or "").strip()
                or not str(payload.get("attempt_id") or "").strip()
            ):
                item["reasons"].append("Parser-pair Evidence payload is invalid")
                mapped.append(item)
                continue
            payload_attempt = str(payload.get("attempt_id") or "")
            expected_attempt = str(attempt.get("test_attempt_id") or "")
            if expected_attempt and payload_attempt != expected_attempt:
                item["reasons"].append(
                    "Parser-pair Evidence belongs to a different test attempt"
                )
                mapped.append(item)
                continue
            request = payload.get("request")
            response = payload.get("response")
            if not isinstance(request, dict) or not isinstance(response, dict):
                item["reasons"].append(
                    "Parser-pair Evidence request/response structure is invalid"
                )
                mapped.append(item)
                continue
            marker = str((dimensions or {}).get("marker") or "").strip()
            if marker and str(payload.get("marker") or "") != marker:
                item["reasons"].append(
                    "Parser-pair Evidence marker does not match the claim marker"
                )
            variation = str(payload.get("variation") or "")
            role = "baseline" if variation == "probe" else (
                "alternate" if variation == "control" else None
            )
            if role is None:
                item["reasons"].append(
                    "Parser-pair Evidence variation is not a claim-relevant context"
                )
            else:
                item["role"] = role
            item["integrity_verified"] = True
            item["variation"] = variation
            item["method"] = str(request.get("method", "")).upper()
            item["_payload"] = payload
            item["valid"] = not item["reasons"]
            mapped.append(item)
            continue
        if record["evidence_type"] == "OAST_CALLBACK" or metadata.get("oast") is True:
            if (
                payload.get("source") != "oast-callback"
                or str(payload.get("engagement_id") or "") != engagement_id
                or not str(payload.get("callback_id") or "").strip()
                or not str(payload.get("token_id") or "").strip()
            ):
                item["reasons"].append("OAST callback Evidence payload is invalid")
                mapped.append(item)
                continue
            item["role"] = "oast_callback"
            item["callback_id"] = str(payload.get("callback_id") or "")
            item["token_id"] = str(payload.get("token_id") or "")
            item["integrity_verified"] = True
            item["callback"] = payload
            oast_pending.append((item, payload))
            continue
        operation_id = str(payload.get("operation_id", ""))
        if not operation_id or metadata.get("operation_id") != operation_id:
            item["reasons"].append(
                "Evidence provenance does not link to the recorded operation"
            )
            mapped.append(item)
            continue
        operation = store.get_execution_operation(operation_id)
        if (
            operation is None
            or operation["engagement_id"] != engagement_id
            or str(operation.get("evidence_id") or "") != str(evidence_id)
        ):
            item["reasons"].append(
                "Execution operation provenance does not match the Evidence"
            )
            mapped.append(item)
            continue
        if str(operation.get("execution_status")) != "COMPLETED":
            item["reasons"].append("Execution operation did not complete")
            mapped.append(item)
            continue
        request = payload.get("request", {})
        response = payload.get("response", {})
        if not isinstance(request, dict) or not isinstance(response, dict):
            item["reasons"].append("Evidence request/response structure is invalid")
            mapped.append(item)
            continue
        url = str(request.get("url", ""))
        actual_path = urlparse(url).path or "/"
        method = str(request.get("method", "")).upper()
        variation = str(request.get("variation", ""))
        control_path = str(dimensions.get("control_path", "")).strip()
        companion_path = str(dimensions.get("companion_path", "")).strip()
        companion_method = str(
            dimensions.get("companion_method", "")
        ).strip().upper()
        expected_path = (
            control_path
            if variation == "secure-control" and control_path
            else path_template
        )
        path_matches = _path_matches(expected_path, actual_path) or (
            bool(companion_path) and _path_matches(companion_path, actual_path)
        )
        if not path_matches:
            item["reasons"].append("Evidence endpoint does not match the claim endpoint")
        method_matches = method in methods or (
            bool(companion_method) and method == companion_method
        )
        if methods and not method_matches:
            item["reasons"].append("Evidence method does not match the claim method")
        required_operation = str(dimensions.get("operation", ""))
        operation_class = str(operation.get("operation_class", ""))
        if required_operation and operation_class != required_operation:
            item["reasons"].append(
                "Evidence operation class does not match the claim operation"
            )
        claim_body = _json_body(payload)
        for key in (
            "api_surface",
            "graphql_operation_type",
            "graphql_root_field",
            "auth_mechanism",
        ):
            expected_value = dimensions.get(key)
            if expected_value not in (None, "") and claim_body.get(key) != expected_value:
                item["reasons"].append(
                    f"Evidence {key} does not match the claim {key}"
                )
        coverage = scope.get("coverage", {}) if isinstance(scope, dict) else {}
        expected_resources = (
            coverage.get("resource_ids", []) if isinstance(coverage, dict) else []
        )
        if expected_resources:
            captures = _path_captures(path_template, actual_path)
            if not any(value in expected_resources for value in captures):
                item["reasons"].append(
                    "Evidence resource identifier does not match the claim resource"
                )
        owner = str(dimensions.get("owner_context", {}))
        principal = str(dimensions.get("principal_context", {}))
        account_context = str(request.get("account_context", ""))
        role = None
        if variation == "baseline" and account_context == owner:
            role = "baseline"
        elif variation == "alternate-account" and account_context == principal:
            role = "alternate"
        elif variation == "baseline":
            role = "baseline"
        elif variation == "alternate-account":
            role = "alternate"
        elif variation == "secure-control":
            # Synthetic class fixtures run a third request that asserts the
            # control actually blocks the approved payload. Without this role the
            # record scored as invalid and the classifier never consulted it, so
            # a broken control could still produce CONFIRMED.
            role = "control"
        else:
            item["reasons"].append("Evidence variation is not a claim-relevant context")
        if role is None:
            mapped.append(item)
            continue
        tenant_key = "owner_tenant" if role == "baseline" else "principal_tenant"
        expected_tenant = None if role == "control" else dimensions.get(tenant_key)
        if expected_tenant is not None and str(request.get("tenant", "")) != str(
            expected_tenant
        ):
            item["reasons"].append(
                "Evidence tenant context does not match the claim tenant"
            )
        item["role"] = role
        item["anonymous"] = (
            request.get("authenticated") is False
            or account_context == "anonymous"
        )
        item["method"] = method
        item["path"] = actual_path
        item["account_context"] = account_context
        item["variation"] = variation
        item["integrity_verified"] = True
        item["operation_id"] = operation_id
        item["_payload"] = payload
        item["valid"] = not item["reasons"]
        if item["valid"]:
            request_urls.append(url)
        mapped.append(item)

    oast_callbacks: list[dict[str, object]] = []
    if oast_pending:
        from research_core.oast import OastService

        oast_lookup = OastService(store)
        decoded_urls = [unquote(text) for text in request_urls]
        for item, _payload in oast_pending:
            token_id = str(item.get("token_id") or "")
            token_row = oast_lookup.token_for_id(token_id)
            if token_row is None or str(token_row.get("engagement_id")) != engagement_id:
                item["reasons"].append(
                    "OAST callback token is not recorded for this Engagement"
                )
            else:
                marker = f"/oast/{token_row.get('token')}"
                if not any(marker in url for url in decoded_urls):
                    item["reasons"].append(
                        "OAST callback token does not match a request in this attempt"
                    )
            item["valid"] = not item["reasons"]
            mapped.append(item)
            if item["valid"]:
                oast_callbacks.append(item)

    baseline = [item for item in mapped if item.get("role") == "baseline" and item["valid"]]
    alternate = [
        item for item in mapped if item.get("role") == "alternate" and item["valid"]
    ]
    control = [
        item for item in mapped if item.get("role") == "control" and item["valid"]
    ]
    return {
        "evidence_ids": [str(item) for item in evidence_ids],
        "mapped": mapped,
        "baseline": baseline,
        "alternate": alternate,
        "control": control,
        "oast_callbacks": oast_callbacks,
        "anonymous": [
            item for item in mapped if item.get("anonymous") and item["valid"]
        ],
        "coverage_complete": bool(baseline) and bool(alternate),
        "invalid_count": sum(1 for item in mapped if not item["valid"]),
    }


def _conditions_match(
    mapping: dict[str, object],
    conditions: dict[str, object],
) -> bool:
    baseline = mapping.get("baseline", [])
    alternate = mapping.get("alternate", [])
    if not isinstance(baseline, list) or not isinstance(alternate, list):
        return False
    if not baseline or not alternate:
        return False
    roles: list[tuple[str, list]] = [("baseline", baseline), ("alternate", alternate)]
    # A scope that declares a control condition requires a matching control
    # record. Scopes without one (REST, GraphQL, workflow, file, auth) behave
    # exactly as before, so this is additive rather than a behaviour change for
    # them.
    expected_control = conditions.get("control")
    if isinstance(expected_control, dict) and expected_control:
        control = mapping.get("control", [])
        if not isinstance(control, list) or not control:
            return False
        roles.append(("control", control))
    for role, items in roles:
        expected = conditions.get(role)
        if not isinstance(expected, dict) or not expected:
            return False
        for item in items:
            payload = item.get("_payload")
            if not isinstance(payload, dict):
                return False
            for path, value in expected.items():
                if not _same_json_value(_condition_value(payload, path), value):
                    return False
    return True


def classify_evidence_against_scope(
    scope: dict,
    mapping: dict[str, object],
) -> dict[str, object]:
    conditions = (
        scope.get("conclusion_conditions", {})
        if isinstance(scope, dict)
        else {}
    )
    positive = conditions.get("CONFIRMED") if isinstance(conditions, dict) else None
    negative = conditions.get("DISPROVEN") if isinstance(conditions, dict) else None
    return {
        "positive_ready": bool(
            isinstance(positive, dict)
            and mapping.get("coverage_complete")
            and _conditions_match(mapping, positive)
        ),
        "negative_ready": bool(
            isinstance(negative, dict)
            and mapping.get("coverage_complete")
            and _conditions_match(mapping, negative)
        ),
    }


def evaluate_attempt_adequacy(
    store: Store,
    evidence_store: EvidenceStore,
    *,
    engagement_id: str,
    scope: dict,
    attempt: dict,
    max_age_days: int = _DEFAULT_MAX_EVIDENCE_AGE_DAYS,
) -> dict[str, object]:
    mapping = map_attempt_evidence(
        store,
        evidence_store,
        engagement_id=engagement_id,
        scope=scope,
        attempt=attempt,
        max_age_days=max_age_days,
    )
    validation = validate_claim_scope(scope)
    conditions = scope.get("conclusion_conditions", {}) if isinstance(scope, dict) else {}
    confirmed_conditions = conditions.get("CONFIRMED") if isinstance(conditions, dict) else None
    disproven_conditions = conditions.get("DISPROVEN") if isinstance(conditions, dict) else None
    result = str(attempt.get("result") or "")
    live_subclass = live_class_identity(scope) or dom_xss_live_identity(scope)
    if live_subclass is not None:
        from research_core.class_verifiers import verify as verify_class

        verdict = verify_class(live_subclass, scope, mapping)
        if verdict is None and live_subclass in {"INJ-01", "INJ-02", "INJ-04"}:
            # These reflection/differential classes use dedicated verifier
            # modules rather than the class_verifiers registry. The independent
            # conclusion evaluator must route to the same verifier as live
            # attempt execution, otherwise a confirmed finding's hypothesis stays
            # UNRESOLVED even after the finding itself is VERIFIED.
            from types import SimpleNamespace

            from research_core.verification import VerificationEngine

            payload = VerificationEngine(
                store, evidence_store
            )._verify_injection_claim(scope=scope, mapping=mapping)
            if isinstance(payload, dict):
                verdict = SimpleNamespace(
                    confirms=bool(payload.get("confirms")),
                    verdict=str(payload.get("verdict") or "INCONCLUSIVE"),
                    reason=str(payload.get("reason") or ""),
                )
        adequate_positive = bool(
            validation["precise"]
            and mapping["coverage_complete"]
            and result == "SUPPORTED"
            and verdict is not None
            and verdict.confirms
        )
        adequate_negative = bool(
            validation["precise"]
            and mapping["coverage_complete"]
            and result == "NOT_SUPPORTED"
            and verdict is not None
            and verdict.verdict == "NOT_VULNERABLE"
        )
        reasons = []
        if not validation["precise"]:
            reasons.extend(validation["reasons"])
        if not mapping["coverage_complete"]:
            reasons.append(
                "Attempt lacks valid baseline/alternate Evidence for the claim"
            )
        if result not in {"SUPPORTED", "NOT_SUPPORTED"}:
            reasons.append(
                f"Attempt outcome {result or 'UNKNOWN'} cannot support a conclusion"
            )
        if verdict is None:
            reasons.append("No registered live class verifier exists")
        elif verdict.verdict == "INCONCLUSIVE":
            reasons.append(verdict.reason)
        return {
            **mapping,
            "attempt_id": str(attempt.get("test_attempt_id", "")),
            "attempt_result": result,
            "scope_validation": validation,
            "adequate_positive": adequate_positive,
            "adequate_negative": adequate_negative,
            "reasons": reasons,
        }
    adequate_positive = bool(
        validation["precise"]
        and mapping["coverage_complete"]
        and result == "SUPPORTED"
        and isinstance(confirmed_conditions, dict)
        and _conditions_match(mapping, confirmed_conditions)
    )
    adequate_negative = bool(
        validation["precise"]
        and mapping["coverage_complete"]
        and result == "NOT_SUPPORTED"
        and isinstance(disproven_conditions, dict)
        and _conditions_match(mapping, disproven_conditions)
    )
    reasons = []
    if not validation["precise"]:
        reasons.extend(validation["reasons"])
    if not mapping["coverage_complete"]:
        reasons.append("Attempt lacks valid baseline/alternate Evidence for the claim")
    if result not in {"SUPPORTED", "NOT_SUPPORTED"}:
        reasons.append(f"Attempt outcome {result or 'UNKNOWN'} cannot support a conclusion")
    if not adequate_positive and not adequate_negative and result in {
        "SUPPORTED",
        "NOT_SUPPORTED",
    }:
        reasons.append("Evidence does not match the claim-specific conclusion conditions")
    return {
        **mapping,
        "attempt_id": str(attempt.get("test_attempt_id", "")),
        "attempt_result": result,
        "scope_validation": validation,
        "adequate_positive": adequate_positive,
        "adequate_negative": adequate_negative,
        "reasons": reasons,
    }


class ConclusionVerificationService:
    """Independent deterministic claim reviewer for conclusion records."""

    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        *,
        max_evidence_age_days: int | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.max_evidence_age_days = max_evidence_age_days

    def verify(self, hypothesis_id: str, *, persist: bool = True) -> dict[str, object]:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        engagement_id = str(hypothesis["engagement_id"])
        scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        validation = validate_claim_scope(scope)
        attempts = [
            item
            for item in self.store.list_test_attempts(engagement_id)
            if str(item["hypothesis_id"]) == hypothesis_id
        ]
        from research_core.research_store import _attempt_snapshot, _claim_fingerprint

        attempt_snapshot = _attempt_snapshot(attempts)
        max_age_days = (
            self.max_evidence_age_days
            if self.max_evidence_age_days is not None
            else self.store.get_evidence_freshness_days(engagement_id)
        )
        attempt_results = []
        positive = []
        negative = []
        for attempt in attempts:
            evaluated = evaluate_attempt_adequacy(
                self.store,
                self.evidence_store,
                engagement_id=engagement_id,
                scope=scope,
                attempt=attempt,
                max_age_days=max_age_days,
            )
            attempt_results.append(evaluated)
            if evaluated["adequate_positive"]:
                positive.append(str(attempt["test_attempt_id"]))
            if evaluated["adequate_negative"]:
                negative.append(str(attempt["test_attempt_id"]))
        findings = [
            item
            for item in self.store.list_findings(engagement_id)
            if str(item["hypothesis_id"]) == hypothesis_id
        ]
        positive_verified = []
        for attempt_id in positive:
            attempt_evidence = next(
                (
                    set(json.loads(str(item["evidence_ids_json"])))
                    for item in attempts
                    if str(item["test_attempt_id"]) == attempt_id
                ),
                set(),
            )
            linked = [
                finding
                for finding in findings
                if str(finding["test_attempt_id"]) == attempt_id
            ]
            for finding in linked:
                verifications = self.store.list_verifications(
                    str(finding["finding_id"])
                )
                if not verifications:
                    continue
                latest = verifications[-1]
                if (
                    latest["outcome"] != "VERIFIED"
                    or latest.get("guarantee") != "DETERMINISTIC_VALIDATION"
                    or latest.get("provider") != "local-verification-engine"
                    or latest.get("verifier_kind")
                    != "DETERMINISTIC_ENGINE"
                ):
                    continue
                verification_evidence = set(
                    json.loads(str(latest["evidence_ids_json"]))
                )
                if not verification_evidence or not verification_evidence.issubset(
                    attempt_evidence
                ):
                    continue
                valid = True
                for evidence_id in verification_evidence:
                    record = self.store.get_evidence(str(evidence_id))
                    if (
                        record is None
                        or record["engagement_id"] != engagement_id
                    ):
                        valid = False
                        break
                    try:
                        self.evidence_store.read_verified(
                            str(evidence_id),
                            accessor="conclusion-verifier",
                            purpose="finding-verification-provenance",
                        )
                    except (KeyError, ValueError, FileNotFoundError):
                        valid = False
                        break
                if valid:
                    positive_verified.append(attempt_id)
                    break
        verified_finding = bool(positive_verified)
        blocking_results = [
            str(item.get("result") or "")
            for item in attempts
            if str(item.get("result") or "")
            in {"INCONCLUSIVE", "INVALID_TEST", "BLOCKED_BY_POLICY", "EXECUTION_ERROR"}
        ]
        if blocking_results:
            outcome = "INADEQUATE"
            rationale = (
                "A blocked, invalid, inconclusive, or execution-error attempt "
                "prevents a conclusive result"
            )
        elif positive and negative:
            outcome = "CONFLICT"
            rationale = "Adequate positive and negative attempt evidence conflicts"
        elif positive_verified and verified_finding:
            outcome = "VERIFIED_POSITIVE"
            rationale = (
                "Claim-specific positive Evidence and an independent finding "
                "verification support CONFIRMED within the tested scope"
            )
        elif positive:
            outcome = "ADEQUATE_POSITIVE_UNVERIFIED"
            rationale = (
                "Positive claim Evidence exists but independent finding "
                "verification provenance is missing or invalid"
            )
        elif negative and not any(
            item.get("attempt_result") == "SUPPORTED" for item in attempt_results
        ):
            outcome = "VERIFIED_NEGATIVE"
            rationale = (
                "Claim-specific baseline/alternate Evidence supports DISPROVEN "
                "within the tested scope"
            )
        else:
            outcome = "INADEQUATE"
            rationale = "No attempt satisfies the structured conclusion conditions"
        mapping_summary = [
            {
                "attempt_id": item["attempt_id"],
                "attempt_result": item["attempt_result"],
                "adequate_positive": item["adequate_positive"],
                "adequate_negative": item["adequate_negative"],
                "coverage_complete": item["coverage_complete"],
                "invalid_count": item["invalid_count"],
                "reasons": item["reasons"],
            }
            for item in attempt_results
        ]
        record = None
        if persist:
            with verification_writer(CONCLUSION_VERIFICATION_ENGINE):
                record = self.store.record_conclusion_verification(
                    hypothesis_id,
                    engagement_id=engagement_id,
                    attempt_ids=[
                        str(item["test_attempt_id"]) for item in attempts
                    ],
                    scope=scope,
                    evidence_mapping={"attempts": mapping_summary},
                    outcome=outcome,
                    rationale=rationale,
                    verifier_kind=VERIFIER_KIND,
                    provider=VERIFIER_PROVIDER,
                    guarantee="DETERMINISTIC_VALIDATION",
                    hypothesis_version=int(hypothesis["version"]),
                    expected_claim_fingerprint=_claim_fingerprint(
                        str(hypothesis["claim"]),
                        str(hypothesis.get("claim_scope_json") or "{}"),
                    ),
                    expected_attempt_ids=[
                        str(item["test_attempt_id"]) for item in attempts
                    ],
                    expected_attempt_snapshot=attempt_snapshot,
                    expected_hypothesis_version=int(hypothesis["version"]),
                )
        return {
            "verification_id": record["verification_id"] if record else None,
            "hypothesis_id": hypothesis_id,
            "outcome": outcome,
            "rationale": rationale,
            "scope_validation": validation,
            "attempt_ids": [str(item["test_attempt_id"]) for item in attempts],
            "attempts": attempt_results,
            "verified_finding": verified_finding,
            "independent_reasoning": False,
            "verifier_kind": VERIFIER_KIND,
            "provider": VERIFIER_PROVIDER,
            "guarantee": "DETERMINISTIC_VALIDATION",
            "hypothesis_version": int(hypothesis["version"]),
            "note": (
                "Deterministic mock review adapter; structural independence and "
                "provenance are enforced, but no external independent model reasons."
            ),
        }


def synthetic_class_claim_scope(
    *,
    feature_name: str,
    class_key: str,
    actor: str = "account-a",
    principal_context: str = "account-b",
    method: str = "GET",
    subclass_ids: list[str] | None = None,
    source: str = "generated-class-fixture",
) -> dict[str, object]:
    """Build a precise read-only claim for a safe synthetic class fixture."""
    from research_core.class_mock import fixture_for

    fixture = fixture_for(class_key)
    subclasses = list(subclass_ids or [fixture.subclass_id])
    endpoint = fixture.path
    dimensions = {
        "feature": feature_name,
        "endpoint": {"path_template": endpoint, "methods": [method.upper()]},
        "operation": "READ_ONLY",
        "api_surface": "CLASS_FIXTURE",
        "class_key": class_key,
        "synthetic_payload": fixture.payload,
        "actor_context": actor,
        "principal_context": principal_context,
        "security_invariant": (
            "The synthetic class fixture must enforce the approved control "
            "for its vulnerability subclass."
        ),
        "subclass_ids": subclasses,
    }
    required = [
        "feature",
        "endpoint",
        "operation",
        "api_surface",
        "class_key",
        "synthetic_payload",
        "actor_context",
        "principal_context",
        "security_invariant",
        "subclass_ids",
    ]

    def condition(account: str, variation: str, vulnerable: bool) -> dict[str, object]:
        return {
            "request.method": method.upper(),
            "request.variation": variation,
            "request.account_context": account,
            "response.status": 200,
            "response.body.class_key": class_key,
            "response.body.observed": True,
            "response.body.vulnerable": vulnerable,
            "response.body.blocked": not vulnerable,
        }

    def control_condition() -> dict[str, object]:
        """The secure-control pass must show the control actually blocking.

        The same assertion is required for both CONFIRMED and DISPROVEN: if the
        control does not block the approved payload, the harness cannot
        distinguish a vulnerable target from a broken control, so no conclusion
        is valid. Without this, a fixture run was positive-only (32 CONFIRMED,
        0 DISPROVEN) because the secure branch was never exercised.
        """
        return {
            "request.method": method.upper(),
            "request.variation": "secure-control",
            "request.account_context": principal_context,
            "response.status": 200,
            "response.body.class_key": class_key,
            "response.body.observed": True,
            "response.body.vulnerable": False,
            "response.body.blocked": True,
        }

    return {
        "schema_version": SCOPE_SCHEMA_VERSION,
        "vulnerability_class": fixture.vulnerability_class,
        "dimensions": dimensions,
        "required_dimensions": required,
        "coverage": {
            "endpoints": [
                {"path_template": endpoint, "methods": [method.upper()]}
            ],
            "resource_ids": [],
        },
        "compound": False,
        "conclusion_conditions": {
            "CONFIRMED": {
                "baseline": condition(actor, "baseline", True),
                "alternate": condition(
                    principal_context, "alternate-account", True
                ),
                "control": control_condition(),
            },
            "DISPROVEN": {
                "baseline": condition(actor, "baseline", False),
                "alternate": condition(
                    principal_context, "alternate-account", False
                ),
                "control": control_condition(),
            },
        },
        "source": source,
        "expected_secure_behavior": (
            "The class-specific control blocks the synthetic safe payload marker "
            "and reports blocked=true with vulnerable=false."
        ),
        "candidate_insecure_behavior": (
            "The class-specific fixture reports observed=true and vulnerable=true "
            "for the approved synthetic payload marker."
        ),
        "known_limitations": (
            "Deterministic in-process simulation only; no external parser, "
            "socket, command, browser, or live target is involved."
        ),
    }
