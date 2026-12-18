"""Governed browser DOM XSS attempt with encrypted rendered-page Evidence.

The DOM XSS verifier existed and was tested directly against a browser, but a
hypothesis could not reach it through the research workflow. This service closes
that disconnection without enabling active browser DAST:

* the hypothesis scope must be a trusted ``INJ-03`` live-class scope with a
  stored canary and inert marker;
* the Engagement must be ACTIVE with a reviewed program policy and active scope
  rules; the destination must pass scope, policy, header and rate checks;
* loopback-lab only in this release: the destination must be loopback and the
  caller must explicitly pass ``local_lab=True``, because MCP browser navigation
  does not use the pinned live resolver; metadata/link-local/multicast/reserved
  destinations are always refused;
* only a bounded two-navigation ``dom_probe`` runs -- payload URL then benign URL
  -- using read-only MCP browser tools; no form submission, no arbitrary code from
  the caller and no state-changing method;
* both observations are stored as encrypted ``BROWSER_DOM_OBSERVATION`` Evidence
  tied to the attempt and marker/canary, mapped by ``map_attempt_evidence`` and
  decided by the deterministic DOM XSS verifier.
"""
from __future__ import annotations

import ipaddress
import json
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from research_core.adapters import AdapterCallContext, AdapterUnavailable
from research_core.claim_integrity import (
    dom_xss_claim_scope,
    dom_xss_live_identity,
    map_attempt_evidence,
)
from research_core.class_verifiers import verify as verify_class
from research_core.dom_xss_verification import (
    DomXssRefused,
    interpret_evaluate_result,
    payload_marker,
)
from research_core.domain import EngagementState, parse_target_url
from research_core.origin_policy import is_loopback_origin
from research_core.policy_enforcement import PolicyEnforcer, PolicyViolation
from research_core.store import EvidenceStore, Store


class BrowserDomRefused(RuntimeError):
    """A DOM attempt was refused before any browser navigation."""


def _append_query(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    query = parse_qsl(parts.query, keep_blank_values=True)
    query = [(key, item) for key, item in query if key != name]
    query.append((name, value))
    return urlunsplit(
        (parts.scheme, parts.netloc, parts.path, urlencode(query), "")
    )


def _validate_destination(url: str, *, local_lab: bool) -> None:
    if not is_loopback_origin(url):
        raise BrowserDomRefused(
            "the browser DOM probe is loopback-lab only in this release because "
            "browser MCP navigation does not use the pinned live resolver"
        )
    parsed = parse_target_url(url)
    host = parsed.host
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if host in {"localhost"}:
            if not local_lab:
                raise BrowserDomRefused(
                    "loopback browser probing requires explicit local_lab=True"
                )
            return
        return
    if (
        address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):
        raise BrowserDomRefused(
            "link-local, multicast, reserved or unspecified browser destinations are refused"
        )
    if address.is_loopback:
        if not local_lab:
            raise BrowserDomRefused(
                "loopback browser probing requires explicit local_lab=True"
            )
        return
    if address.is_private and not local_lab:
        raise BrowserDomRefused(
            "private browser destinations require explicit local_lab=True"
        )


class BrowserDomAttemptService:
    """Execute one bounded DOM XSS probe through a configured browser adapter."""

    ENABLED_SUBCLASSES = frozenset({"INJ-03"})

    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        browser_adapter: object,
    ):
        if not callable(getattr(browser_adapter, "execute", None)):
            raise TypeError(
                "BrowserDomAttemptService requires an executable browser adapter"
            )
        self.store = store
        self.evidence_store = evidence_store
        self.browser_adapter = browser_adapter

    @staticmethod
    def _inconclusive(reason: str) -> dict[str, object]:
        return {
            "subclass_id": "INJ-03",
            "verdict": {
                "subclass": "INJ-03",
                "verdict": "INCONCLUSIVE",
                "confirms": False,
                "reason": reason,
            },
            "evidence_ids": [],
            "mapping": {},
        }

    def execute(
        self,
        engagement_id: str,
        *,
        hypothesis_id: str,
        attempt_id: str,
        local_lab: bool = False,
        query_param: str = "q",
    ) -> dict[str, object]:
        engagement = self.store.get_engagement(str(engagement_id))
        if engagement is None or engagement.state is not EngagementState.ACTIVE:
            return self._inconclusive("an ACTIVE Engagement is required")
        if not engagement.policy_approved:
            return self._inconclusive("the Engagement policy is not approved")
        if self.store.is_global_kill_switch_active():
            return self._inconclusive("the global kill switch is active")
        hypothesis = self.store.get_hypothesis(str(hypothesis_id))
        if (
            hypothesis is None
            or str(hypothesis.get("engagement_id")) != str(engagement_id)
        ):
            return self._inconclusive("the hypothesis is not bound to this Engagement")
        attempt = self.store.get_test_attempt(str(attempt_id))
        if (
            attempt is None
            or str(attempt.get("engagement_id")) != str(engagement_id)
            or str(attempt.get("hypothesis_id")) != str(hypothesis_id)
            or attempt.get("result") is not None
        ):
            return self._inconclusive("the test attempt is not open or not bound")
        plan = self.store.get_test_plan(str(attempt.get("test_plan_id") or ""))
        if (
            plan is None
            or str(plan.get("engagement_id")) != str(engagement_id)
            or str(plan.get("hypothesis_id")) != str(hypothesis_id)
        ):
            return self._inconclusive("the test plan is not bound to the attempt")
        feature = self.store.get_feature(str(hypothesis.get("feature_id") or ""))
        if (
            feature is None
            or str(feature.get("engagement_id")) != str(engagement_id)
        ):
            return self._inconclusive("the feature is not bound to this Engagement")
        try:
            scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        except json.JSONDecodeError:
            return self._inconclusive("the claim scope is not valid JSON")
        subclass = dom_xss_live_identity(scope)
        if subclass != "INJ-03":
            return self._inconclusive(
                "the hypothesis is not a trusted INJ-03 live DOM scope"
            )
        dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
        if not isinstance(dimensions, dict):
            return self._inconclusive("the claim scope dimensions are invalid")
        canary = str(dimensions.get("canary") or "").strip()
        marker = str(dimensions.get("marker") or "").strip()
        context = str(dimensions.get("dom_context") or "html").strip() or "html"
        if not canary or not marker:
            return self._inconclusive(
                "the DOM claim scope must record the canary and marker"
            )
        try:
            expected_marker = payload_marker(canary, context=context)
        except DomXssRefused as exc:
            return self._inconclusive(f"the claim canary is invalid: {exc}")
        if marker != expected_marker:
            return self._inconclusive(
                "the claim marker does not match the registered inert canary payload"
            )
        coverage = scope.get("coverage", {}) if isinstance(scope, dict) else {}
        endpoints = coverage.get("endpoints", []) if isinstance(coverage, dict) else []
        if not isinstance(endpoints, list) or len(endpoints) != 1:
            return self._inconclusive("the DOM probe requires exactly one endpoint")
        endpoint = endpoints[0] if isinstance(endpoints[0], dict) else {}
        path_template = str(endpoint.get("path_template", "")).strip()
        methods = endpoint.get("methods", [])
        method = str(methods[0]).strip().upper() if isinstance(methods, list) and len(methods) == 1 else ""
        if method != "GET":
            return self._inconclusive("the DOM probe requires a read-only GET endpoint")
        if not path_template.startswith("/") or path_template.startswith("//") or "{" in path_template:
            return self._inconclusive("the DOM probe requires one concrete root-relative path")
        scope_feature = str(dimensions.get("feature") or "").strip()
        if not scope_feature or scope_feature != str(feature.get("name") or "").strip():
            return self._inconclusive(
                "the claim feature does not match the feature being tested"
            )
        trusted_paths = self._feature_paths(feature)
        if path_template not in trusted_paths:
            return self._inconclusive(
                "the DOM endpoint is not bound to the feature's Evidence"
            )
        application = self.store.get_application(str(feature.get("application_id") or ""))
        origin = self._resolve_origin(application or {})
        if not origin:
            return self._inconclusive("the application has no asset origin")
        base_url = origin.rstrip("/") + path_template
        payload_url = _append_query(base_url, query_param, marker)
        baseline_url = _append_query(base_url, query_param, "zetsu-benign")
        try:
            parsed = parse_target_url(base_url)
            _validate_destination(base_url, local_lab=bool(local_lab))
        except (ValueError, BrowserDomRefused) as exc:
            return self._inconclusive(str(exc))
        active_rules = self.store.get_active_scope_rules(str(engagement_id))
        if not active_rules or not any(rule.matches(parsed) for rule in active_rules):
            return self._inconclusive("the DOM destination is outside active scope")
        enforcer = PolicyEnforcer(self.store)
        try:
            enforcer.authorise(
                str(engagement_id),
                host=parsed.host,
                method="GET",
                origin=origin,
                headers=(),
                path=parsed.path,
            )
        except PolicyViolation as exc:
            return self._inconclusive(f"program policy refused the browser probe: {exc}")
        enforcer.record_request(str(engagement_id), origin=origin)

        try:
            result = self.browser_adapter.execute(
                AdapterCallContext(
                    engagement_id=str(engagement_id),
                    purpose=f"bounded DOM XSS probe for attempt {attempt_id}",
                    authorization_reference=str(attempt_id),
                ),
                operation="dom_probe",
                payload={
                    "url": payload_url,
                    "baseline_url": baseline_url,
                    "canary": canary,
                },
            )
        except AdapterUnavailable as exc:
            return self._inconclusive(f"the configured browser is unavailable: {exc}")
        except Exception as exc:  # noqa: BLE001 - fail closed, no partial evidence
            return self._inconclusive(
                f"the browser DOM probe failed: {type(exc).__name__}"
            )
        data = result.data if isinstance(getattr(result, "data", None), dict) else {}
        snapshot = str(data.get("snapshot") or "")
        baseline_snapshot = str(data.get("baseline_snapshot") or snapshot)
        payload_value = interpret_evaluate_result(data.get("payload_evaluation"))
        baseline_value = interpret_evaluate_result(data.get("baseline_evaluation"))
        console = str(data.get("console") or "")
        evidence_ids: list[str] = []
        for variation, request_url, snap in (
            ("payload", payload_url, snapshot),
            ("benign", baseline_url, baseline_snapshot),
        ):
            evidence_payload = {
                "source": "browser-dom-observation",
                "engagement_id": str(engagement_id),
                "hypothesis_id": str(hypothesis_id),
                "attempt_id": str(attempt_id),
                "variation": variation,
                "canary": canary,
                "marker": marker,
                "request": {
                    "method": "GET",
                    "url": request_url,
                },
                "response": {
                    "snapshot": snap,
                    "canary_value": (
                        payload_value if variation == "payload" else baseline_value
                    ),
                    "baseline_value": baseline_value,
                    "console": console[:8_000],
                    "rendered_url": str(data.get("url") or payload_url),
                },
            }
            evidence_id, _digest = self.evidence_store.save(
                engagement_id=str(engagement_id),
                evidence_type="BROWSER_DOM_OBSERVATION",
                raw_bytes=json.dumps(
                    evidence_payload, sort_keys=True, separators=(",", ":")
                ).encode("utf-8"),
                metadata={
                    "browser_dom": True,
                    "engagement_id": str(engagement_id),
                    "hypothesis_id": str(hypothesis_id),
                    "attempt_id": str(attempt_id),
                    "variation": variation,
                    "untrusted_target_output": True,
                },
            )
            evidence_ids.append(evidence_id)
        self.store.record_event(
            str(engagement_id),
            "BROWSER_DOM_PROBE_RECORDED",
            {
                "hypothesis_id": str(hypothesis_id),
                "attempt_id": str(attempt_id),
                "evidence_ids": evidence_ids,
                "canary_recorded": bool(canary),
                "external_effect": bool(result.external_effect),
            },
        )
        mapping = map_attempt_evidence(
            self.store,
            self.evidence_store,
            engagement_id=str(engagement_id),
            scope=scope,
            attempt={
                "test_attempt_id": str(attempt_id),
                "evidence_ids_json": json.dumps(evidence_ids),
            },
        )
        verdict = verify_class("INJ-03", scope, mapping)
        if verdict is None:
            return self._inconclusive("the DOM XSS verifier is not registered")
        return {
            "subclass_id": "INJ-03",
            "verdict": verdict.to_dict(),
            "evidence_ids": evidence_ids,
            "mapping": {
                "coverage_complete": mapping.get("coverage_complete"),
                "invalid_count": mapping.get("invalid_count"),
            },
        }

    def _feature_paths(self, feature: dict[str, object]) -> set[str]:
        evidence_id = str(feature.get("evidence_id") or "").strip()
        if not evidence_id:
            return set()
        try:
            raw = self.evidence_store.read_verified(
                evidence_id,
                accessor="browser-dom-planner",
                purpose="feature-endpoint-binding",
            )
            payload = json.loads(raw)
        except Exception:
            return set()
        endpoints = payload.get("endpoints", []) if isinstance(payload, dict) else []
        return {
            str(item.get("path_template")).strip()
            for item in endpoints
            if isinstance(item, dict)
            and str(item.get("path_template") or "").strip()
        }

    def _resolve_origin(self, application: dict[str, object]) -> str:
        asset_id = str(application.get("asset_id") or "").strip()
        if not asset_id:
            return ""
        asset = self.store.get_asset(asset_id)
        if asset is None:
            return ""
        return str(asset.get("origin") or "").strip()


__all__ = ["BrowserDomAttemptService", "BrowserDomRefused", "dom_xss_claim_scope"]
