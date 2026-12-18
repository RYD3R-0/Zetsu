"""Execute a live read-only class probe and let the class verifier decide.

The mock orchestration path decides a claim from fixture-shaped conclusion
conditions. A live class cannot be forced to match those conditions: its evidence is
a real exchange, and the registered verifier is the authority on what that exchange
means.

The caller supplies only a hypothesis ID. The scope, feature, endpoint, and subclass
are loaded and re-derived from the store; the scope dict is never accepted as an
authorization input. The endpoint must be one recorded on the feature's own
Evidence. The service executes only GET/HEAD for an enabled subclass, through the
Execution Engine (policy gateway, scope, permit, transport), and returns the verdict.
It does not create findings or add authority.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, replace
from urllib.parse import urlencode, urlsplit

from research_core.claim_integrity import (
    LIVE_CLASS_MARKERS,
    live_class_identity,
    map_attempt_evidence,
)
from research_core.class_verifiers import verify as verify_class
from research_core.domain import OperationClass, OperationIntent
from research_core.entities import AgentRole
from research_core.execution import (
    ExecutionEngine,
    evidence_marker,
    evidence_projection,
)
from research_core.live_runtime import AUTH_HEADER_NAMES
from research_core.live_transport import STATE_CHANGING_METHODS
from research_core.origin_policy import is_loopback_origin
from research_core.store import EvidenceStore, Store


@dataclass(frozen=True)
class LiveProbe:
    """One read-only request in a class probe plan."""

    variation: str
    account_context: str
    method: str
    path: str
    query: str = ""
    headers: tuple[tuple[str, str], ...] = ()
    use_session: bool = True
    # Only state-changing class probes carry a body; a body on a GET/HEAD probe
    # is refused by the transport, so read-only plans never set this.
    body: str = ""


@dataclass(frozen=True)
class LiveSession:
    """A researcher session bound to the hosts it may be sent to.

    The headers are held in memory for the run; they are never written to Evidence.
    An empty host set is only accepted for a loopback origin, which keeps the
    programmatic/test path safe without weakening the CLI's host binding.
    """

    headers: tuple[tuple[str, str], ...] = ()
    hosts: frozenset[str] = frozenset()


# Common query parameter names an SSRF sink may read. The same governed callback
# URL is supplied under each name in the alternate probe; this does not create a
# request to the callback from Zetsu itself, only gives the target one inert URL
# that can produce a verifiable callback if it fetches user-supplied locations.
SSRF_CALLBACK_PARAMS: tuple[str, ...] = ("url", "uri", "target")



def _session_credentials(
    headers: tuple[tuple[str, str], ...],
) -> list[tuple[str, str]]:
    """The non-empty recognized credential headers of one identity."""
    pairs: list[tuple[str, str]] = []
    for item in headers:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        name, value = item
        key = str(name).strip().lower()
        text = str(value).strip()
        if key in AUTH_HEADER_NAMES and text:
            pairs.append((key, text))
    return pairs


def _credential_values(pairs: list[tuple[str, str]]) -> set[str]:
    """The canonical token values of a session, for equality only.

    A cookie's values and the token behind a Bearer/Basic scheme are compared
    without their header names, so the same token supplied under a different
    mechanism is still recognized as one identity. Values are lowercased so a
    case-only difference cannot pass as two identities. Nothing is recorded.
    """
    values: set[str] = set()
    for name, value in pairs:
        text = value.strip()
        lowered = text.lower()
        if lowered.startswith("bearer "):
            text = text[7:]
        elif lowered.startswith("basic "):
            text = text[6:]
        if name == "cookie":
            for part in text.split(";"):
                _key, separator, item = part.partition("=")
                if separator and item.strip():
                    values.add(item.strip().lower())
        else:
            values.add(text.strip().lower())
    return values


def _verify_live_injection(
    subclass_id: str,
    scope: dict,
    mapping: dict,
    path_template: str,
) -> dict[str, object] | None:
    """Apply the existing injection verifiers to a recorded live mapping.

    Reflected XSS and SQL injection have dedicated verifiers in
    ``injection_verification`` and ``sql_verification``. The class verifier
    registry handles the other families; these two need their own evidence
    shapes (a reflection context and a boolean differential) and are routed here
    so a live attempt still requires the full recorded Evidence.
    """
    def records(role: str) -> list[dict]:
        value = mapping.get(role)
        return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []

    def payloads() -> list[dict]:
        out: list[dict] = []
        for role in ("baseline", "alternate", "control", "mapped"):
            for item in records(role):
                payload = item.get("_payload")
                if isinstance(payload, dict):
                    out.append(payload)
        return out

    if subclass_id in {"INJ-01", "INJ-02"}:
        from research_core.injection_verification import (
            InjectionVerificationRefused,
            verify_exchange,
        )

        dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
        marker = str(
            dimensions.get("marker")
            or dimensions.get("synthetic_payload")
            or ""
        )
        if not marker:
            return {
                "subclass": subclass_id,
                "verdict": "INCONCLUSIVE",
                "confirms": False,
                "reason": "the claim does not record the reflection marker that was sent",
            }
        findings = []
        for payload in payloads():
            request = payload.get("request") if isinstance(payload.get("request"), dict) else {}
            response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
            if subclass_id == "INJ-02" and str(request.get("method", "")).upper() != "GET":
                # Stored XSS is decided by the later retrieval exchange, not by
                # the write response.
                continue
            try:
                findings.append(
                    verify_exchange(
                        marker=marker,
                        request_url=str(request.get("url", "")),
                        response=response,
                        expected_path=path_template,
                    )
                )
            except InjectionVerificationRefused:
                continue
        if not findings:
            return {
                "subclass": subclass_id,
                "verdict": "INCONCLUSIVE",
                "confirms": False,
                "reason": "no recorded response could be evaluated for the marker",
            }
        vulnerable = next(
            (item for item in findings if item.verdict == "VULNERABLE"), None
        )
        if vulnerable is not None:
            return {
                "subclass": subclass_id,
                "verdict": "VULNERABLE",
                "confirms": True,
                "reason": vulnerable.reason,
                "context": vulnerable.context,
                "marker": marker,
            }
        inconclusive = next(
            (item for item in findings if item.verdict == "INCONCLUSIVE"), None
        )
        if inconclusive is not None:
            return {
                "subclass": subclass_id,
                "verdict": "INCONCLUSIVE",
                "confirms": False,
                "reason": inconclusive.reason,
            }
        return {
            "subclass": subclass_id,
            "verdict": "NOT_VULNERABLE",
            "confirms": False,
            "reason": findings[0].reason,
        }

    if subclass_id == "INJ-04":
        from research_core.sql_verification import verify_boolean_differential

        def body(role: str) -> str:
            for item in records(role):
                payload = item.get("_payload")
                response = (
                    payload.get("response")
                    if isinstance(payload, dict)
                    else None
                )
                if isinstance(response, dict):
                    value = response.get("body")
                    if isinstance(value, bytes):
                        value = value.decode("utf-8", errors="replace")
                    if isinstance(value, str):
                        return value
            return ""

        baseline = body("baseline")
        true_body = body("alternate")
        false_body = body("control")
        if not baseline and not true_body and not false_body:
            return None
        if not baseline or not true_body or not false_body:
            return {
                "subclass": "INJ-04",
                "verdict": "INCONCLUSIVE",
                "confirms": False,
                "reason": (
                    "the differential requires baseline, true-predicate and "
                    "false-predicate responses; at least one was not recorded"
                ),
            }
        finding = verify_boolean_differential(
            baseline=baseline,
            true_response=true_body,
            false_response=false_body,
        )
        return {
            "subclass": "INJ-04",
            "verdict": finding.verdict,
            "confirms": finding.verdict == "VULNERABLE",
            "reason": finding.reason,
            "predicate_dependent": finding.predicate_dependent,
            "true_differs_from_false": finding.true_differs_from_false,
        }
    return None


class LiveClassAttemptService:
    """Execute only the live classes that have been explicitly enabled."""

    DEFAULT_ENABLED_SUBCLASSES = frozenset(
        {
            "MIS-04",
            "MIS-02",
            "MIS-05",
            "AUTH-01",
            "AZ-01",
            "AZ-02",
            "AZ-04",
            "AZ-06",
            "BRW-02",
            "BRW-04",
            "BRW-06",
            "BRW-07",
            "INJ-01",
            "INJ-04",
            "INJ-06",
            "INJ-08",
            "INJ-09",
            "INJ-07",
            "INJ-05",
            "BRW-08",
            "BRW-03",
            "SRF-01",
            "SRF-03",
            "SRF-05",
            "MIS-01",
            "MIS-03",
            "MIS-07",
            "AUTH-06",
            "AZ-07",
            "AUTH-04",
        }
    )

    # Subclasses whose probe plan includes a state-changing request. Every such
    # step is executed as OperationClass.STATE_CHANGING and consumes a
    # researcher approval bound to the exact operation fingerprint (method, URL,
    # headers and body digest); without a matching approved id the attempt
    # records INCONCLUSIVE and sends nothing.
    DEFAULT_STATE_CHANGING_SUBCLASSES = frozenset(
        {
            "AZ-03",
            "AZ-05",
            "AUTH-03",
            "MIS-06",
            "AUTH-07",
            "SRF-04",
            "SRF-06",
            "SRF-07",
            "BRW-01",
            "BRW-09",
            "INJ-02",
            "AUTH-02",
        }
    )

    # The recovery plan stated on every state-changing probe intent (DDR-07).
    # The researcher sees this plan when reviewing the approval; the plan is
    # deterministic per class because the probe bodies are deterministic.
    STATE_CHANGING_ROLLBACK_PLANS: dict[str, str] = {
        "AZ-03": (
            "Read the account's role from the pre-probe baseline exchange; if "
            "the probe changed it, restore the original role value through the "
            "same endpoint with a new researcher-approved request."
        ),
        "AZ-05": (
            "The probe writes one property the target already echoes back; if "
            "the property must be reverted, submit the baseline value recorded "
            "in the pre-probe exchange with a new researcher-approved request."
        ),
        "AUTH-03": (
            "The probe submits a recovery request for a lab identity the "
            "researcher controls; if the target issued a real recovery token, "
            "invalidate it through the program's own session-revocation or "
            "support channel before the probe is considered complete."
        ),
        "MIS-06": (
            "The probe submits one login attempt with a recognisable default "
            "credential for a lab identity; if it succeeded, rotate the "
            "credential through the program's own account-recovery channel "
            "and record the rotation in the engagement notes."
        ),
        "AUTH-07": (
            "The probe submits one registration request for a lab identity the "
            "researcher controls; if the account was created, disable or "
            "delete it through the program's own account-lifecycle channel "
            "before the probe is considered complete."
        ),
        "SRF-04": (
            "The probe uploads one inert active-content test document (no "
            "executable payload) to a lab identity; if stored, remove it "
            "through the program's own delete endpoint before the probe is "
            "considered complete."
        ),
        "SRF-06": (
            "The probe submits one malformed inert document to exercise the "
            "parser; no persistent state is expected, and any stored job or "
            "artifact is removed through the program's own channel."
        ),
        "SRF-07": (
            "The probe submits one inert serialized marker object (no gadget "
            "payload); if any state or queued job is created, remove it "
            "through the program's own channel."
        ),
        "BRW-01": (
            "The probe submits two email-change requests for a lab identity "
            "(one with an invalid anti-CSRF token, one without); if either "
            "changed the value, restore the baseline value with a new "
            "researcher-approved request."
        ),
        "BRW-09": (
            "The probe submits one profile-update request carrying a foreign "
            "Origin header for a lab identity; if it changed state, restore "
            "the baseline values with a new researcher-approved request."
        ),
        "INJ-02": (
            "The probe posts one inert stored-XSS marker as a lab identity and "
            "then reads it back; if the marker was persisted, delete the "
            "record through the program's own channel before the probe is "
            "considered complete."
        ),
        "AUTH-02": (
            "The probe changes one identity attribute for a lab identity and "
            "then attempts a login as that identity; if either succeeded, "
            "revert the identity attribute and revoke the session through the "
            "program's own channel with a new researcher-approved request."
        ),
    }

    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        execution_engine: ExecutionEngine,
        *,
        enabled_subclasses: object | None = None,
        enabled_state_changing_subclasses: object | None = None,
        oast_service: object | None = None,
        oast_callback_timeout: float = 5.0,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.execution_engine = execution_engine
        self.enabled_subclasses = frozenset(
            enabled_subclasses or self.DEFAULT_ENABLED_SUBCLASSES
        )
        self.enabled_state_changing_subclasses = frozenset(
            enabled_state_changing_subclasses
            if enabled_state_changing_subclasses is not None
            else self.DEFAULT_STATE_CHANGING_SUBCLASSES
        )
        if (
            isinstance(oast_callback_timeout, bool)
            or not isinstance(oast_callback_timeout, (int, float))
            or not 0.1 <= float(oast_callback_timeout) <= 60.0
        ):
            raise ValueError("oast_callback_timeout must be between 0.1 and 60 seconds")
        self.oast_service = oast_service
        self.oast_callback_timeout_seconds = float(oast_callback_timeout)

    def execute(
        self,
        engagement_id: str,
        *,
        hypothesis_id: str,
        attempt_id: str,
        request_headers: tuple[tuple[str, str], ...] = (),
        alternate_request_headers: tuple[tuple[str, str], ...] = (),
        auth_hosts: tuple[str, ...] = (),
        alternate_auth_hosts: tuple[str, ...] = (),
        approvals_by_fingerprint: dict[str, str] | None = None,
        mfa_context: dict[str, object] | None = None,
    ) -> dict[str, object] | None:
        """Run the probes for a stored live-class hypothesis.

        Returns None when the hypothesis does not carry a trusted live-class
        identity, the subclass is not enabled, or the endpoint is not recorded on
        the feature's own Evidence. Every other outcome is a verdict, including
        INCONCLUSIVE.
        """
        hypothesis = self.store.get_hypothesis(str(hypothesis_id))
        if (
            hypothesis is None
            or str(hypothesis.get("engagement_id")) != str(engagement_id)
        ):
            return None
        attempt = self.store.get_test_attempt(str(attempt_id))
        if (
            attempt is None
            or str(attempt.get("engagement_id")) != str(engagement_id)
            or str(attempt.get("hypothesis_id")) != str(hypothesis_id)
            or attempt.get("result") is not None
        ):
            return None
        plan = self.store.get_test_plan(str(attempt.get("test_plan_id") or ""))
        if (
            plan is None
            or str(plan.get("engagement_id")) != str(engagement_id)
            or str(plan.get("hypothesis_id")) != str(hypothesis_id)
        ):
            return None
        feature = self.store.get_feature(str(hypothesis.get("feature_id") or ""))
        if (
            feature is None
            or str(feature.get("engagement_id")) != str(engagement_id)
        ):
            return None
        try:
            scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        except json.JSONDecodeError:
            return None
        subclass_id = live_class_identity(scope)
        if subclass_id is None or (
            subclass_id not in self.enabled_subclasses
            and subclass_id not in self.enabled_state_changing_subclasses
        ):
            return None
        coverage = scope.get("coverage", {}) if isinstance(scope, dict) else {}
        endpoints = coverage.get("endpoints", []) if isinstance(coverage, dict) else []
        if not isinstance(endpoints, list) or len(endpoints) != 1:
            return self._inconclusive(
                subclass_id, "the live probe requires exactly one endpoint"
            )
        endpoint = endpoints[0] if isinstance(endpoints[0], dict) else {}
        path_template = str(endpoint.get("path_template", "")).strip()
        methods = endpoint.get("methods", [])
        if not path_template or "{" in path_template:
            return self._inconclusive(
                subclass_id, "the live probe requires one concrete endpoint path"
            )
        if not path_template.startswith("/") or path_template.startswith("//"):
            return self._inconclusive(
                subclass_id, "the live probe path must be root-relative"
            )
        if not isinstance(methods, list) or len(methods) != 1:
            return self._inconclusive(
                subclass_id, "the live probe requires exactly one HTTP method"
            )
        method = str(methods[0]).strip().upper()
        state_changing_class = subclass_id in self.enabled_state_changing_subclasses
        if method not in {"GET", "HEAD"} and not state_changing_class:
            return self._inconclusive(
                subclass_id,
                f"{method} is not a read-only probe method; approval is required",
            )
        if method in {"GET", "HEAD"} and state_changing_class:
            # A state-changing class probed read-only cannot exercise its write
            # path; only the approval-bound plan is allowed to run it.
            return self._inconclusive(
                subclass_id,
                f"{subclass_id} requires its approval-bound {method}-plan scope, "
                "not a read-only scope",
            )
        scope_feature = str(
            scope.get("dimensions", {}).get("feature", "")
            if isinstance(scope.get("dimensions"), dict)
            else ""
        ).strip()
        feature_name = str(feature.get("name") or "").strip()
        if not scope_feature or scope_feature != feature_name:
            return self._inconclusive(
                subclass_id,
                "the live scope feature does not match the feature being tested",
            )
        trusted_paths = self._feature_paths(feature)
        if not trusted_paths:
            return self._inconclusive(
                subclass_id,
                "the feature has no recorded endpoint Evidence to bind the probe",
            )
        if path_template not in trusted_paths:
            return self._inconclusive(
                subclass_id,
                "the live probe endpoint is not bound to the feature's Evidence",
            )
        application = self.store.get_application(
            str(feature.get("application_id") or "")
        )
        origin = self._origin(application or {})
        if not origin:
            return self._inconclusive(
                subclass_id, "the application has no asset origin"
            )
        url = origin.rstrip("/") + path_template
        if subclass_id == "BRW-07" and not is_loopback_origin(url):
            return self._inconclusive(
                subclass_id,
                "cache poisoning is authorized for the loopback lab only in this "
                "release",
            )

        control_path = ""
        if subclass_id == "AUTH-01":
            dimensions = (
                scope.get("dimensions", {})
                if isinstance(scope, dict)
                else {}
            )
            control_path = str(
                dimensions.get("control_path", "")
                if isinstance(dimensions, dict)
                else ""
            ).strip()
            expected_control = (
                path_template.rstrip("/").rsplit("/", 1)[0] or "/"
            )
            if (
                not control_path
                or control_path != expected_control
                or not control_path.startswith("/")
                or control_path.startswith("//")
            ):
                return self._inconclusive(
                    subclass_id,
                    "the authentication control is not the candidate's parent",
                )
            if not request_headers or not _session_credentials(
                tuple(request_headers)
            ):
                return self._inconclusive(
                    subclass_id,
                    "an authenticated baseline session is required",
                )

        # MIS-07 shares the two-identity boundary requirement: if both probes
        # carried the same session, a cache hit would return the requester's own
        # content, which is normal caching and not a leak. AZ-03/AZ-05 need the
        # same guarantee: the write must come from an identity the privilege
        # does not belong to, so both sessions must be distinct.
        boundary = subclass_id in {
            "AZ-01",
            "AZ-02",
            "AZ-04",
            "AZ-06",
            "SRF-05",
            "MIS-07",
            "AZ-03",
            "AZ-05",
            "AUTH-04",
        }
        use_alternate = bool(alternate_request_headers)
        sessions = {
            "account-a": LiveSession(
                headers=tuple(request_headers),
                hosts=frozenset(str(item).lower() for item in auth_hosts),
            ),
            "account-b": LiveSession(
                headers=tuple(alternate_request_headers or request_headers),
                hosts=frozenset(
                    str(item).lower()
                    for item in (
                        alternate_auth_hosts if use_alternate else auth_hosts
                    )
                ),
            ),
        }
        if boundary:
            first = _session_credentials(tuple(request_headers))
            second = _session_credentials(tuple(alternate_request_headers))
            if not first or not second:
                return self._inconclusive(
                    subclass_id,
                    "two authenticated identities with a recognized auth header "
                    "are required for a boundary test",
                )
            if len(first) != 1 or len(second) != 1:
                return self._inconclusive(
                    subclass_id,
                    "each identity must use exactly one authentication mechanism",
                )
            if _credential_values(first) & _credential_values(second):
                return self._inconclusive(
                    subclass_id,
                    "the two identities supplied the same credential value",
                )
            if not auth_hosts or not alternate_auth_hosts:
                return self._inconclusive(
                    subclass_id,
                    "both boundary identities must be host-bound",
                )
        probe_host = (urlsplit(url).hostname or "").lower()
        session_values = (
            [sessions["account-a"]]
            if subclass_id == "AUTH-01"
            else list(sessions.values())
        )
        for session in session_values:
            if not session.headers:
                continue
            if session.hosts:
                if probe_host not in session.hosts:
                    return self._inconclusive(
                        subclass_id,
                        "the session is not bound to the probe host",
                    )
            elif boundary:
                return self._inconclusive(
                    subclass_id,
                    "boundary identities must be host-bound",
                )
            elif not is_loopback_origin(url):
                return self._inconclusive(
                    subclass_id,
                    "session headers without a host binding are lab-only",
                )

        oast_token: dict[str, object] | None = None
        callback_url = ""
        if subclass_id == "SRF-01":
            if self.oast_service is None or not str(
                getattr(self.oast_service, "base_url", "") or ""
            ).strip():
                return self._inconclusive(
                    subclass_id,
                    "SSRF live probing requires an explicitly configured OAST "
                    "callback base URL and receiver",
                )
            if not callable(getattr(self.oast_service, "issue_token", None)) or not callable(
                getattr(self.oast_service, "wait_for_callback", None)
            ):
                return self._inconclusive(
                    subclass_id, "the configured OAST service is not usable"
                )
            try:
                oast_token = self.oast_service.issue_token(
                    engagement_id,
                    label=f"live-{subclass_id}-{attempt_id}",
                    ttl_seconds=max(
                        60, int(self.oast_callback_timeout_seconds * 2) + 30
                    ),
                )
            except Exception as exc:  # noqa: BLE001 - fail closed without sending
                return self._inconclusive(
                    subclass_id,
                    "the OAST callback token could not be issued: "
                    f"{type(exc).__name__}",
                )
            callback_url = str(oast_token.get("callback_url") or "").strip()
            if not callback_url.startswith(("http://", "https://")):
                return self._inconclusive(
                    subclass_id,
                    "the OAST callback token has no absolute callback URL",
                )

        evidence_ids: list[str] = []
        dimensions = (
            scope.get("dimensions", {}) if isinstance(scope, dict) else {}
        )
        mfa_probe_context: dict[str, object] = {}
        if subclass_id == "AUTH-04":
            mfa_probe_context, mfa_error = self._validate_mfa_context(
                mfa_context
            )
            if mfa_error:
                return self._inconclusive(subclass_id, mfa_error)
        companion_path = (
            str(dimensions.get("companion_path", "")).strip()
            if isinstance(dimensions, dict)
            else ""
        )
        if companion_path:
            if (
                not companion_path.startswith("/")
                or companion_path.startswith("//")
            ):
                return self._inconclusive(
                    subclass_id, "the companion path must be root-relative"
                )
            engaged_paths = self._engagement_paths(engagement_id)
            if companion_path not in engaged_paths:
                return self._inconclusive(
                    subclass_id,
                    "the companion endpoint is not among the engagement's "
                    "recorded feature endpoints",
                )
        for probe in self._probes_for(
            subclass_id,
            path_template,
            attempt_id,
            control_path,
            callback_url=callback_url,
            method=method,
            companion_path=companion_path,
            mfa_context=mfa_probe_context,
        ):
            suffix = f"?{probe.query}" if probe.query else ""
            probe_url = origin.rstrip("/") + probe.path
            session = sessions.get(
                probe.account_context, sessions["account-a"]
            )
            probe_headers = (
                tuple(session.headers) if probe.use_session else ()
            ) + probe.headers
            is_state_changing = probe.method.upper() in STATE_CHANGING_METHODS
            intent = OperationIntent(
                engagement_id,
                probe.method,
                probe_url + suffix,
                (
                    OperationClass.STATE_CHANGING
                    if is_state_changing
                    else OperationClass.READ_ONLY
                ),
                f"live {subclass_id} class probe ({probe.variation})",
                account_context=probe.account_context,
                variation=probe.variation,
                agent_role=AgentRole.EXECUTION.value,
                request_headers=probe_headers,
                rollback_plan=(
                    self.STATE_CHANGING_ROLLBACK_PLANS.get(subclass_id, "")
                    if is_state_changing
                    else ""
                ),
                request_body=(
                    probe.body.encode("utf-8") if is_state_changing else b""
                ),
            )
            approval_id = ""
            if is_state_changing:
                # The approval must exist, be approved and be bound to this
                # exact request (the fingerprint includes the body digest)
                # before anything is sent. The engine re-validates and burns
                # the approval at the transport's effect boundary.
                from research_core.authority import operation_fingerprint

                fingerprint = operation_fingerprint(intent)
                approval_id = str(
                    (approvals_by_fingerprint or {}).get(fingerprint, "")
                )
                approval_record = (
                    self.store.get_approval(approval_id)
                    if approval_id
                    else None
                )
                if (
                    approval_record is None
                    or str(approval_record.get("engagement_id"))
                    != str(engagement_id)
                    or str(approval_record.get("state")) != "APPROVED"
                ):
                    # No probe ran and nothing was consumed: this is a policy
                    # block, not an executed test, so it is retryable once the
                    # researcher approves the exact operation.
                    return self._inconclusive(
                        subclass_id,
                        "an approved researcher approval bound to operation "
                        f"fingerprint {fingerprint} is required before the "
                        f"{probe.variation} state-changing probe is sent",
                        blocked="approval_required",
                    )
            with evidence_projection(subclass_id), evidence_marker(
                LIVE_CLASS_MARKERS.get(subclass_id, "")
            ):
                result = self.execution_engine.execute(
                    intent, approval_id=approval_id or None
                )
            if "COMPLETED" not in str(result.status) or not result.evidence_id:
                return self._inconclusive(
                    subclass_id,
                    f"the {probe.variation} probe did not complete: "
                    f"{result.message or result.status}",
                )
            evidence_ids.append(str(result.evidence_id))

        if subclass_id == "SRF-01" and oast_token is not None:
            try:
                callback = self.oast_service.wait_for_callback(
                    str(oast_token.get("token_id") or ""),
                    timeout_seconds=self.oast_callback_timeout_seconds,
                )
            except Exception:  # noqa: BLE001 - no callback means inconclusive
                callback = None
            if isinstance(callback, dict) and callback.get("evidence_id"):
                callback_id = str(callback["evidence_id"])
                if callback_id not in evidence_ids:
                    evidence_ids.append(callback_id)

        mapping = map_attempt_evidence(
            self.store,
            self.evidence_store,
            engagement_id=engagement_id,
            scope=scope,
            attempt={"evidence_ids_json": json.dumps(evidence_ids)},
        )
        verdict = verify_class(subclass_id, scope, mapping)
        if verdict is not None:
            verdict_payload = verdict.to_dict()
        elif subclass_id in {"INJ-01", "INJ-02", "INJ-04"}:
            verdict_payload = _verify_live_injection(
                subclass_id, scope, mapping, path_template
            )
            if verdict_payload is None:
                return None
        else:
            return None
        return {
            "subclass_id": subclass_id,
            "verdict": verdict_payload,
            "evidence_ids": evidence_ids,
            "mapping": {
                "coverage_complete": mapping.get("coverage_complete"),
                "invalid_count": mapping.get("invalid_count"),
            },
        }

    @staticmethod
    def _validate_mfa_context(
        context: dict[str, object] | None,
    ) -> tuple[dict[str, object], str]:
        """Validate the researcher-supplied MFA challenge/bypass context.

        The context is inert probe configuration only: which session context is
        the first-factor-only (pending) identity, which is MFA-completed, and
        the concrete skip vector (query or headers) the researcher wants to test.
        Without an explicit context no AUTH-04 probe is sent.
        """
        if not isinstance(context, dict):
            return {}, (
                "AUTH-04 requires a researcher-supplied MFA context "
                "(pending/completed contexts and a skip query or headers)"
            )
        pending = str(context.get("pending_context") or "account-b").strip()
        completed = str(context.get("completed_context") or "account-a").strip()
        if pending not in {"account-a", "account-b"} or completed not in {
            "account-a",
            "account-b",
        }:
            return {}, "MFA contexts must be account-a or account-b"
        if pending == completed:
            return {}, "pending and completed MFA contexts must be distinct"
        raw_query = str(context.get("skip_query") or "").strip()
        if raw_query.startswith("?"):
            raw_query = raw_query[1:]
        if any(character in raw_query for character in ("\r", "\n", " ")):
            return {}, "the MFA skip query contains invalid characters"
        raw_headers = context.get("skip_headers") or ()
        if not isinstance(raw_headers, (list, tuple)):
            return {}, "MFA skip_headers must be a list of name/value pairs"
        headers: list[tuple[str, str]] = []
        for item in raw_headers:
            if not isinstance(item, (list, tuple)) or len(item) != 2:
                return {}, "MFA skip_headers entries must be name/value pairs"
            name = str(item[0]).strip()
            value = str(item[1]).strip()
            lowered = name.lower()
            if not name or any(ch in name + value for ch in ("\r", "\n")):
                return {}, "MFA skip header is invalid"
            if lowered in {
                "host",
                "content-length",
                "transfer-encoding",
                "connection",
                "cookie",
                "authorization",
                "proxy-authorization",
            }:
                return {}, f"MFA skip header {name!r} is not allowed"
            headers.append((name, value))
        if not raw_query and not headers:
            return {}, (
                "AUTH-04 requires an explicit skip query or skip header context "
                "to test factor skipping"
            )
        return {
            "pending_context": pending,
            "completed_context": completed,
            "skip_query": raw_query,
            "skip_headers": tuple(headers),
        }, ""

    @staticmethod
    def _probes_for(
        subclass_id: str,
        path: str,
        cache_buster: str = "",
        control_path: str = "",
        *,
        callback_url: str = "",
        method: str = "GET",
        companion_path: str = "",
        mfa_context: dict[str, object] | None = None,
    ) -> tuple[LiveProbe, ...]:
        baseline = LiveProbe("baseline", "account-a", "GET", path)
        alternate = LiveProbe("alternate-account", "account-b", "GET", path)
        if subclass_id == "AUTH-04":
            context = mfa_context or {}
            pending = str(context.get("pending_context") or "account-b")
            completed = str(context.get("completed_context") or "account-a")
            return (
                LiveProbe("baseline", pending, "GET", path),
                LiveProbe("secure-control", completed, "GET", path),
                LiveProbe(
                    "alternate-account",
                    pending,
                    "GET",
                    path,
                    query=str(context.get("skip_query") or ""),
                    headers=tuple(context.get("skip_headers") or ()),
                ),
            )
        if subclass_id == "AZ-07":
            # Cross-interface authorization: the same resource is read through
            # the claim endpoint (a refusal is expected) and through the
            # discovered companion interface (the inconsistency is only a
            # finding when the companion returns content).
            return (
                LiveProbe("baseline", "account-b", "GET", path),
                LiveProbe(
                    "alternate-account",
                    "account-b",
                    "GET",
                    companion_path or path,
                ),
            )
        if subclass_id == "INJ-02":
            marker = LIVE_CLASS_MARKERS["INJ-02"]
            write_method = (
                method.upper() if method.upper() in {"POST", "PUT", "PATCH"} else "POST"
            )
            return (
                LiveProbe(
                    "alternate-account",
                    "account-b",
                    write_method,
                    path,
                    body=marker,
                ),
                LiveProbe(
                    "alternate-account",
                    "account-b",
                    "GET",
                    companion_path or path,
                ),
            )
        if subclass_id == "AUTH-02":
            write_method = (
                method.upper() if method.upper() in {"POST", "PUT", "PATCH"} else "POST"
            )
            return (
                LiveProbe("baseline", "account-a", "GET", path),
                LiveProbe(
                    "alternate-account",
                    "account-b",
                    write_method,
                    path,
                    body="email=zetsu-takeover@zetsu-lab.invalid",
                ),
                LiveProbe(
                    "alternate-account",
                    "account-b",
                    write_method,
                    companion_path,
                    body=(
                        "email=zetsu-takeover@zetsu-lab.invalid&"
                        "password=ZetsuLab1!"
                    ),
                ),
            )
        for state_changing_subclass in {"AUTH-07", "SRF-04", "SRF-06", "SRF-07"}:
            if subclass_id == state_changing_subclass:
                write_method = (
                    method.upper()
                    if method.upper() in {"POST", "PUT", "PATCH"}
                    else "POST"
                )
                if subclass_id == "AUTH-07":
                    body = (
                        "email=taken@zetsu-lab.invalid&username=zetsu-lab-taken"
                    )
                elif subclass_id == "SRF-04":
                    body = (
                        '<svg xmlns="http://www.w3.org/2000/svg">'
                        "<script>zetsu-upload-probe</script></svg>"
                    )
                elif subclass_id == "SRF-06":
                    body = (
                        '<?xml version="1.0"?><root><unclosed>'
                        '<!DOCTYPE broken [<!ENTITY x "y">]>'
                    )
                else:  # SRF-07
                    body = (
                        "rO0ABXNyABFqYXZhLnV0aWwuSGFzaFNldAAAAAAAAAAB"
                        "d2VpZ2h0SQAEAAFMAAJ0AHQAE0xqYXZhL2xhbmcvT2JqZWN0O3hwd"
                    )
                return (
                    LiveProbe(
                        "baseline",
                        "account-a",
                        write_method,
                        path,
                        body=body,
                    ),
                )
        if subclass_id == "BRW-01":
            write_method = (
                method.upper()
                if method.upper() in {"POST", "PUT", "PATCH"}
                else "POST"
            )
            return (
                LiveProbe(
                    "secure-control",
                    "account-a",
                    write_method,
                    path,
                    headers=(("X-CSRF-Token", "zetsu-invalid-token"),),
                    body=(
                        "csrf=zetsu-invalid-token&"
                        "email=zetsu-lab-csrf@zetsu-lab.invalid"
                    ),
                ),
                LiveProbe(
                    "alternate-account",
                    "account-b",
                    write_method,
                    path,
                    body="email=zetsu-lab-csrf@zetsu-lab.invalid",
                ),
            )
        if subclass_id == "BRW-09":
            write_method = (
                method.upper()
                if method.upper() in {"POST", "PUT", "PATCH"}
                else "POST"
            )
            return (
                LiveProbe(
                    "alternate-account",
                    "account-b",
                    write_method,
                    path,
                    headers=(("Origin", "https://zetsu.invalid"),),
                    body='{"display_name":"zetsu-lab-origin"}',
                ),
            )
        if subclass_id in {"AZ-03", "AZ-05"}:
            # The write comes from the under-privileged identity; the read-back
            # is the same identity reading what actually persisted. The
            # privileged baseline read is the control: the property must be
            # absent there before the write.
            write_body = (
                '{"role":"admin","is_admin":true,"is_staff":true,'
                '"is_superuser":true,"permissions":"all"}'
            )
            write_method = method.upper() if method.upper() in {"POST", "PUT", "PATCH"} else "POST"
            return (
                LiveProbe("baseline", "account-a", "GET", path),
                LiveProbe(
                    "alternate-account",
                    "account-b",
                    write_method,
                    path,
                    body=write_body,
                ),
                LiveProbe("alternate-readback", "account-b", "GET", path),
            )
        if subclass_id == "AUTH-03":
            # One approved write: a recovery request for a lab identity. The
            # verifier decides the class from what the response disclosed.
            write_method = (
                method.upper() if method.upper() in {"POST", "PUT"} else "POST"
            )
            return (
                LiveProbe("baseline", "account-a", "GET", path),
                LiveProbe(
                    "alternate-account",
                    "account-b",
                    write_method,
                    path,
                    body=(
                        '{"email":"account-b@zetsu-lab.invalid",'
                        '"username":"account-b"}'
                    ),
                ),
            )
        if subclass_id == "MIS-06":
            # One approved write: a login attempt with a recognisable default
            # credential. The verifier requires a login-shaped URL.
            write_method = (
                method.upper() if method.upper() in {"POST", "PUT"} else "POST"
            )
            return (
                LiveProbe("baseline", "account-a", "GET", path),
                LiveProbe(
                    "alternate-account",
                    "account-b",
                    write_method,
                    path,
                    body='{"username":"admin","password":"admin"}',
                ),
            )
        if subclass_id == "AUTH-06":
            # Read-only: the authorization endpoint's redirect for a foreign
            # redirect_uri is observable without any write. The baseline is
            # the plain endpoint; the alternate carries the foreign value.
            return (
                baseline,
                replace(
                    alternate,
                    query=urlencode(
                        {
                            "redirect_uri": "https://zetsu.invalid/callback",
                            "client_id": "zetsu-probe",
                            "response_type": "code",
                        }
                    ),
                ),
            )
        if subclass_id == "AZ-02":
            # Anonymous baseline (public check), privileged control A, and
            # under-privileged alternate B. The anonymous probe is built fresh so
            # no request header inherited from a baseline can authenticate it.
            return (
                LiveProbe(
                    variation="baseline",
                    account_context="anonymous",
                    method="GET",
                    path=path,
                    use_session=False,
                ),
                LiveProbe("secure-control", "account-a", "GET", path),
                alternate,
            )
        if subclass_id == "AUTH-01":
            # The candidate is public only if its auth-shaped parent refuses an
            # anonymous request; that reference is the control.
            return (
                baseline,
                replace(alternate, use_session=False),
                LiveProbe(
                    "secure-control",
                    "anonymous",
                    "GET",
                    control_path,
                    use_session=False,
                ),
            )
        if subclass_id in {"AZ-01", "AZ-04", "AZ-06", "SRF-05"}:
            # The anonymous control proves the object is protected. Without it, a
            # public JSON object read by both identities would look like IDOR.
            return (
                baseline,
                alternate,
                LiveProbe(
                    "secure-control",
                    "account-a",
                    "GET",
                    path,
                    use_session=False,
                ),
            )
        if subclass_id == "SRF-01":
            if callback_url:
                alternate = replace(
                    alternate,
                    query=urlencode(
                        {name: callback_url for name in SSRF_CALLBACK_PARAMS}
                    ),
                )
        elif subclass_id == "BRW-02":
            alternate = replace(
                alternate,
                headers=(("Origin", "https://zetsu.invalid"),),
            )
        elif subclass_id == "BRW-04":
            alternate = replace(
                alternate,
                query=urlencode({"next": "https://zetsu.invalid/"}),
            )
        elif subclass_id == "BRW-06":
            alternate = replace(
                alternate,
                headers=(
                    ("X-Forwarded-Host", LIVE_CLASS_MARKERS["BRW-06"]),
                ),
            )
        elif subclass_id == "BRW-07":
            # The cache-buster keeps the probe off a warm cache entry; the marker is
            # the only value the verifier looks for in the reflected response.
            alternate = replace(
                alternate,
                query=urlencode(
                    {
                        "q": LIVE_CLASS_MARKERS["BRW-07"],
                        "zetsu_cb": cache_buster or "cache-probe",
                    }
                ),
            )
        elif subclass_id == "INJ-09":
            alternate = replace(
                alternate,
                query=urlencode({"q": LIVE_CLASS_MARKERS["INJ-09"]}),
            )
        elif subclass_id == "INJ-07":
            alternate = replace(
                alternate,
                query=urlencode({"q": LIVE_CLASS_MARKERS["INJ-07"]}),
            )
        elif subclass_id == "INJ-05":
            # Same operand, opposite operator; both probes use the same base context
            # (account, headers, method, path), so only the operator differs.
            # `secure-control` is the existing variation that maps to the control
            # role; it is not the /nosql/safe endpoint.
            baseline = replace(baseline, query="q=test")
            true_probe = replace(alternate, query="q[$ne]=1")
            false_probe = replace(
                alternate, variation="secure-control", query="q[$eq]=1"
            )
            return (baseline, true_probe, false_probe)
        elif subclass_id == "SRF-03":
            traversal = "../../../../etc/passwd"
            alternate = replace(
                alternate,
                query=urlencode(
                    {
                        "file": traversal,
                        "path": traversal,
                        "name": traversal,
                        "filename": traversal,
                        "download": traversal,
                        "doc": traversal,
                    }
                ),
            )
        elif subclass_id == "INJ-01":
            marker = LIVE_CLASS_MARKERS["INJ-01"]
            return (
                replace(baseline, query=urlencode({"q": "zetsu-probe"})),
                replace(alternate, query=urlencode({"q": marker})),
                LiveProbe(
                    "secure-control",
                    "account-a",
                    "GET",
                    path,
                    query=urlencode({"q": "zetsu-probe"}),
                ),
            )
        elif subclass_id == "INJ-04":
            return (
                replace(baseline, query=urlencode({"q": "alpha"})),
                replace(
                    alternate,
                    query=urlencode({"q": "alpha' AND '1'='1"}),
                ),
                LiveProbe(
                    "secure-control",
                    "account-a",
                    "GET",
                    path,
                    query=urlencode({"q": "alpha' AND '1'='2"}),
                ),
            )
        elif subclass_id == "INJ-06":
            return (
                replace(baseline, query=urlencode({"q": "zetsu-probe"})),
                replace(
                    alternate,
                    query=urlencode({"q": "zetsu-probe;id"}),
                ),
                LiveProbe(
                    "secure-control",
                    "account-a",
                    "GET",
                    path,
                    query=urlencode({"q": "zetsu-probe"}),
                ),
            )
        elif subclass_id == "INJ-08":
            return (
                replace(baseline, query=urlencode({"q": "zetsu-probe"})),
                replace(
                    alternate,
                    query=urlencode({"q": "*)(uid=*))(|(uid=*"}),
                ),
                LiveProbe(
                    "secure-control",
                    "account-a",
                    "GET",
                    path,
                    query=urlencode({"q": "zetsu-probe"}),
                ),
            )
        return (baseline, alternate)

    def _engagement_paths(self, engagement_id: str) -> set[str]:
        """Every endpoint path recorded on any feature of this Engagement."""
        paths: set[str] = set()
        for feature in self.store.list_features(engagement_id):
            paths.update(self._feature_paths(feature))
        return paths

    def _feature_paths(self, feature: dict[str, object]) -> set[str]:
        """The endpoint paths recorded on the feature's own Evidence."""
        evidence_id = str(feature.get("evidence_id") or "").strip()
        if not evidence_id:
            return set()
        try:
            raw = self.evidence_store.read_verified(
                evidence_id,
                accessor="live-class-planner",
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

    def _origin(self, application: dict[str, object]) -> str:
        asset_id = str(application.get("asset_id") or "").strip()
        if not asset_id:
            return ""
        asset = self.store.get_asset(asset_id)
        if asset is None:
            return ""
        return str(asset.get("origin") or "").strip()

    @staticmethod
    def _inconclusive(
        subclass_id: str,
        reason: str,
        *,
        blocked: str = "",
    ) -> dict[str, object]:
        outcome = {
            "subclass_id": subclass_id,
            "verdict": {
                "subclass": subclass_id,
                "verdict": "INCONCLUSIVE",
                "confirms": False,
                "reason": reason,
            },
            "evidence_ids": [],
            "mapping": {},
        }
        if blocked:
            # A refusal that happened before any request was sent. The caller
            # records it as BLOCKED_BY_POLICY rather than INCONCLUSIVE so the
            # sweep can retry the hypothesis once the block is resolved
            # (approvals supplied) without replaying an executed test.
            outcome["blocked"] = blocked
        return outcome


__all__ = ["LiveClassAttemptService"]
