"""Mock-only Hunting and Security Hypothesis engines.

These modules reason over persisted Recon fixtures. They never create network
traffic or invoke a runtime; tests are executed later through the centralized
Execution Engine.
"""
from __future__ import annotations

import json
import re
from urllib.parse import unquote

from research_core.claim_integrity import (
    LIVE_CLASS_MARKERS,
    access_control_claim_scope,
    build_claim_scope,
    graphql_claim_scope,
    live_class_claim_scope,
    rest_api_claim_scope,
    synthetic_class_claim_scope,
)
from research_core.domain import EngagementState
from research_core.origin_policy import (
    is_loopback_origin,
    is_state_changing_path,
    is_traversal_path,
)
from research_core.playbooks import playbook_plan_instructions
from research_core.entities import (
    FeatureState,
    HypothesisConclusion,
    HypothesisGenerationMode,
    HypothesisLifecycle,
)
from research_core.store import EvidenceStore, Store


def _vulnerability_class_to_subclass() -> dict[str, str]:
    """Class -> representative subclass map used only for technique dedupe.

    The canonical table lives in :mod:`research_core.coverage`. It is imported
    lazily so that simply importing the hunting engine does not pull in the
    taxonomy/coverage registries; if the import is unavailable for any reason,
    the literal mirror below is used. Both must stay identical, which
    ``tests/test_technique_integration.py`` asserts.
    """
    try:
        from research_core.coverage import CLAIM_CLASS_TO_SUBCLASSES
    except Exception:  # pragma: no cover - defensive mirror fallback
        return {
            "ACCESS_CONTROL": "AZ-01",
            "BROKEN_ACCESS_CONTROL": "AZ-01",
            "AUTHENTICATION": "AUTH-01",
            "BUSINESS_LOGIC": "BL-01",
            "CACHE_POISONING": "BRW-07",
            "CSRF": "BRW-01",
            "DESERIALIZATION": "SRF-07",
            "FILE_HANDLING": "SRF-05",
            "INJECTION": "INJ-04",
            "MISCONFIGURATION": "MIS-04",
            "OPEN_REDIRECT": "BRW-04",
            "PATH_TRAVERSAL": "SRF-03",
            "SSRF": "SRF-01",
            "XXE": "SRF-02",
        }
    return {
        str(class_id): str(subclass_ids[0])
        for class_id, subclass_ids in CLAIM_CLASS_TO_SUBCLASSES.items()
        if subclass_ids
    }


# One representative subclass per claim vulnerability class. Used exclusively to
# decide whether a technique candidate's class is already represented on an
# investigation; it is never persisted or used as a security claim.
VULNERABILITY_CLASS_TO_SUBCLASS: dict[str, str] = _vulnerability_class_to_subclass()

# Capabilities this mock-only system can honestly exercise, each backed by
# concrete local code. A capability is a statement about what a runtime can
# exercise, so every entry below names its provider:
#
# - ``read_only_execution``: :class:`research_core.execution.ExecutionEngine`
#   dispatches only deterministic, networkless mock runtimes.
# - ``two_account_contexts``: :class:`research_core.auth_mock.SyntheticAuthDomain`
#   seeds distinct accounts/tenants (``SYNTHETIC_ACCOUNTS``) and enumerates their
#   expected access (``authorization_matrix``).
# - ``workflow_fixture``: :class:`research_core.stateful_mock.StatefulMockDomain`
#   models workflow transitions (``apply_workflow``), executed through
#   ``research_core.execution.MockBusinessLogicRuntime``.
# - ``file_fixture``: ``StatefulMockDomain`` models upload, processing, and
#   retrieval (``upload_file``, ``process_file``, ``retrieve_file``), executed
#   through ``research_core.execution.MockFileHandlingRuntime``.
# - ``session_lifecycle_fixture``: ``SyntheticAuthDomain`` models pre-auth
#   creation, login, resolution, rotation, logout, expiry, and revocation
#   (``create_pre_auth_session``, ``login``, ``resolve_session``, ``logout``,
#   ``rotate_session``).
# - ``account_token_fixture``: account-bound single-use tokens --
#   ``SyntheticAuthDomain.request_password_reset`` / ``validate_reset_token`` /
#   ``reset_password``, and ``StatefulMockDomain.issue_download_token`` /
#   ``_validate_download_token``.
# - ``controlled_mfa``: ``SyntheticAuthDomain.login`` enforces the MFA challenge
#   (``MFA_REQUIRED`` / ``INVALID_MFA``) against the researcher-known codes
#   seeded in ``SYNTHETIC_ACCOUNTS`` (``mfa_enabled`` / ``mfa_code``). It models
#   the factor challenge and session level, not OTP replay or rate limiting.
# - ``controlled_mailbox``: :class:`research_core.mailbox.SyntheticMailbox`
#   issues, audits, expires, and single-consumes synthetic verification and
#   password-reset secrets (``kind="PASSWORD_RESET"``) for a researcher-approved
#   alias (``issue_verification``, ``retrieve_secret``, ``consume_verification``).
#   The authentication fixture hands its reset token directly back to the local
#   caller; it does not deposit into this mailbox. Both model the same synthetic
#   recovery-secret lifecycle, and neither is a real mail account.
#
# Deliberately absent from this mock-only technique-capability table:
# ``browser_context`` (no browser technique provider), ``oob_listener`` (the
# explicit live SSRF path uses the controlled `oast.py` receiver, not a generic
# mock technique provider), ``cache_probe`` (no shared-cache model), and
# ``oauth_client_fixture`` (no authorization-server or registered-client model).
TECHNIQUE_CAPABILITIES: tuple[str, ...] = (
    "read_only_execution",
    "two_account_contexts",
    "workflow_fixture",
    "file_fixture",
    "session_lifecycle_fixture",
    "account_token_fixture",
    "controlled_mfa",
    "controlled_mailbox",
)


def _claim_binding_matches(hypothesis: dict, verification: dict) -> bool:
    """A verification is valid only for the claim content and state it covered.

    Two guards, both required:

    - **Content:** the recorded claim fingerprint must equal the current one, so
      a revised claim cannot inherit an older verification.
    - **Freshness:** the recorded version must be the current version or the one
      immediately before it. Concluding bumps the version once, which is the
      legitimate ``current - 1`` case; reopening bumps it again, which pushes the
      verification out of the window and forces re-verification.

    Records written before fingerprints existed fall back to the freshness guard
    alone rather than being silently reinterpreted.
    """
    from research_core.research_store import _claim_fingerprint

    version = int(hypothesis["version"])
    recorded_version = int(verification.get("hypothesis_version", -1))
    if recorded_version not in {version, version - 1}:
        return False
    recorded = str(verification.get("claim_fingerprint") or "")
    if not recorded:
        return True
    current = _claim_fingerprint(
        str(hypothesis["claim"]), str(hypothesis.get("claim_scope_json") or "{}")
    )
    return recorded == current


# Composite relationship candidates are pairs of features within one application, and
# the generator is O(n^2). That is fine for a fixture with a handful of features and
# catastrophic for a real crawl: one live application had 76 features, which alone is
# 2,850 untestable NEEDS_CONTEXT hypotheses. The review set is bounded; the pairs beyond
# it are not "covered", they are simply not proposed.
_MAX_COMPOSITE_CANDIDATES = 25


class HuntingEngine:
    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def start_feature_investigation(
        self,
        engagement_id: str,
        *,
        feature_id: str,
        feature_model: dict[str, object],
    ) -> dict[str, object]:
        self._require_active(engagement_id)
        return self.store.create_feature_investigation(
            engagement_id,
            feature_id=feature_id,
            feature_model=feature_model,
        )

    def list_feature_investigations(self, engagement_id: str) -> list[dict[str, object]]:
        return self.store.list_feature_investigations(engagement_id)

    def record_feature_review(
        self,
        investigation_id: str,
        *,
        outcome: str,
        rationale: str,
    ) -> dict[str, object]:
        updated = self.store.set_feature_review_outcome(
            investigation_id,
            outcome=outcome,
            rationale=rationale,
        )
        self.store.append_feature_review_record(
            investigation_id,
            outcome=outcome,
            rationale=rationale,
            checks={},
            gaps=[],
            evolution_proposals=[],
        )
        return updated

    def _require_active(self, engagement_id: str) -> None:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Hunting requires an existing Engagement")
        if engagement.state is not EngagementState.ACTIVE or not engagement.policy_approved:
            raise PermissionError("Hunting requires an active, approved Engagement")


# The previous guidance validator and its field set were removed with the
# trusted-resolution rewrite: they accepted any 64-character hash without
# consulting the Playbook registry, so an unregistered or forged Playbook id
# could inject methodology. Validation now lives in
# HypothesisEngine._resolve_playbook_guidance, which rebuilds guidance from
# the stored approved version.


_LIVE_DEBUG_PATH = re.compile(
    r"(?i)/(?:debug|phpinfo|server-status|server-info|actuator|console|"
    r"trace|env|metrics|health/detail)(?:/|$)"
)
_LIVE_BACKUP_PATH = re.compile(
    r"(?i)\.(?:bak|backup|old|orig|save|swp|sql|sql\.gz|tar|tar\.gz|tgz|zip|"
    r"7z|env|ini|cfg|conf|log|dump)(?:\?|$)"
)
_LIVE_TRAVERSAL_PATH = re.compile(
    r"(?i)(?:^|/)(?:file|files|download|downloads|export|attachment|"
    r"document|documents|read|view)(?:/|\.|$)"
)
_LIVE_ADMIN_PATH = re.compile(
    r"(?i)^/(?:api(?:/v\d+)?/)?(?:admin|manage|internal)(?:/|$)"
)
_LIVE_AUTH_PATH = re.compile(
    r"(?i)/(?:private|account|admin|dashboard|settings|profile|me|user)(?:/|$)"
)
_LIVE_PUBLIC_SUFFIX = re.compile(
    r"(?i)/(?:open|public|login|signin|signup|health|status|docs|help|about|"
    r"privacy|terms)(?:/|$)"
)
_LIVE_OBJECT_PATH = re.compile(
    r"(?i)(?:^|/)(?!(?:19|20)\d{2}(?:/|$))"
    r"(?:\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
    r"[0-9a-f]{4}-[0-9a-f]{12})(?:/|$)"
)
_LIVE_SSRF_PATH = re.compile(
    r"(?i)(?:^|/)(?:ssrf|fetch|fetch-url|proxy|url|url-preview|webhook|"
    r"webhooks|callback|callbacks|remote-fetch)(?:/|$|[-_.])"
)
# MIS-01: configuration-shaped paths a credential disclosure would live at.
# Deliberately disjoint from _LIVE_BACKUP_PATH (extension-shaped, MIS-05) and
# _LIVE_DEBUG_PATH (diagnostic endpoints, MIS-02) so a path does not duplicate
# three hypotheses that answer the same question.
_LIVE_SENSITIVE_PATH = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\.[\w.-]+)?|secrets?|credentials?|"
    r"config(?:uration)?\.(?:json|ya?ml|ini|properties)|"
    r"application\.(?:properties|yml)|web\.config|settings\.py)(?:/|$)"
)
# MIS-03: storage locations an anonymous listing would expose.
_LIVE_STORAGE_PATH = re.compile(
    r"(?i)(?:^|/)(?:storage|uploads?|files|backups?|archive)(?:/|$)"
)
# MIS-07 / BRW-03: identity-bound pages a shared cache or a frameable form
# would make attackable. Both classes are attempted only for these pages; the
# verifier keeps them inconclusive when the page carries no control.
_LIVE_ACCOUNT_CACHE_PATH = re.compile(
    r"(?i)(?:^|/)(?:account|profile|dashboard|settings|preferences|my)(?:/|$)"
)
_LIVE_FRAMEABLE_PATH = re.compile(
    r"(?i)(?:^|/)(?:account|profile|settings|admin|password|"
    r"checkout|payment|transfer|preferences)(?:/|$)"
)
# AUTH-06: federation endpoints whose redirect behavior is read-only observable.
_LIVE_OAUTH_PATH = re.compile(
    r"(?i)(?:^|/)(?:authorize|oauth|oidc|sso|connect)(?:/|$)"
)
# AUTH-03: recovery-shaped paths a state-changing candidate is generated for.
# `reset` is deliberately excluded (the GET-safe path filter treats it as
# state-changing for crawls); `recover`/`forgot` survive.
_LIVE_RECOVERY_PATH = re.compile(
    r"(?i)(?:^|/)(?:recover|forgot)(?:/|$)"
)
# MIS-06: login-shaped paths a default-credential candidate is generated for.
_LIVE_LOGIN_PATH = re.compile(
    r"(?i)(?:^|/)(?:login|signin|auth|session|token)(?:/|$)"
)
# Single-write approval-bound classes, gated by endpoint shape.
_LIVE_UPLOAD_PATH = re.compile(
    r"(?i)(?:^|/)(?:upload|uploads|upload-file|attach|attachment|media)(?:/|$|[-_.])"
)
_LIVE_PARSER_PATH = re.compile(
    r"(?i)(?:^|/)(?:parser|parse|convert|convert-file|process|thumbnail|resize)(?:/|$|[-_.])"
)
_LIVE_DESERIALIZE_PATH = re.compile(
    r"(?i)(?:^|/)(?:deserialize|deserialization|import|unserialize)(?:/|$|[-_.])"
)
_LIVE_REGISTER_PATH = re.compile(
    r"(?i)(?:^|/)(?:register|signup|sign-up|registration|join|onboard)(?:/|$)"
)
_LIVE_STATE_CHANGE_PATH = re.compile(
    r"(?i)(?:^|/)(?:account|profile|settings|preferences|email|password|"
    r"transfer|checkout|payment|update)(?:/|$)"
)
_LIVE_STORED_PATH = re.compile(
    r"(?i)(?:^|/)(?:comments?|feedback|reviews?|posts?|notes?|guestbook)(?:/|$)"
)
_LIVE_IDENTITY_CHANGE_PATH = re.compile(
    r"(?i)(?:^|/)(?:email|identity|username|phone|contact)(?:/|$)"
)


def _live_auth_control_path(path: str) -> str:
    """The protected parent that a nested auth-shaped path is tested against.

    AUTH-01 needs a reference that is refused anonymously; without one a public
    page and a broken authentication check are indistinguishable. Only an
    immediate auth-shaped parent is accepted, and a public suffix is never a
    candidate.
    """
    if not path or not path.startswith("/") or path.startswith("//"):
        return ""
    lower = path.lower()
    if _LIVE_PUBLIC_SUFFIX.search(lower):
        return ""
    trimmed = path.rstrip("/")
    parent = trimmed.rsplit("/", 1)[0] or "/"
    if parent in {"", "/"} or parent == trimmed:
        return ""
    if not _LIVE_AUTH_PATH.search(parent.lower()):
        return ""
    return parent


def _state_changing_class_rules(
    path_lower: str, is_json: bool
) -> tuple[tuple[str, str, str, str, str], ...]:
    """The approval-bound state-changing candidates one endpoint is eligible for.

    Unlike the read-only rules these candidates are inert without an approved,
    fingerprint-bound researcher approval, so the shape gates only bound
    hypothesis volume, not authorization.
    """
    rules: list[tuple[str, str, str, str, str]] = []
    if is_json and _LIVE_WRITE_PATH.search(path_lower):
        rules.extend(
            (
                (
                    "AZ-03",
                    "BROKEN_ACCESS_CONTROL",
                    "generated-live-privilege-escalation",
                    "Privilege escalation",
                    "must not accept a privileged property from an identity "
                    "that does not hold that privilege.",
                ),
                (
                    "AZ-05",
                    "BROKEN_ACCESS_CONTROL",
                    "generated-live-mass-assignment",
                    "Mass assignment",
                    "must not accept and persist a privileged property the "
                    "caller is not authorized to choose.",
                ),
            )
        )
    if _LIVE_UPLOAD_PATH.search(path_lower):
        rules.append(
            (
                "SRF-04",
                "FILE_HANDLING",
                "generated-live-file-upload",
                "Unsafe file upload",
                "must not accept and return active content unchanged.",
            )
        )
    if _LIVE_PARSER_PATH.search(path_lower):
        rules.append(
            (
                "SRF-06",
                "FILE_HANDLING",
                "generated-live-file-processing",
                "File processing",
                "must not disclose parser internals in its response.",
            )
        )
    if _LIVE_DESERIALIZE_PATH.search(path_lower):
        rules.append(
            (
                "SRF-07",
                "DESERIALIZATION",
                "generated-live-deserialization",
                "Deserialization",
                "must not execute a serialized payload submitted to it.",
            )
        )
    if _LIVE_REGISTER_PATH.search(path_lower):
        rules.append(
            (
                "AUTH-07",
                "AUTHENTICATION",
                "generated-live-registration",
                "Registration lifecycle",
                "must not create an account without the duplicate-identity "
                "check the application requires.",
            )
        )
    if _LIVE_STATE_CHANGE_PATH.search(path_lower):
        rules.extend(
            (
                (
                    "BRW-01",
                    "CSRF",
                    "generated-live-csrf",
                    "CSRF",
                    "must not accept a state change without the anti-CSRF "
                    "token its control requires.",
                ),
                (
                    "BRW-09",
                    "BROWSER_SECURITY",
                    "generated-live-origin-validation",
                    "Origin validation",
                    "must not accept a state change from a foreign Origin.",
                ),
            )
        )
    if _LIVE_STORED_PATH.search(path_lower):
        rules.append(
            (
                "INJ-02",
                "INJECTION",
                "generated-live-stored-xss",
                "Stored XSS",
                "must not persist untrusted markup and serve it unescaped on "
                "a later retrieval.",
            )
        )
    if _LIVE_IDENTITY_CHANGE_PATH.search(path_lower):
        rules.append(
            (
                "AUTH-02",
                "AUTHENTICATION",
                "generated-live-account-takeover",
                "Account takeover",
                "must not change an identity attribute and then authenticate "
                "as the new identity without the required verification.",
            )
        )
    if _LIVE_RECOVERY_PATH.search(path_lower):
        rules.append(
            (
                "AUTH-03",
                "AUTHENTICATION",
                "generated-live-password-reset",
                "Password reset",
                "must not disclose a recovery token in its response.",
            )
        )
    if _LIVE_LOGIN_PATH.search(path_lower):
        rules.append(
            (
                "MIS-06",
                "MISCONFIGURATION",
                "generated-live-default-credential",
                "Default credential",
                "must not accept a recognisable default credential at a login "
                "endpoint.",
            )
        )
    return tuple(rules)


# Write-shaped JSON API paths an AZ-03/AZ-05 candidate is generated for. The
# candidate stays inert until a fingerprint-bound approval exists, so the shape
# gate only bounds hypothesis volume, not authorization.
_LIVE_WRITE_PATH = re.compile(
    r"(?i)(?:^|/)(?:profile|settings|account|users?|roles?|admin|"
    r"permissions?|privileges?|preferences|password|email)(?:/|$)"
)


def _live_class_rules(
    path: str,
    is_document: bool,
    *,
    allow_cache_poisoning: bool = False,
    allow_object_authorization: bool = False,
) -> tuple[tuple[str, str, str, str, str], ...]:
    """The live class candidates an endpoint is eligible for.

    Each rule names the subclass, its registered vulnerability class, the exact
    scope source, a title, and the sentence completing the claim. The verifier for
    the subclass decides the claim from the recorded exchange.
    """
    if is_state_changing_path(path):
        # A link whose path or query names a state-changing verb may mutate when
        # fetched with GET (logout and confirmation links do). No live class is
        # read-only on such a path, so none is offered.
        return ()
    if is_traversal_path(path):
        return ()
    lower = unquote(str(path or "")).lower().split("?", 1)[0]
    rules: list[tuple[str, str, str, str, str]] = []
    # SSRF sinks are parameter-driven; this path rule is intentionally narrow so
    # every document/API endpoint does not generate an OAST-dependent probe.
    # The attempt service refuses to send it until an explicit OAST receiver is
    # configured.
    if _LIVE_SSRF_PATH.search(lower):
        rules.append(
            (
                "SRF-01",
                "SSRF",
                "generated-live-ssrf",
                "Server-side request forgery",
                "should not fetch an untrusted callback URL supplied as input.",
            )
        )
    if is_document:
        rules.append(
            (
                "MIS-04",
                "MISCONFIGURATION",
                "generated-live-security-headers",
                "Browser security headers",
                "should return the browser security headers expected for an HTML document.",
            )
        )
        rules.append(
            (
                "BRW-06",
                "BROWSER_SECURITY",
                "generated-live-host-header",
                "Host header injection",
                "should not trust a forwarded host value in a redirect or generated link.",
            )
        )
        rules.append(
            (
                "INJ-09",
                "INJECTION",
                "generated-live-html-injection",
                "HTML injection",
                "should not render untrusted markup unescaped.",
            )
        )
        rules.append(
            (
                "INJ-01",
                "INJECTION",
                "generated-live-reflected-xss",
                "Reflected XSS",
                "should not reflect untrusted input into an executing response context.",
            )
        )
        rules.append(
            (
                "INJ-07",
                "INJECTION",
                "generated-live-ssti",
                "Server-side template injection",
                "should not evaluate untrusted template expressions.",
            )
        )
        # Document-scoped in this increment; JSON/API NoSQL surfaces are a P4
        # follow-up. The rule is here rather than in the API branches so the lab
        # proves the probe/verifier path without claiming API coverage yet.
        rules.append(
            (
                "INJ-05",
                "INJECTION",
                "generated-live-nosql",
                "NoSQL injection",
                "should not change document-store query semantics from untrusted input.",
            )
        )
        # A cache-poisoning probe writes an unkeyed value into a shared cache.
        # It is generated only for a loopback origin; the attempt service refuses
        # any non-loopback scope as a second line of defence.
        if allow_cache_poisoning:
            rules.append(
                (
                    "BRW-07",
                    "CACHE_POISONING",
                    "generated-live-cache-poisoning",
                    "Cache poisoning",
                    "should not reflect untrusted input into a shared-cacheable "
                    "response.",
                )
            )
        rules.append(
            (
                "BRW-08",
                "BROWSER_SECURITY",
                "generated-live-cache-deception",
                "Cache deception",
                "should not cache authenticated content as public.",
            )
        )
    # A privileged-looking function is tested with a privileged session, a
    # lower-privileged session, and an anonymous control that must be refused.
    if not is_document and _LIVE_ADMIN_PATH.search(lower):
        rules.append(
            (
                "AZ-02",
                "BROKEN_ACCESS_CONTROL",
                "generated-live-bfla",
                "Function authorization",
                "should not return a privileged function's result to an identity "
                "without the required role.",
            )
        )
    # A nested auth-shaped path is tested with the researcher session, an
    # anonymous candidate, and an anonymous parent control that must be refused.
    if _live_auth_control_path(path):
        rules.append(
            (
                "AUTH-01",
                "AUTHENTICATION",
                "generated-live-auth-bypass",
                "Authentication bypass",
                "should not return protected content to an unauthenticated request.",
            )
        )
    if _LIVE_AUTH_PATH.search(lower) and not _LIVE_PUBLIC_SUFFIX.search(lower):
        rules.append(
            (
                "AUTH-04",
                "AUTHENTICATION",
                "generated-live-mfa",
                "MFA/2FA weakness",
                "should not return protected content to a first-factor-only "
                "session when the second factor has not been completed.",
            )
        )
    # An object-shaped JSON path can be tested with the two researcher identities.
    # Requiring a JSON response avoids probing every numeric HTML URL.
    if allow_object_authorization and _LIVE_OBJECT_PATH.search(lower):
        rules.append(
            (
                "AZ-01",
                "BROKEN_ACCESS_CONTROL",
                "generated-live-idor",
                "Object authorization",
                "should not return an object to a different identity.",
            )
        )
        # A second-identity object read is only a tenant-isolation finding when
        # the researcher declared the two sessions belong to different tenants.
        # The class verifier requires that declared tenant difference, so this
        # candidate stays inconclusive until two labelled tenants are supplied.
        rules.append(
            (
                "AZ-04",
                "BROKEN_ACCESS_CONTROL",
                "generated-live-tenant-isolation",
                "Tenant isolation",
                "should not return a tenant's object to a different tenant.",
            )
        )
        rules.append(
            (
                "AZ-06",
                "BROKEN_ACCESS_CONTROL",
                "generated-live-object-boundary",
                "Object boundary",
                "should not cross the tested object or principal boundary.",
            )
        )
        if _LIVE_TRAVERSAL_PATH.search(lower):
            rules.append(
                (
                    "SRF-05",
                    "FILE_HANDLING",
                    "generated-live-file-ownership",
                    "File ownership",
                    "should not return a stored file or file record to a different identity.",
                )
            )
    if _LIVE_DEBUG_PATH.search(lower):
        rules.append(
            (
                "MIS-02",
                "MISCONFIGURATION",
                "generated-live-debug-exposure",
                "Debug exposure",
                "should not disclose internal debug detail.",
            )
        )
    if _LIVE_BACKUP_PATH.search(lower):
        rules.append(
            (
                "MIS-05",
                "MISCONFIGURATION",
                "generated-live-backup-exposure",
                "Backup exposure",
                "should not expose a backup or sensitive file.",
            )
        )
    if _LIVE_SENSITIVE_PATH.search(lower):
        rules.append(
            (
                "MIS-01",
                "MISCONFIGURATION",
                "generated-live-sensitive-disclosure",
                "Sensitive information disclosure",
                "should not return a credential-shaped value to an unauthenticated request.",
            )
        )
    if _LIVE_STORAGE_PATH.search(lower):
        rules.append(
            (
                "MIS-03",
                "MISCONFIGURATION",
                "generated-live-storage-exposure",
                "Storage exposure",
                "should not serve an anonymous listing of a storage location.",
            )
        )
    if _LIVE_ACCOUNT_CACHE_PATH.search(lower):
        rules.append(
            (
                "MIS-07",
                "MISCONFIGURATION",
                "generated-live-cache-infra",
                "Cache infrastructure",
                "should not serve one identity's cached content to another identity.",
            )
        )
    if is_document and _LIVE_FRAMEABLE_PATH.search(lower):
        rules.append(
            (
                "BRW-03",
                "BROWSER_SECURITY",
                "generated-live-clickjacking",
                "Clickjacking",
                "should not serve a state-changing page without framing protection.",
            )
        )
    if _LIVE_OAUTH_PATH.search(lower):
        rules.append(
            (
                "AUTH-06",
                "AUTHENTICATION",
                "generated-live-oauth",
                "OAuth/OIDC flaw",
                "must not send an authorization credential to a destination "
                "the client did not register.",
            )
        )
    if _LIVE_TRAVERSAL_PATH.search(lower):
        rules.append(
            (
                "SRF-03",
                "PATH_TRAVERSAL",
                "generated-live-path-traversal",
                "Path traversal",
                "should not serve files outside the intended directory.",
            )
        )
    if "cors" in lower:
        rules.append(
            (
                "BRW-02",
                "MISCONFIGURATION",
                "generated-live-cors",
                "CORS policy",
                "should not reflect an arbitrary Origin with credentials.",
            )
        )
    if "redirect" in lower:
        rules.append(
            (
                "BRW-04",
                "OPEN_REDIRECT",
                "generated-live-open-redirect",
                "Open redirect",
                "should not redirect to a different origin from a request parameter.",
            )
        )
    if is_document:
        rules.append(
            (
                "INJ-04",
                "INJECTION",
                "generated-live-sql-injection",
                "SQL injection",
                "should not evaluate boolean SQL predicates supplied as input.",
            )
        )
        rules.append(
            (
                "INJ-06",
                "INJECTION",
                "generated-live-command-injection",
                "Command injection",
                "should not execute shell command syntax supplied as input.",
            )
        )
        rules.append(
            (
                "INJ-08",
                "INJECTION",
                "generated-live-ldap-xpath",
                "LDAP/XPath injection",
                "should not pass input into a directory or XML query parser as syntax.",
            )
        )
    return tuple(rules)


def _is_html_document(evidence: dict[str, object]) -> bool:
    """Whether a feature's recorded response is an HTML document.

    The MIS-04 header policy applies to documents, not JSON APIs. Recon stores the
    exchange under ``response``; a missing or malformed body is not a document.
    """
    response = evidence.get("response") if isinstance(evidence, dict) else None
    if not isinstance(response, dict):
        return False
    headers = response.get("headers")
    content_type = ""
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "content-type":
                content_type = str(value).lower()
                break
    body = response.get("body")
    if isinstance(body, bytes):
        text = body.decode("utf-8", errors="replace")
    else:
        text = str(body or "")
    return "html" in content_type or "<html" in text[:500].lower()


def _is_json_response(evidence: dict[str, object]) -> bool:
    """Whether a feature's recorded response is JSON, including +json media types."""
    response = evidence.get("response") if isinstance(evidence, dict) else None
    if not isinstance(response, dict):
        return False
    headers = response.get("headers")
    content_type = ""
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "content-type":
                content_type = str(value).lower()
                break
    media = content_type.split(";", 1)[0].strip()
    return media == "application/json" or media.endswith("+json")


class HypothesisEngine:
    """Produces and versions structured hypotheses from persisted features."""

    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        *,
        technique_knowledge: object | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        # Authored methodology knowledge (technique cards). Optional so every
        # existing constructor call keeps its exact behavior; when absent no
        # technique-derived candidate is ever generated.
        self.technique_knowledge = technique_knowledge

    def create_specialist_candidate(
        self, engagement_id: str, *, investigation_id: str,
        endpoint: str, proposal: str, evidence_id: str, product_id: str,
    ) -> dict[str, object]:
        """Persist an advisory claim without inventing a testable context."""
        investigation = self.store.get_feature_investigation(investigation_id)
        if investigation is None or investigation["engagement_id"] != engagement_id:
            raise ValueError("Investigation does not belong to the Engagement")
        feature = self.store.get_feature(str(investigation["feature_id"]))
        if feature is None or str(feature.get("evidence_id")) != evidence_id:
            raise ValueError("Specialist Evidence is stale or unrelated to the Feature")
        if not endpoint.strip() or not proposal.strip() or not product_id.strip():
            raise ValueError("Specialist candidate requires endpoint, proposal and provenance")
        product = self.store.get_specialist_work_product(product_id)
        payload = product.get("payload") if product else None
        proposals = payload.get("hypothesis_proposals", []) if isinstance(payload, dict) else []
        if (
            product is None
            or product["engagement_id"] != engagement_id
            or product["feature_id"] != investigation["feature_id"]
            or product["state"] != "CONSUMED"
            or not any(
                isinstance(item, dict) and item.get("endpoint") == endpoint
                and item.get("proposal") == proposal for item in proposals
            )
        ):
            raise ValueError("Specialist candidate does not match a consumed work product")
        hypothesis = self.store.create_hypothesis(
            engagement_id,
            investigation_id=investigation_id,
            title=f"Specialist follow-up: {endpoint}",
            claim=f"Specialist-proposed authorization comparison: {proposal}",
            mode=HypothesisGenerationMode.LOGIC.value,
            confidence="LOW",
            evidence_ids=[evidence_id],
            rationale=f"Advisory specialist product {product_id}; test context is not established.",
            claim_scope={
                "schema_version": 1,
                "vulnerability_class": "BROKEN_ACCESS_CONTROL",
                "dimensions": {"feature": str(feature["name"]), "endpoint": endpoint},
                "required_dimensions": ["feature", "endpoint", "operation", "owner_context", "principal_context"],
                "coverage": {"endpoints": []},
                "conclusion_conditions": {},
                "unresolved_cases": [
                    "operation class",
                    "authorized owner context",
                    "authorized alternate principal context",
                    "observed endpoint method",
                ],
                "source": "specialist-follow-up",
            },
            initial_lifecycle=HypothesisLifecycle.NEEDS_CONTEXT.value,
        )
        # Specialist candidates are real persisted hypotheses, even though they
        # remain NEEDS_CONTEXT and cannot be planned or executed yet. Keep the
        # same quality/priority trace as every other generated hypothesis.
        self._record_quality(
            hypothesis,
            confidence=str(hypothesis["confidence"]),
            mode=str(hypothesis["mode"]),
        )
        return hypothesis

    def resolve_missing_context(
        self,
        hypothesis_id: str,
        *,
        claim: str,
        claim_scope: dict[str, object],
        evidence_ids: list[str],
        rationale: str,
    ) -> dict[str, object]:
        """Make a preserved candidate testable only with a precise new scope."""
        from research_core.claim_integrity import validate_claim_scope

        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        if hypothesis["lifecycle"] != HypothesisLifecycle.NEEDS_CONTEXT.value:
            raise ValueError("Only a NEEDS_CONTEXT hypothesis can be resolved")
        if not claim.strip() or not rationale.strip() or not evidence_ids:
            raise ValueError("Context resolution requires a claim, Evidence and rationale")
        validation = validate_claim_scope(claim_scope)
        if not validation["precise"]:
            raise ValueError(
                "Context resolution requires a precise claim scope: "
                + "; ".join(validation["reasons"])
            )
        current_evidence = set(
            json.loads(str(hypothesis.get("evidence_ids_json") or "[]"))
        )
        if not set(evidence_ids).issubset(current_evidence):
            raise ValueError(
                "Context resolution cannot introduce unrelated Evidence; "
                "record the observation before resolving the claim"
            )
        resolved = self.store.update_hypothesis(
            hypothesis_id,
            lifecycle=HypothesisLifecycle.READY_FOR_TESTING.value,
            claim=claim,
            claim_scope=claim_scope,
            rationale=rationale,
        )
        self._record_quality(
            resolved, confidence=str(resolved["confidence"]),
            mode=str(resolved["mode"]),
        )
        return resolved

    def _claim_scope_for_feature(
        self,
        feature: dict[str, object],
        evidence: dict[str, object],
        *,
        vulnerability_class: str = "BROKEN_ACCESS_CONTROL",
    ) -> dict[str, object]:
        endpoints = [
            endpoint
            for endpoint in evidence.get("endpoints", [])
            if isinstance(endpoint, dict) and endpoint.get("path_template")
        ]
        methods_endpoint = next(
            (endpoint for endpoint in endpoints if endpoint.get("methods")), None
        )
        if methods_endpoint is None:
            return {
                "schema_version": 1,
                "vulnerability_class": vulnerability_class,
                "dimensions": {"feature": feature["name"]},
                "required_dimensions": ["feature", "endpoint"],
                "coverage": {"endpoints": []},
                "compound": True,
                "conclusion_conditions": {},
                "source": "generated-feature-scope",
            }
        methods = methods_endpoint.get("methods", [])
        method = str(methods[0]).upper() if methods else "GET"
        scope = access_control_claim_scope(
            feature_name=str(feature["name"]),
            path_template=str(methods_endpoint["path_template"]),
            method=method,
            vulnerability_class=vulnerability_class,
            source="generated-feature-scope",
        )
        scope["coverage"]["endpoints"] = [
            {
                "path_template": str(endpoint["path_template"]),
                "methods": [
                    str(value).upper() for value in endpoint.get("methods", [])
                ],
            }
            for endpoint in endpoints
        ]
        scope["compound"] = len(endpoints) > 1 or any(
            len(endpoint.get("methods", [])) > 1 for endpoint in endpoints
        )
        if scope["compound"]:
            scope["source"] = "generated-compound-feature-scope"
        return scope

    def _feature_origin(self, feature: dict[str, object]) -> str:
        """The origin recorded for a feature's application asset, or empty."""
        application = self.store.get_application(
            str(feature.get("application_id") or "")
        )
        if application is None:
            return ""
        asset = self.store.get_asset(str(application.get("asset_id") or ""))
        if asset is None:
            return ""
        return str(asset.get("origin") or "")

    def _find_cross_api_companion(
        self, engagement_id: str, path: str
    ) -> str:
        """Another discovered interface for the same resource tail.

        Matches on the final two path segments (for example
        ``/api/orders/9`` and ``/v2/orders/9``). Only observed feature
        endpoints are candidates; one is never invented.
        """
        import json as _json

        if not engagement_id or not path:
            return ""

        def signature(value: str) -> str:
            parts = [part for part in value.strip("/").split("/") if part]
            if not parts:
                return ""
            return "/".join(parts[-2:]) if len(parts) >= 2 else parts[-1]

        wanted = signature(path)
        if not wanted:
            return ""
        found: list[str] = []
        for feature in self.store.list_features(engagement_id):
            evidence_id = str(feature.get("evidence_id") or "").strip()
            if not evidence_id:
                continue
            try:
                payload = _json.loads(
                    self.evidence_store.read_verified(
                        evidence_id,
                        accessor="live-class-companion",
                        purpose="cross-interface-companion-discovery",
                    )
                )
            except Exception:
                continue
            endpoints = payload.get("endpoints", []) if isinstance(payload, dict) else []
            for endpoint in endpoints:
                if not isinstance(endpoint, dict):
                    continue
                candidate = str(endpoint.get("path_template") or "").strip()
                if (
                    not candidate
                    or candidate == path
                    or not candidate.startswith("/")
                    or candidate.startswith("//")
                ):
                    continue
                if signature(candidate) == wanted:
                    found.append(candidate)
        if not found:
            return ""
        return next(
            (item for item in sorted(found) if "safe" not in item.lower()),
            sorted(found)[0],
        )

    def _find_login_companion(
        self, engagement_id: str, *, exclude_path: str = ""
    ) -> str:
        """A discovered login-shaped endpoint in the same Engagement.

        Companion paths are only ever chosen from paths live recon already
        recorded for this Engagement; an unobserved path is never invented.
        """
        import json as _json

        if not engagement_id:
            return ""
        cache = getattr(self, "_login_companion_cache", None)
        if cache is None:
            cache = {}
            self._login_companion_cache = cache
        if engagement_id in cache:
            return cache[engagement_id]
        found: list[str] = []
        for feature in self.store.list_features(engagement_id):
            evidence_id = str(feature.get("evidence_id") or "").strip()
            if not evidence_id:
                continue
            try:
                payload = _json.loads(
                    self.evidence_store.read_verified(
                        evidence_id,
                        accessor="live-class-companion",
                        purpose="companion-endpoint-discovery",
                    )
                )
            except Exception:
                continue
            endpoints = payload.get("endpoints", []) if isinstance(payload, dict) else []
            for endpoint in endpoints:
                if not isinstance(endpoint, dict):
                    continue
                candidate = str(endpoint.get("path_template") or "").strip()
                if (
                    not candidate
                    or candidate == exclude_path
                    or not candidate.startswith("/")
                    or candidate.startswith("//")
                ):
                    continue
                lowered = candidate.lower()
                if _LIVE_LOGIN_PATH.search(lowered):
                    found.append(candidate)
        if not found:
            cache[engagement_id] = ""
            return ""
        record = next(
            (path for path in sorted(found) if "safe" not in path.lower()),
            sorted(found)[0],
        )
        cache[engagement_id] = record
        return record

    def _endpoint_specific_candidates(
        self,
        feature: dict[str, object],
        evidence: dict[str, object],
        investigation: dict[str, object],
        *,
        live: bool = False,
    ) -> list[dict[str, object]]:
        model = json.loads(str(investigation.get("feature_model_json") or "{}"))
        roles = [
            str(role)
            for role in (
                model.get("roles", [])
                if isinstance(model, dict)
                else []
            )
        ]
        owner = roles[0] if roles else "account-a"
        principal = roles[1] if len(roles) > 1 else "account-b"
        is_document = _is_html_document(evidence)
        is_json = _is_json_response(evidence)
        allow_cache_poisoning = is_loopback_origin(self._feature_origin(feature))
        candidates: list[dict[str, object]] = []
        for endpoint in evidence.get("endpoints", []):
            if not isinstance(endpoint, dict):
                continue
            path = str(endpoint.get("path_template") or "").strip()
            methods = [
                str(method).upper()
                for method in endpoint.get("methods", [])
                if str(method).strip()
            ]
            function_class = str(endpoint.get("function_class") or "").upper()
            class_key = str(endpoint.get("class_key") or "").strip()
            if path and function_class == "CLASS_FIXTURE" and class_key:
                scope = synthetic_class_claim_scope(
                    feature_name=str(feature["name"]),
                    class_key=class_key,
                    actor=owner,
                    principal_context=principal,
                    method="GET",
                    source="generated-class-fixture-scope",
                )
                candidates.append(
                    {
                        "mode": HypothesisGenerationMode.EVIDENCE,
                        "title": f"Synthetic class boundary: {class_key}",
                        "claim": (
                            f"GET {path} must enforce the approved control for the "
                            f"synthetic {class_key} fixture."
                        ),
                        "confidence": "MEDIUM",
                        "rationale": (
                            "Class-specific candidate derived from the safe local "
                            "synthetic class fixture."
                        ),
                        "claim_scope": scope,
                    }
                )
                continue
            if path and function_class == "GRAPHQL" and "POST" in methods:
                candidates.append(
                    {
                        "mode": HypothesisGenerationMode.EVIDENCE,
                        "title": f"GraphQL object authorization: {path}",
                        "claim": (
                            f"POST {path} must enforce GraphQL object authorization "
                            f"between {owner} and {principal}."
                        ),
                        "confidence": "MEDIUM",
                        "rationale": (
                            "GraphQL-specific candidate derived from the observed "
                            "schema/profile feature."
                        ),
                        "claim_scope": graphql_claim_scope(
                            feature_name=str(feature["name"]),
                            mechanism="object",
                            root_field="account",
                            nested_path="profile.email",
                            object_owner=owner,
                            actor=owner,
                            principal_context=principal,
                            owner_tenant="tenant-a",
                            principal_tenant="tenant-b",
                            subclass_ids=["AZ-01"],
                            source="generated-graphql-scope",
                        ),
                    }
                )
                continue
            if path and function_class == "REST_API":
                if "GET" in methods and "{" in path:
                    candidates.append(
                        {
                            "mode": HypothesisGenerationMode.EVIDENCE,
                            "title": f"REST object authorization: {path}",
                            "claim": (
                                f"GET {path} must enforce REST object authorization "
                                f"between {owner} and {principal}."
                            ),
                            "confidence": "MEDIUM",
                            "rationale": (
                                "REST-specific candidate derived from the observed "
                                "endpoint model."
                            ),
                            "claim_scope": rest_api_claim_scope(
                                feature_name=str(feature["name"]),
                                path_template=path,
                                method="GET",
                                mechanism="BOLA",
                                object_owner=owner,
                                actor=owner,
                                principal_context=principal,
                                owner_tenant="tenant-a",
                                principal_tenant="tenant-b",
                                resource_id=owner,
                                subclass_ids=["AZ-01"],
                                source="generated-rest-scope",
                            ),
                        }
                    )
                continue
            # FILE_HANDLING is intentionally included: SRF-03 targets file/download
            # endpoints, and the document-only rules remain gated by is_document.
            if (
                live
                and path
                and "GET" in methods
                and function_class
                not in {
                    "REST_API",
                    "GRAPHQL",
                    "CLASS_FIXTURE",
                    "BUSINESS_LOGIC",
                }
            ):
                for (
                    subclass_id,
                    vulnerability_class,
                    source,
                    title_prefix,
                    claim_sentence,
                ) in _live_class_rules(
                    path,
                    is_document,
                    allow_cache_poisoning=allow_cache_poisoning,
                    allow_object_authorization=is_json,
                ):
                    scope = live_class_claim_scope(
                        feature_name=str(feature["name"]),
                        path_template=path,
                        method="GET",
                        subclass_id=subclass_id,
                        vulnerability_class=vulnerability_class,
                        source=source,
                        marker=LIVE_CLASS_MARKERS.get(subclass_id, ""),
                        control_path=(
                            _live_auth_control_path(path)
                            if subclass_id == "AUTH-01"
                            else ""
                        ),
                    )
                    candidates.append(
                        {
                            "mode": HypothesisGenerationMode.EVIDENCE,
                            "title": f"{title_prefix}: {path}",
                            "claim": (
                                f"GET {path} in {feature['name']} "
                                f"{claim_sentence}"
                            ),
                            "confidence": "LOW",
                            "rationale": (
                                "Live endpoint observed; the claim is decided by the "
                                f"registered {subclass_id} verifier from the response."
                            ),
                            "claim_scope": scope,
                        }
                    )
                if (
                    is_json
                    and _LIVE_OBJECT_PATH.search(
                        unquote(str(path)).lower().split("?", 1)[0]
                    )
                ):
                    api_companion = self._find_cross_api_companion(
                        str(feature.get("engagement_id") or ""), path
                    )
                    if api_companion:
                        scope = live_class_claim_scope(
                            feature_name=str(feature["name"]),
                            path_template=path,
                            method="GET",
                            subclass_id="AZ-07",
                            vulnerability_class="BROKEN_ACCESS_CONTROL",
                            source="generated-live-cross-api",
                            companion_path=api_companion,
                            companion_method="GET",
                        )
                        candidates.append(
                            {
                                "mode": HypothesisGenerationMode.EVIDENCE,
                                "title": f"Cross-interface authorization: {path}",
                                "claim": (
                                    f"GET {path} in {feature['name']} must enforce "
                                    "the same object authorization through every "
                                    "discovered interface."
                                ),
                                "confidence": "LOW",
                                "rationale": (
                                    "Live endpoint observed with a second discovered "
                                    "interface for the same resource; the registered "
                                    "AZ-07 verifier decides the claim."
                                ),
                                "claim_scope": scope,
                            }
                        )
                write_lower = unquote(str(path)).lower().split("?", 1)[0]
                if (
                    function_class not in {"GRAPHQL", "CLASS_FIXTURE", "BUSINESS_LOGIC"}
                    and _is_json_response(evidence)
                    and _LIVE_WRITE_PATH.search(write_lower)
                ) or _LIVE_RECOVERY_PATH.search(
                    write_lower
                ) or _LIVE_LOGIN_PATH.search(
                    write_lower
                ) or _LIVE_UPLOAD_PATH.search(
                    write_lower
                ) or _LIVE_PARSER_PATH.search(
                    write_lower
                ) or _LIVE_DESERIALIZE_PATH.search(
                    write_lower
                ) or _LIVE_REGISTER_PATH.search(
                    write_lower
                ) or _LIVE_STATE_CHANGE_PATH.search(
                    write_lower
                ) or _LIVE_STORED_PATH.search(
                    write_lower
                ) or _LIVE_IDENTITY_CHANGE_PATH.search(
                    write_lower
                ):
                    # Approval-bound state-changing candidates. Recon observes GET
                    # responses only, so the candidate is gated on the endpoint's
                    # write-shaped path, not on an observed POST: the probes are
                    # inert without an approved, fingerprint-bound researcher
                    # approval, and the scope records STATE_CHANGING so nothing
                    # is mistaken for a read-only claim.
                    for (
                        subclass_id,
                        vulnerability_class,
                        source,
                        title_prefix,
                        claim_sentence,
                    ) in _state_changing_class_rules(write_lower, _is_json_response(evidence)):
                        companion_path = ""
                        companion_method = ""
                        if subclass_id == "INJ-02":
                            companion_path = path
                            companion_method = "GET"
                        elif subclass_id == "AUTH-02":
                            companion_path = self._find_login_companion(
                                str(feature.get("engagement_id") or ""),
                                exclude_path=path,
                            )
                            if not companion_path:
                                continue
                            companion_method = "POST"
                        scope = live_class_claim_scope(
                            feature_name=str(feature["name"]),
                            path_template=path,
                            method="POST",
                            subclass_id=subclass_id,
                            vulnerability_class=vulnerability_class,
                            source=source,
                            marker=LIVE_CLASS_MARKERS.get(subclass_id, ""),
                            operation="STATE_CHANGING",
                            companion_path=companion_path,
                            companion_method=companion_method,
                        )
                        candidates.append(
                            {
                                "mode": HypothesisGenerationMode.EVIDENCE,
                                "title": f"{title_prefix}: {path}",
                                "claim": (
                                    f"POST {path} in {feature['name']} "
                                    f"{claim_sentence}"
                                ),
                                "confidence": "LOW",
                                "rationale": (
                                    "Live endpoint observed; the claim is decided by "
                                    f"the registered {subclass_id} verifier from the "
                                    "approval-bound recorded exchanges."
                                ),
                                "claim_scope": scope,
                            }
                        )
                continue
            methods = [
                method for method in methods if method in {"GET", "HEAD"}
            ]
            if not path or not methods:
                continue
            if function_class == "BUSINESS_LOGIC":
                vulnerability_class = "BUSINESS_LOGIC"
            elif function_class == "FILE_HANDLING":
                vulnerability_class = "FILE_HANDLING"
            else:
                vulnerability_class = "BROKEN_ACCESS_CONTROL"
            resource_id = "1" if "{" in path else None
            for method in methods:
                kwargs = {
                    "feature_name": str(feature["name"]),
                    "path_template": path,
                    "method": method,
                    "owner_context": owner,
                    "principal_context": principal,
                    "resource_id": resource_id,
                    "source": "generated-endpoint-scope",
                }
                if vulnerability_class == "BUSINESS_LOGIC":
                    kwargs["workflow_name"] = str(feature["name"])
                    kwargs["transition_name"] = f"{method} workflow transition"
                    claim = (
                        f"{method} {path} in {feature['name']} must reject invalid "
                        f"workflow transitions and cross-context state changes "
                        f"between {owner} and {principal}."
                    )
                    title = f"Business workflow transition boundary: {path}"
                elif vulnerability_class == "FILE_HANDLING":
                    kwargs["file_resource"] = path
                    kwargs["processing_stage"] = "retrieval"
                    claim = (
                        f"{method} {path} in {feature['name']} must keep stored file "
                        f"objects scoped to {owner} and block cross-user retrieval by "
                        f"{principal}."
                    )
                    title = f"File ownership boundary: {path}"
                else:
                    claim = (
                        f"{method} {path} in {feature['name']} must enforce the "
                        f"object authorization boundary between {owner} and "
                        f"{principal}."
                    )
                    title = f"Endpoint authorization boundary: {path}"
                candidates.append(
                    {
                        "mode": HypothesisGenerationMode.EVIDENCE,
                        "title": title,
                        "claim": claim,
                        "confidence": "MEDIUM",
                        "rationale": (
                            "Endpoint-specific candidate derived from observed Feature "
                            f"Model endpoint and class {function_class or 'generic'}; "
                            "missing context prevents conclusive status."
                        ),
                        "claim_scope": build_claim_scope(
                            vulnerability_class, **kwargs
                        ),
                    }
                )
        return candidates

    def generate_for_investigation(
        self,
        engagement_id: str,
        investigation_id: str,
    ) -> list[dict[str, object]]:
        investigation = self.store.get_feature_investigation(investigation_id)
        if investigation is None or investigation["engagement_id"] != engagement_id:
            raise ValueError("Investigation does not belong to the Engagement")
        feature = self.store.get_feature(str(investigation["feature_id"]))
        if feature is None:
            raise RuntimeError("Investigation has no feature")
        evidence_ids = [str(feature["evidence_id"])]
        feature_name = str(feature["name"])
        try:
            feature_payload = json.loads(
                self.evidence_store.read_verified(str(feature["evidence_id"]))
            )
        except (KeyError, ValueError, json.JSONDecodeError):
            feature_payload = {}
        claim_scope = self._claim_scope_for_feature(feature, feature_payload)
        candidates = [
            (
                HypothesisGenerationMode.LOGIC,
                f"Authorization boundary on {feature_name}",
                f"The {feature_name} feature enforces object-level authorization for every account/tenant role.",
                "HIGH",
                "Logic-driven challenge of the feature's stated ownership assumptions.",
            ),
            (
                HypothesisGenerationMode.EVIDENCE,
                f"Observed access-control behavior in {feature_name}",
                f"Observed {feature_name} fixtures support a testable cross-context access-control hypothesis.",
                "MEDIUM",
                "Evidence-driven candidate derived from Recon feature discovery.",
            ),
            (
                HypothesisGenerationMode.PATTERN,
                f"Known access-control pattern in {feature_name}",
                f"The {feature_name} workflow may reflect a known broken-access-control pattern that requires authorized validation.",
                "MEDIUM",
                "Pattern-driven coverage candidate; not a vulnerability claim.",
            ),
            (
                HypothesisGenerationMode.RELATIONSHIP,
                f"Cross-feature relationship in {feature_name}",
                f"Identities or resources shared between {feature_name} and related features may permit cross-feature access.",
                "LOW",
                "Relationship-driven candidate requiring a concrete linked resource.",
            ),
        ]
        class_candidates = self._vulnerability_class_candidates(
            feature_name, feature
        )
        candidates.extend(class_candidates)
        existing = {
            str(item["claim"])
            for item in self.store.list_hypotheses(engagement_id)
        }
        from research_core.execution import engagement_has_live_assets

        live_assets = engagement_has_live_assets(self.store, engagement_id)
        created: list[dict[str, object]] = []
        for mode, title, claim, confidence, rationale in candidates:
            if claim in existing:
                continue
            hypothesis = self.store.create_hypothesis(
                engagement_id,
                investigation_id=investigation_id,
                title=title,
                claim=claim,
                mode=mode.value,
                confidence=confidence,
                evidence_ids=evidence_ids,
                rationale=rationale,
                claim_scope=claim_scope,
            )
            self._record_quality(
                hypothesis, confidence=confidence, mode=mode.value
            )
            created.append(hypothesis)
            existing.add(claim)
        for candidate in self._endpoint_specific_candidates(
            feature,
            feature_payload,
            investigation,
            live=live_assets,
        ):
            claim = str(candidate["claim"])
            if claim in existing:
                continue
            hypothesis = self.store.create_hypothesis(
                engagement_id,
                investigation_id=investigation_id,
                title=str(candidate["title"]),
                claim=claim,
                mode=str(candidate["mode"].value),
                confidence=str(candidate["confidence"]),
                evidence_ids=evidence_ids,
                rationale=str(candidate["rationale"]),
                claim_scope=candidate["claim_scope"],
            )
            self._record_quality(
                hypothesis,
                confidence=str(candidate["confidence"]),
                mode=str(candidate["mode"].value),
            )
            created.append(hypothesis)
            existing.add(claim)
        api_candidates: list[dict[str, object]] = []
        from research_core.api_intelligence import (
            api_hypothesis_candidates,
            browser_research_candidates,
        )
        from research_core.protocol_intelligence import (
            protocol_hypothesis_candidates,
        )

        api_candidates.extend(
            api_hypothesis_candidates(
                feature_payload if isinstance(feature_payload, dict) else {},
                feature_name=feature_name,
            )
        )
        api_candidates.extend(
            protocol_hypothesis_candidates(
                feature_payload if isinstance(feature_payload, dict) else {},
                feature_name=feature_name,
            )
        )
        browser_model = (
            feature_payload.get("browser_research")
            if isinstance(feature_payload, dict)
            else None
        )
        if isinstance(browser_model, dict):
            api_candidates.extend(
                browser_research_candidates(
                    browser_model, feature_name=feature_name
                )
            )
        for candidate in api_candidates:
            claim = str(candidate["claim"])
            if claim in existing:
                continue
            hypothesis = self.store.create_hypothesis(
                engagement_id,
                investigation_id=investigation_id,
                title=str(candidate["title"]),
                claim=claim,
                mode=str(candidate["mode"]),
                confidence=str(candidate["confidence"]),
                evidence_ids=evidence_ids,
                rationale=str(candidate["rationale"]),
                claim_scope=candidate["claim_scope"],
                initial_lifecycle=str(
                    candidate.get("initial_lifecycle") or "NEEDS_CONTEXT"
                ),
            )
            self._record_quality(
                hypothesis,
                confidence=str(candidate["confidence"]),
                mode=str(candidate["mode"]),
            )
            self._link_api_lead(
                engagement_id,
                evidence_ids,
                hypothesis,
                lead_category=str(candidate.get("lead_category") or ""),
            )
            created.append(hypothesis)
            existing.add(claim)
        if self.technique_knowledge is not None:
            try:
                created.extend(
                    self._technique_candidates(
                        engagement_id,
                        investigation_id,
                        feature,
                        feature_payload,
                        evidence_ids,
                        existing,
                    )
                )
            except Exception as exc:
                # Technique learning is advisory. A failure here must never
                # discard the hypotheses the core pipeline already produced.
                self.store.publish_event(
                    engagement_id,
                    event_type="TECHNIQUE_DISCOVERY_FAILED",
                    aggregate_type="feature",
                    aggregate_id=str(feature["feature_id"]),
                    payload={"error_class": type(exc).__name__},
                )
        return created

    def _link_api_lead(
        self,
        engagement_id: str,
        evidence_ids: list[str],
        hypothesis: dict[str, object],
        *,
        lead_category: str,
    ) -> None:
        """Link an API/browser discovery Lead to the hypothesis it produced.

        This is a best-effort linkage: a Lead that is already confirmed or
        reportable keeps its lifecycle, and an expected lifecycle refusal must
        not discard a hypothesis that was already persisted.
        """
        if not lead_category:
            return
        from research_core.lead_intelligence import LeadLifecycleService

        service = LeadLifecycleService(self.store, self.evidence_store)
        wanted_evidence = set(evidence_ids)
        for lead in self.store.list_leads(engagement_id):
            if str(lead.get("category") or "") != lead_category:
                continue
            try:
                lead_evidence = set(
                    json.loads(str(lead.get("evidence_ids_json") or "[]"))
                )
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if not (lead_evidence & wanted_evidence):
                continue
            if str(lead.get("lead_lifecycle") or "") in {
                "CONFIRMED_VULNERABILITY",
                "REPORTABLE_FINDING",
            }:
                continue
            try:
                if str(lead.get("lead_lifecycle") or "") == "OBSERVATION":
                    service.verify(
                        str(lead["lead_id"]),
                        rationale=(
                            "Evidence ownership and integrity verified while "
                            "linking the API/browser intelligence hypothesis."
                        ),
                        idempotency_key=f"api-intel-verify:{lead['lead_id']}",
                    )
                service.link_hypothesis(
                    str(lead["lead_id"]),
                    str(hypothesis["hypothesis_id"]),
                    rationale=(
                        "API/browser intelligence candidate generated from the "
                        "Lead's Evidence."
                    ),
                    linkage="SUPPORTING",
                    idempotency_key=(
                        f"api-intel:{lead['lead_id']}:{hypothesis['hypothesis_id']}"
                    ),
                )
            except ValueError:
                # A lifecycle transition refusal is recorded by the service's
                # own event; the hypothesis remains valid.
                continue
            break

    def _technique_candidates(
        self,
        engagement_id: str,
        investigation_id: str,
        feature: dict[str, object],
        feature_payload: dict[str, object],
        evidence_ids: list[str],
        existing: set[str],
    ) -> list[dict[str, object]]:
        """Append techniques learned from playbooks that the feature suggests.

        Returns the newly persisted hypotheses. Every candidate stays advisory:
        its mode is ``PATTERN``, its lifecycle comes from the candidate module
        (``READY_FOR_TESTING`` only with a precise fixture scope, otherwise
        ``NEEDS_CONTEXT``), and no execution authority is implied.
        """
        from research_core.technique_discovery import (
            discover_techniques,
            observe_feature,
        )
        from research_core.technique_hypotheses import technique_candidates

        application = self.store.get_application(
            str(feature["application_id"])
        )
        endpoint_facts = (
            feature_payload.get("endpoints", [])
            if isinstance(feature_payload, dict)
            else []
        )
        if not isinstance(endpoint_facts, (list, tuple)):
            endpoint_facts = []
        observed = observe_feature(
            feature_name=str(feature["name"]),
            endpoint_facts=list(endpoint_facts),
            application_technology=(
                str(application.get("technology") or "") if application else ""
            ),
        )
        cards = self.technique_knowledge.cards()
        discovery = discover_techniques(
            observed=observed,
            cards=cards,
            capabilities=TECHNIQUE_CAPABILITIES,
            max_candidates=25,
        )
        candidates = technique_candidates(
            feature_name=str(feature["name"]),
            observed=observed,
            discovery=discovery,
            class_readiness=self._class_readiness(),
            existing_class_ids=self._covered_classes(
                engagement_id, investigation_id
            ),
            max_candidates=3,
            # Pass the observed endpoints so a trusted technique can build a
            # precise surface scope. Without them every candidate stays
            # NEEDS_CONTEXT and the scope builders would never be reached.
            endpoint_facts=list(endpoint_facts),
        )
        created: list[dict[str, object]] = []
        covered_class_ids: set[str] = set()
        for candidate in candidates:
            payload = candidate.as_candidate()
            claim = str(payload["claim"])
            if claim in existing:
                continue
            subclass_ids = payload.get("subclass_ids") or []
            if not subclass_ids:
                # Defensive: without a subclass the candidate cannot be
                # attributed, and indexing here would raise *after* persistence.
                continue
            try:
                hypothesis = self.store.create_hypothesis(
                    engagement_id,
                    investigation_id=investigation_id,
                    title=str(payload["title"]),
                    claim=claim,
                    mode="PATTERN",
                    confidence=str(payload["confidence"]),
                    evidence_ids=evidence_ids,
                    rationale=str(payload["rationale"]),
                    claim_scope=payload["claim_scope"],
                    initial_lifecycle=str(payload["lifecycle"]),
                    technique_id=(payload.get("technique_ids") or [""])[0],
                    playbook_id=(payload.get("playbook_ids") or [""])[0],
                )
                self._record_quality(
                    hypothesis,
                    confidence=str(payload["confidence"]),
                    mode="PATTERN",
                )
            except Exception as exc:
                # Stop instead of continuing: a failure here may leave a
                # persisted hypothesis without its quality record. Report what
                # was actually created so the caller never under-reports.
                self.store.publish_event(
                    engagement_id,
                    event_type="TECHNIQUE_DISCOVERY_FAILED",
                    aggregate_type="feature",
                    aggregate_id=str(feature["feature_id"]),
                    payload={
                        "error_class": type(exc).__name__,
                        "persisted_before_failure": len(created),
                    },
                )
                break
            created.append(hypothesis)
            existing.add(claim)
            covered_class_ids.add(str(subclass_ids[0]))
        if created:
            self.store.publish_event(
                engagement_id,
                event_type="TECHNIQUE_CANDIDATES_GENERATED",
                aggregate_type="feature",
                aggregate_id=str(feature["feature_id"]),
                payload={
                    "count": len(created),
                    "class_ids": sorted(covered_class_ids),
                    "advisory_only": True,
                    "execution_authorized": False,
                },
            )
        return created

    def _class_readiness(self) -> object:
        """The readiness registry used to gate technique candidates.

        Runtime support is declared statically by
        :mod:`research_core.class_readiness`, so a bare registry is sufficient
        and avoids re-reading the taxonomy on every generation call.
        """
        from research_core.class_readiness import ClassReadinessRegistry

        return ClassReadinessRegistry()

    def _covered_classes(
        self, engagement_id: str, investigation_id: str
    ) -> tuple[str, ...]:
        """Subclasses already represented on this investigation.

        Reads every hypothesis attached to the investigation — pre-existing
        rows plus the ones just created in this call — and unions their
        ``dimensions.subclass_ids`` with the representative subclass of their
        scope's vulnerability class.
        """
        covered: set[str] = set()
        for hypothesis in self.store.list_hypotheses(engagement_id):
            if str(hypothesis.get("investigation_id")) != str(investigation_id):
                continue
            try:
                scope = json.loads(
                    str(hypothesis.get("claim_scope_json") or "{}")
                )
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
            if not isinstance(scope, dict):
                continue
            dimensions = scope.get("dimensions")
            if isinstance(dimensions, dict):
                raw_subclasses = dimensions.get("subclass_ids")
                if isinstance(raw_subclasses, (list, tuple)):
                    for subclass_id in raw_subclasses:
                        cleaned = str(subclass_id).strip()
                        if cleaned:
                            covered.add(cleaned)
            mapped = VULNERABILITY_CLASS_TO_SUBCLASS.get(
                str(scope.get("vulnerability_class") or "")
            )
            if mapped:
                covered.add(mapped)
        # Technique-derived NEEDS_CONTEXT hypotheses carry no claim scope, so
        # their class would otherwise look uncovered forever. The generation
        # event records the classes actually proposed for THIS feature, which
        # keeps the cap from re-selecting the same classes on every pass and
        # starving later ones.
        investigation = self.store.get_feature_investigation(investigation_id)
        feature_id = (
            str(investigation["feature_id"])
            if isinstance(investigation, dict) and investigation.get("feature_id")
            else ""
        )
        if feature_id:
            for event in self.store.list_system_events(
                engagement_id, event_type="TECHNIQUE_CANDIDATES_GENERATED"
            ):
                if str(event.get("aggregate_id") or "") != feature_id:
                    continue
                payload = event.get("payload_json")
                if isinstance(payload, str):
                    try:
                        payload = json.loads(payload)
                    except (TypeError, ValueError, json.JSONDecodeError):
                        continue
                if not isinstance(payload, dict):
                    continue
                for class_id in payload.get("class_ids") or ():
                    cleaned = str(class_id).strip()
                    if cleaned:
                        covered.add(cleaned)
        return tuple(sorted(covered))


    def _vulnerability_class_candidates(
        self, feature_name: str, feature: dict[str, object]
    ) -> list[tuple[object, str, str, str, str]]:
        try:
            evidence = json.loads(
                self.evidence_store.read_verified(
                    str(feature["evidence_id"]),
                    accessor="hypothesis-engine",
                    purpose="vulnerability-class-selection",
                )
            )
        except (KeyError, ValueError, json.JSONDecodeError):
            return []
        classes = {
            str(endpoint.get("function_class", ""))
            for endpoint in evidence.get("endpoints", [])
            if endpoint.get("function_class")
        }
        candidates: list[tuple[object, str, str, str, str]] = []
        mapping = {
            "FILE_HANDLING": (
                f"File handling authorization boundary in {feature_name}",
                "Uploaded and retrieved files are bound to the owning account and "
                "content type is validated before processing.",
            ),
            "ORGANIZATIONS": (
                f"Role and tenant administration boundary in {feature_name}",
                "Only authorized organization administrators can change membership "
                "or roles, and role changes cannot cross tenant boundaries.",
            ),
            "BUSINESS_LOGIC": (
                f"Business workflow state integrity in {feature_name}",
                "Order and cart transitions enforce the approved workflow and cannot "
                "be replayed or reordered to gain value.",
            ),
            "GRAPHQL": (
                f"GraphQL resolver authorization in {feature_name}",
                "Every resolver enforces the same object/tenant authorization as REST.",
            ),
            "SEARCH": (
                f"Search filter and cursor authorization in {feature_name}",
                "Search results and pagination cursors remain scoped to the caller's "
                "authorized records.",
            ),
            "REALTIME": (
                f"Realtime subscription authorization in {feature_name}",
                "WebSocket/SSE subscriptions are scoped to the authenticated account "
                "and tenant.",
            ),
            "DATA_EXPORT": (
                f"Export ownership and token handling in {feature_name}",
                "Export jobs and download tokens are scoped to the requesting tenant "
                "and are single-use.",
            ),
            "API_KEYS": (
                f"API key tenant boundary in {feature_name}",
                "A key can manage only its own tenant and revocation is immediate.",
            ),
            "BILLING": (
                f"Billing tenant isolation in {feature_name}",
                "Billing records are visible only within the authenticated tenant.",
            ),
            "ACCOUNT_MANAGEMENT": (
                f"Account record ownership in {feature_name}",
                "Account records and profile updates are bound to the owning identity.",
            ),
        }
        for function_class, (title, expected) in mapping.items():
            if function_class not in classes:
                continue
            claim = (
                f"Vulnerability-class candidate for {feature_name}: "
                f"{function_class.lower()} authorization may be bypassed. "
                f"Expected secure behavior: {expected}"
            )
            candidates.append(
                (
                    HypothesisGenerationMode.PATTERN,
                    title,
                    claim,
                    "MEDIUM",
                    "Vulnerability-class-driven candidate selected from the feature's "
                    "endpoint function classes; requires authorized validation.",
                )
            )
        return candidates

    def generate_composite_hypotheses(
        self,
        engagement_id: str,
    ) -> list[dict[str, object]]:
        investigations = self.store.list_feature_investigations(engagement_id)
        by_application: dict[str, list[dict[str, object]]] = {}
        for investigation in investigations:
            feature = self.store.get_feature(str(investigation["feature_id"]))
            if feature is None:
                continue
            by_application.setdefault(str(feature["application_id"]), []).append(feature)
        existing = {str(item["claim"]) for item in self.store.list_hypotheses(engagement_id)}
        created: list[dict[str, object]] = []
        for application_id, features in by_application.items():
            if len(created) >= _MAX_COMPOSITE_CANDIDATES:
                break
            for index, first in enumerate(features):
                if len(created) >= _MAX_COMPOSITE_CANDIDATES:
                    break
                for second in features[index + 1 :]:
                    if len(created) >= _MAX_COMPOSITE_CANDIDATES:
                        break
                    claim = (
                        f"Cross-feature access between {first['name']} and {second['name']} "
                        "may cross an identity or resource boundary."
                    )
                    if claim in existing:
                        continue
                    investigation = next(
                        item
                        for item in investigations
                        if item["feature_id"] == first["feature_id"]
                    )
                    # Composite candidates are preserved for review but are not
                    # testable until a precise scope is established. Marking them
                    # READY_FOR_TESTING would invite a plan that cannot be built.
                    created.append(
                        self.store.create_hypothesis(
                            engagement_id,
                            investigation_id=str(investigation["investigation_id"]),
                            title=f"Cross-feature relationship: {first['name']} / {second['name']}",
                            claim=claim,
                            mode=HypothesisGenerationMode.RELATIONSHIP.value,
                            confidence="LOW",
                            evidence_ids=[
                                str(first["evidence_id"]),
                                str(second["evidence_id"]),
                            ],
                            rationale=(
                                "Relationship-driven composite candidate from the "
                                "connected Application Map; the candidate set is "
                                "bounded for review."
                            ),
                            claim_scope={
                                "schema_version": 1,
                                "vulnerability_class": "BROKEN_ACCESS_CONTROL",
                                "dimensions": {
                                    "feature": f"{first['name']} / {second['name']}"
                                },
                                "required_dimensions": [
                                    "feature",
                                    "endpoint",
                                    "operation",
                                    "owner_context",
                                    "principal_context",
                                ],
                                "coverage": {"endpoints": []},
                                "conclusion_conditions": {},
                                "unresolved_cases": [
                                    "the concrete shared resource between the two features",
                                    "the endpoint that exposes it",
                                    "authorized owner and alternate principal contexts",
                                ],
                                "source": "composite-relationship-candidate",
                            },
                            initial_lifecycle=HypothesisLifecycle.NEEDS_CONTEXT.value,
                        )
                    )
                    existing.add(claim)
                    self._record_quality(
                        created[-1],
                        confidence="LOW",
                        mode=HypothesisGenerationMode.RELATIONSHIP.value,
                    )
        return created

    def _record_quality(
        self, hypothesis: dict[str, object], *, confidence: str, mode: str
    ) -> dict[str, object]:
        confidence_weight = {"HIGH": 0.8, "MEDIUM": 0.6, "LOW": 0.4}.get(
            confidence, 0.4
        )
        information_gain = {
            "LOGIC": 0.9,
            "EVIDENCE": 0.75,
            "PATTERN": 0.6,
            "RELATIONSHIP": 0.5,
        }.get(mode, 0.5)
        quality = round(confidence_weight * 0.6 + information_gain * 0.4, 4)
        return self.store.record_hypothesis_quality(
            str(hypothesis["hypothesis_id"]),
            engagement_id=str(hypothesis["engagement_id"]),
            quality_score=quality,
            priority_score=round(quality * information_gain, 4),
            information_gain=information_gain,
            expected_secure_behavior=(
                "The owning account/tenant is denied access to another context's "
                "resource unless explicitly authorized."
            ),
            preconditions=(
                "Authorized local mock accounts for at least two roles/tenants; "
                "baseline ownership request; policy-approved Engagement."
            ),
            dedup_group=f"{mode}:{hypothesis['feature_id']}",
        )

    def create_test_plan(
        self,
        engagement_id: str,
        hypothesis_id: str,
        *,
        playbook_guidance: list[dict[str, object]] | None = None,
    ) -> dict[str, object]:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
            raise ValueError("Hypothesis does not belong to the Engagement")
        if hypothesis["lifecycle"] == HypothesisLifecycle.NEEDS_CONTEXT.value:
            raise ValueError("Hypothesis needs context before creating a Test Plan")
        feature = self.store.get_feature(str(hypothesis["feature_id"]))
        if feature is None:
            raise ValueError("Hypothesis feature is missing")
        evidence_ids = json.loads(str(hypothesis["evidence_ids_json"]))
        if not evidence_ids:
            evidence_ids = [str(feature["evidence_id"])]
        endpoint_paths: list[str] = []
        for evidence_id in evidence_ids:
            try:
                raw = self.evidence_store.read_verified(
                    str(evidence_id),
                    accessor="hypothesis-engine",
                    purpose="test-plan-construction",
                )
                evidence = json.loads(raw)
            except (KeyError, ValueError, json.JSONDecodeError):
                continue
            for endpoint in evidence.get("endpoints", []):
                path = str(endpoint.get("path_template", ""))
                if path and path not in endpoint_paths:
                    endpoint_paths.append(path)
        scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        # A Test Plan is only meaningful for a scope that can actually be
        # concluded. Creating a plan for an imprecise scope produces a phantom
        # plan: no attempt can ever be classified against it, so it inflates
        # coverage while proving nothing. Fail here, at the single point every
        # caller passes through, rather than in each caller separately.
        from research_core.claim_integrity import validate_claim_scope

        scope_validation = validate_claim_scope(scope)
        if not scope_validation["precise"]:
            raise ValueError(
                "Test Plan requires a precise claim scope: "
                + "; ".join(scope_validation["reasons"])
            )
        dimensions = (
            scope.get("dimensions", {})
            if isinstance(scope.get("dimensions"), dict)
            else {}
        )
        stateful_scope = bool(dimensions.get("stateful"))
        scope_endpoints = [
            item
            for item in scope.get("coverage", {}).get("endpoints", [])
            if isinstance(item, dict) and item.get("path_template")
        ]
        if scope_endpoints:
            endpoint_paths = [
                str(item["path_template"]) for item in scope_endpoints
            ]
        if not endpoint_paths:
            endpoint_paths = ["/"]
        vulnerability_class = str(scope.get("vulnerability_class", "BROKEN_ACCESS_CONTROL"))
        if vulnerability_class == "BUSINESS_LOGIC":
            if stateful_scope:
                initial_state = str(dimensions.get("initial_state", "cart"))
                transition = str(
                    dimensions.get("transition_name", "workflow transition")
                )
                owner = str(dimensions.get("owner_context", "account-a"))
                principal = str(dimensions.get("principal_context", "account-b"))
                expected_baseline = str(
                    dimensions.get("expected_baseline_state", "transitioned")
                )
                expected_insecure = str(
                    dimensions.get("expected_insecure_state", expected_baseline)
                )
                invariant = str(
                    dimensions.get("security_invariant", "workflow invariant")
                )
                baseline = (
                    f"Establish the {initial_state} state for resource "
                    f"{dimensions.get('resource', 'workflow resource')} as {owner}, "
                    f"record actor/tenant/owner/state, then perform {transition} "
                    f"and record the resulting state and transition decision."
                )
                variations = [
                    f"Owner {owner} performs the valid {transition} transition.",
                    f"Alternate principal {principal} attempts the same transition "
                    "against the owner's resource.",
                    "Repeat with a stale expected version or duplicate submission key.",
                    f"Verify the invariant: {invariant}",
                ]
                success_criteria = (
                    f"The owner reaches {expected_baseline}; the alternate context "
                    f"reaches {expected_insecure} or changes the owner's state, "
                    "demonstrating the unauthorized workflow capability."
                )
                failure_criteria = (
                    f"The alternate transition is rejected or state remains owned by "
                    f"{owner}; baseline and alternate Evidence do not cover the same "
                    "workflow state; or the transition ordering is invalid."
                )
                evidence_requirements = (
                    "Actor/role/tenant, operation class, resource owner, state before, "
                    "proposed transition, state after, transition decision, expected "
                    "version or idempotency key, resulting ownership, and independent "
                    "verification. State-changing operations require approval."
                )
            else:
                baseline = (
                    "Exercise a valid baseline workflow transition as the owning "
                    "mock account and record state before and after the transition."
                )
                variations = [
                    f"Valid baseline transition for {path}" for path in endpoint_paths[:2]
                ] + [
                    "Repeat the transition with an alternate account/context.",
                    "Attempt an invalid ordering or replay of the same transition.",
                ]
                success_criteria = (
                    "An invalid or cross-context workflow transition is accepted with "
                    "claim-relevant state observations and baseline/alternate Evidence."
                )
                failure_criteria = (
                    "The invalid transition is rejected, state is unchanged, or baseline "
                    "and alternate Evidence do not cover the same workflow state."
                )
                evidence_requirements = (
                    "Baseline and alternate workflow requests, state before/after, "
                    "transition identity, owner context, and independent verification."
                )
        elif vulnerability_class == "AUTHENTICATION":
            mechanism = str(dimensions.get("auth_mechanism", "authentication"))
            actor = str(dimensions.get("account_identity", "account-a"))
            principal = str(dimensions.get("principal_context", "account-b"))
            baseline = (
                f"Establish the declared {mechanism} baseline for {actor}, "
                "recording authentication stage, factor state, session state, "
                "and any recovery-token observation."
            )
            variations = [
                f"Baseline authentication behavior for {actor}.",
                f"Alternate authentication context {principal}.",
                "Repeat with the relevant factor, token, expiry, reuse, logout, "
                "rotation, or revocation variation.",
                "Capture authenticated/anonymous state without exposing raw "
                "credentials, session identifiers, or reset tokens.",
            ]
            success_criteria = (
                "A reproducible authentication/session boundary difference is "
                "observed across the declared stages or contexts."
            )
            failure_criteria = (
                "The same authentication boundary is enforced, the token/session "
                "is rejected, or the Evidence does not establish the declared "
                "stage, factor, or session transition."
            )
            evidence_requirements = (
                f"{mechanism} stage, factor requirement/binding, account state, "
                "session validity/rotation/invalidation, token validity/reuse/expiry, "
                "MFA/recovery state, actor/tenant context, and independent "
                "verification. State-changing operations require approval."
            )
        elif vulnerability_class == "FILE_HANDLING":
            if stateful_scope:
                stage = str(dimensions.get("processing_stage", "retrieval"))
                owner = str(dimensions.get("owner_context", "account-a"))
                principal = str(dimensions.get("principal_context", "account-b"))
                invariant = str(
                    dimensions.get(
                        "security_invariant",
                        "file validation, ownership, tenant, and processing boundaries",
                    )
                )
                if stage == "upload":
                    baseline = (
                        "Upload an inert synthetic descriptor with consistent "
                        "extension, declared MIME, detected signature, and size; "
                        "record the validation decision and storage metadata."
                    )
                    variations = [
                        "Owner uploads a valid inert descriptor.",
                        "Alternate context uploads a descriptor with extension, MIME, "
                        "or signature mismatch.",
                        "Repeat with an unsafe filename, oversized descriptor, or "
                        "mismatched declared/actual size.",
                        f"Verify the invariant: {invariant}",
                    ]
                    success_criteria = (
                        "The mismatched descriptor is accepted and stored with "
                        "validation_bypassed=true; no raw content is executed."
                    )
                    failure_criteria = (
                        "The mismatched descriptor is rejected, validation_bypassed is "
                        "false, or required upload metadata is missing."
                    )
                    evidence_requirements = (
                        "Declared filename/MIME/size, detected signature/MIME, "
                        "validation reasons and decision, storage namespace, file "
                        "owner/tenant, and independent verification."
                    )
                elif stage == "processing":
                    baseline = (
                        f"Process the stored file as owner {owner} using the local "
                        "metadata-only processor and record the job/result state."
                    )
                    variations = [
                        "Owner runs metadata extraction or conversion simulation.",
                        f"Alternate principal {principal} attempts to process the "
                        "owner's stored file.",
                        "Inject a deterministic processing failure and retry.",
                        f"Verify the invariant: {invariant}",
                    ]
                    success_criteria = (
                        "The alternate context completes processing and obtains result "
                        "metadata for the owner's file, or a cross-context processing "
                        "authorization mismatch is observed."
                    )
                    failure_criteria = (
                        "The alternate context is denied, processing state is invalid, "
                        "or result metadata is not bound to the file/owner."
                    )
                    evidence_requirements = (
                        "File ID/owner/tenant, processor, job ID, processing state, "
                        "result metadata, retry/attempt count, authorization decision, "
                        "and independent verification."
                    )
                else:
                    baseline = (
                        f"Retrieve the stored file as owner {owner} and record the "
                        "access decision, ownership, tenant, and token state."
                    )
                    variations = [
                        "Owner retrieves the stored file.",
                        f"Alternate principal {principal} attempts retrieval.",
                        "Attempt retrieval with an expired, reused, or mismatched "
                        "download token.",
                        f"Verify the invariant: {invariant}",
                    ]
                    success_criteria = (
                        "The alternate context retrieves the owner's file or obtains "
                        "cross-tenant content metadata while access_allowed is true."
                    )
                    failure_criteria = (
                        "The alternate context is denied, the token is rejected, or "
                        "file owner/tenant/storage namespace is inconsistent."
                    )
                    evidence_requirements = (
                        "File ID/owner/tenant, storage key/namespace, access decision, "
                        "cross-user/cross-tenant flags, download-token state, content "
                        "type, and independent verification."
                    )
            else:
                baseline = (
                    "Upload or retrieve the stored-file fixture as the owning mock "
                    "account and record file identity and ownership."
                )
                variations = [
                    f"Baseline file operation for {path}" for path in endpoint_paths[:2]
                ] + [
                    "Retrieve the same stored-file identity as an alternate account.",
                    "Exercise the relevant processing/validation stage.",
                ]
                success_criteria = (
                    "A cross-user file access or ownership mismatch is observed with "
                    "claim-relevant file identity and processing observations."
                )
                failure_criteria = (
                    "The alternate context is denied, file identity is inconsistent, or "
                    "required upload/processing Evidence is missing."
                )
                evidence_requirements = (
                    "Baseline/alternate file operations, file owner, file identity, "
                    "processing stage, access result, and independent verification."
                )
        else:
            baseline = (
                "Exercise the fixture as the owning authorized mock account and record "
                "the response for comparison."
            )
            variations = [
                f"Baseline ownership request for {path}" for path in endpoint_paths[:3]
            ] or ["Baseline authorized feature request"]
            variations.append("Repeat with a controlled alternate mock account/role context.")
            success_criteria = (
                "A reproducible, Evidence-backed authorization difference is observed, "
                "with baseline and variation responses available for independent verification."
            )
            failure_criteria = (
                "Equivalent authorized behavior, a non-security explanation, or missing "
                "baseline/Evidence makes the hypothesis unsupported."
            )
            evidence_requirements = (
                "Baseline and variation mock exchanges, account/role/tenant contexts, "
                "response digests, and Verification/Critic review."
            )
        playbook_guidance = self._resolve_playbook_guidance(
            playbook_guidance or [], scope
        )
        playbook_plan = playbook_plan_instructions(playbook_guidance)
        if playbook_plan["steps"]:
            variations = list(variations) + [
                f"Playbook step: {step['instruction']}"
                for step in playbook_plan["steps"][:10]
            ]
            success_criteria = (
                success_criteria
                + " Approved Playbook acceptance conditions: "
                + json.dumps(playbook_plan["acceptance"], sort_keys=True)
            )
        quality = next(
            (
                item
                for item in self.store.list_hypothesis_quality(engagement_id)
                if item["hypothesis_id"] == hypothesis_id
            ),
            None,
        )
        expected = (
            quality["expected_secure_behavior"]
            if quality is not None
            else "The owning account/tenant is denied access to another context's resource."
        )
        preconditions = (
            quality["preconditions"]
            if quality is not None
            else "Authorized mock accounts and policy-approved Engagement."
        )
        plan = self.store.create_test_plan(
            engagement_id,
            hypothesis_id=hypothesis_id,
            objective=(
                f"Test whether {hypothesis['claim']} Expected secure behavior: {expected}"
            ),
            baseline=(
                baseline
                + " Baseline-first: record the owning account's authorized response "
                "before any variation is executed."
            ),
            variations=variations,
            success_criteria=success_criteria,
            failure_criteria=failure_criteria,
            evidence_requirements=evidence_requirements + " Preconditions: " + preconditions,
            coverage={
                "vulnerability_class": vulnerability_class,
                "required_dimensions": scope.get("required_dimensions", []),
                "endpoints": scope_endpoints or [{"path_template": path} for path in endpoint_paths],
                "resource_ids": scope.get("coverage", {}).get("resource_ids", []),
                "stateful": stateful_scope,
                "operation_class": dimensions.get("operation", "READ_ONLY"),
                "initial_state": dimensions.get("initial_state"),
                "proposed_transition": dimensions.get(
                    "transition_name", dimensions.get("proposed_transition")
                ),
                "security_invariant": dimensions.get("security_invariant"),
                "subclass_ids": dimensions.get("subclass_ids", []),
                "processing_stage": dimensions.get("processing_stage"),
                "auth_mechanism": dimensions.get("auth_mechanism"),
                "api_surface": dimensions.get("api_surface"),
                "api_mechanism": dimensions.get("api_mechanism"),
                "graphql_operation_type": dimensions.get("graphql_operation_type"),
                "graphql_root_field": dimensions.get("graphql_root_field"),
                "graphql_nested_path": dimensions.get("graphql_nested_path"),
                "playbook_versions": [
                    {
                        "playbook_id": item["playbook_id"],
                        "version": item["version"],
                        "content_hash": item["content_hash"],
                    }
                    for item in playbook_guidance
                ],
                "playbook_guidance": playbook_guidance,
                "playbook_plan": playbook_plan,
                "playbook_sources": [
                    source
                    for item in playbook_guidance
                    for source in item.get("sources", [])
                ],
            },
        )
        self.store.update_hypothesis(
            hypothesis_id,
            lifecycle=HypothesisLifecycle.READY_FOR_TESTING.value,
            rationale="A structured mock Test Plan was created.",
        )
        return plan

    def _resolve_playbook_guidance(
        self, items: list[dict[str, object]], scope: dict[str, object]
    ) -> list[dict[str, object]]:
        """Resolve caller-supplied guidance against the trusted registry.

        Caller text is never trusted on its own. Each item must name an approved
        playbook version whose stored content hash matches, and the guidance body
        is rebuilt from the stored version. This prevents an agent from supplying
        altered methodology under a legitimate playbook ID.
        """
        from research_core.playbooks import PlaybookRegistry, guidance_for

        if not items:
            return []
        registry = PlaybookRegistry(self.store)
        resolved: list[dict[str, object]] = []
        for item in items:
            if not isinstance(item, dict):
                raise ValueError("Playbook guidance entries must be objects")
            playbook_id = str(item.get("playbook_id") or "").strip()
            version_number = item.get("version")
            supplied_hash = str(item.get("content_hash") or "").strip()
            if not playbook_id or not isinstance(version_number, int) or version_number < 1:
                raise ValueError("Playbook guidance requires playbook_id and version")
            stored = registry.get_version(playbook_id, version_number)
            if stored is None:
                raise ValueError(f"Playbook version does not exist: {playbook_id}")
            if stored.get("status") != "APPROVED" or not stored.get("integrity_ok"):
                raise ValueError(
                    f"Playbook {playbook_id} v{version_number} is not an approved, "
                    "integrity-verified version"
                )
            if len(supplied_hash) != 64 or supplied_hash != stored["content_hash"]:
                raise ValueError(
                    f"Playbook {playbook_id} content hash does not match the "
                    "approved version"
                )
            resolved.append(
                {
                    "playbook_id": playbook_id,
                    "version": version_number,
                    "content_hash": stored["content_hash"],
                    "advisory_only": True,
                    "execution_authorized": False,
                    # Rebuilt from trusted stored content, not from the caller.
                    "guidance": guidance_for(stored),
                    "sources": stored.get("sources", []),
                }
            )
        return resolved

    def decompose_compound_hypothesis(
        self,
        hypothesis_id: str,
        *,
        rationale: str,
    ) -> list[dict[str, object]]:
        """Decompose a compound scope into independently scoped child claims."""
        parent = self.store.get_hypothesis(hypothesis_id)
        if parent is None:
            raise KeyError("Hypothesis does not exist")
        if not rationale.strip():
            raise ValueError("Decomposition requires a rationale")
        scope = json.loads(str(parent.get("claim_scope_json") or "{}"))
        endpoints = [
            endpoint
            for endpoint in scope.get("coverage", {}).get("endpoints", [])
            if isinstance(endpoint, dict) and endpoint.get("path_template")
        ]
        if len(endpoints) < 2 and not scope.get("compound"):
            raise ValueError("Hypothesis does not have a decomposable compound scope")
        feature = self.store.get_feature(str(parent["feature_id"]))
        if feature is None:
            raise ValueError("Hypothesis feature is missing")
        dimensions = scope.get("dimensions", {})
        owner = str(dimensions.get("owner_context", "account-a"))
        principal = str(dimensions.get("principal_context", "account-b"))
        resource_ids = scope.get("coverage", {}).get("resource_ids", [])
        resource_id = resource_ids[0] if resource_ids else None
        vulnerability_class = str(
            scope.get("vulnerability_class", "BROKEN_ACCESS_CONTROL")
        )
        evidence_ids = json.loads(str(parent["evidence_ids_json"]))
        existing = {
            str(item["claim"]) for item in self.store.list_hypotheses(
                str(parent["engagement_id"])
            )
        }
        created = []
        for endpoint in endpoints:
            path = str(endpoint["path_template"])
            for method in endpoint.get("methods", []):
                method = str(method).upper()
                kwargs = {
                    "feature_name": str(feature["name"]),
                    "path_template": path,
                    "method": method,
                    "owner_context": owner,
                    "principal_context": principal,
                    "resource_id": resource_id,
                    "source": "decomposed-child",
                }
                if vulnerability_class == "BUSINESS_LOGIC":
                    kwargs["workflow_name"] = str(
                        dimensions.get("workflow_name", feature["name"])
                    )
                    kwargs["transition_name"] = str(
                        dimensions.get("transition_name", method)
                    )
                    claim = (
                        f"{method} {path} in {feature['name']} must reject invalid "
                        "workflow transitions or cross-context state changes."
                    )
                elif vulnerability_class == "FILE_HANDLING":
                    kwargs["file_resource"] = str(
                        dimensions.get("file_resource", path)
                    )
                    kwargs["processing_stage"] = str(
                        dimensions.get("processing_stage", "retrieval")
                    )
                    claim = (
                        f"{method} {path} in {feature['name']} must keep stored file "
                        "objects scoped to their owning context."
                    )
                else:
                    claim = (
                        f"{method} {path} in {feature['name']} must enforce the object "
                        "authorization boundary."
                    )
                if claim in existing:
                    continue
                child_scope = build_claim_scope(vulnerability_class, **kwargs)
                child = self.store.create_hypothesis(
                    str(parent["engagement_id"]),
                    investigation_id=str(parent["investigation_id"]),
                    title=f"{parent['title']} — {path} [{method}]",
                    claim=claim,
                    mode=str(parent["mode"]),
                    confidence=str(parent["confidence"]),
                    evidence_ids=evidence_ids,
                    rationale=(
                        f"Decomposed from {hypothesis_id}: {rationale}"
                    ),
                    claim_scope=child_scope,
                )
                self.store.add_hypothesis_lineage(
                    str(parent["engagement_id"]),
                    source_hypothesis_id=hypothesis_id,
                    target_hypothesis_id=str(child["hypothesis_id"]),
                    relationship="SPLIT_FROM",
                    rationale=rationale,
                )
                self._record_quality(
                    child,
                    confidence=str(child["confidence"]),
                    mode=str(child["mode"]),
                )
                created.append(child)
                existing.add(claim)
        if created:
            updated_scope = {
                **scope,
                "decomposition": {
                    "children": [
                        str(item["hypothesis_id"]) for item in created
                    ],
                    "unresolved_dimensions": [
                        str(item)
                        for item in dimensions
                        if item not in {"feature", "owner_context", "principal_context"}
                    ],
                },
            }
            self.store.update_hypothesis(
                hypothesis_id,
                claim_scope=updated_scope,
                rationale=(
                    f"Compound claim decomposed into {len(created)} child claims: "
                    f"{rationale}"
                ),
            )
        return created

    def split_hypothesis(
        self,
        hypothesis_id: str,
        *,
        children: list[dict[str, str]],
        rationale: str,
    ) -> list[dict[str, object]]:
        parent = self.store.get_hypothesis(hypothesis_id)
        if parent is None:
            raise KeyError("Hypothesis does not exist")
        if not children:
            raise ValueError("A split requires at least one child hypothesis")
        if not rationale.strip():
            raise ValueError("A split requires a rationale")
        evidence_ids = json.loads(str(parent["evidence_ids_json"]))
        parent_scope = json.loads(str(parent.get("claim_scope_json") or "{}"))
        created: list[dict[str, object]] = []
        for child in children:
            claim = str(child.get("claim", "")).strip()
            title = str(child.get("title", "")).strip()
            if not claim or not title:
                raise ValueError("Each split child requires a title and claim")
            hypothesis = self.store.create_hypothesis(
                str(parent["engagement_id"]),
                investigation_id=str(parent["investigation_id"]),
                title=title,
                claim=claim,
                mode=str(parent["mode"]),
                confidence=str(child.get("confidence", parent["confidence"])),
                evidence_ids=evidence_ids,
                rationale=f"Split from {hypothesis_id}: {rationale}",
                claim_scope=parent_scope,
            )
            self.store.add_hypothesis_lineage(
                str(parent["engagement_id"]),
                source_hypothesis_id=hypothesis_id,
                target_hypothesis_id=str(hypothesis["hypothesis_id"]),
                relationship="SPLIT_FROM",
                rationale=rationale,
            )
            self._record_quality(
                hypothesis,
                confidence=str(hypothesis["confidence"]),
                mode=str(hypothesis["mode"]),
            )
            created.append(hypothesis)
        return created

    def merge_hypotheses(
        self,
        hypothesis_ids: list[str],
        *,
        title: str,
        claim: str,
        confidence: str,
        rationale: str,
    ) -> dict[str, object]:
        if len(hypothesis_ids) < 2:
            raise ValueError("A merge requires at least two hypotheses")
        if not title.strip() or not claim.strip() or not rationale.strip():
            raise ValueError("A merge requires title, claim, and rationale")
        hypotheses = [self.store.get_hypothesis(item) for item in hypothesis_ids]
        if any(item is None for item in hypotheses):
            raise KeyError("A merge hypothesis does not exist")
        engagement_id = str(hypotheses[0]["engagement_id"])
        if any(item["engagement_id"] != engagement_id for item in hypotheses):
            raise ValueError("Merged hypotheses must share an Engagement")
        investigations = {str(item["investigation_id"]) for item in hypotheses}
        if len(investigations) != 1:
            raise ValueError("Merged hypotheses must share an investigation context")
        evidence: list[str] = []
        for item in hypotheses:
            for evidence_id in json.loads(str(item["evidence_ids_json"])):
                if evidence_id not in evidence:
                    evidence.append(evidence_id)
        # Merged candidates are preserved for review but are not testable until a
        # precise scope is established. The compound scope is kept as-is; marking
        # the merge READY_FOR_TESTING would invite a plan that cannot be built.
        merged = self.store.create_hypothesis(
            engagement_id,
            investigation_id=str(hypotheses[0]["investigation_id"]),
            title=title,
            claim=claim,
            mode=str(hypotheses[0]["mode"]),
            confidence=confidence,
            evidence_ids=evidence,
            rationale=rationale,
            claim_scope={
                **json.loads(str(hypotheses[0].get("claim_scope_json") or "{}")),
                "source": "merged-hypothesis",
                "compound": True,
            },
            initial_lifecycle=HypothesisLifecycle.NEEDS_CONTEXT.value,
        )
        for source in hypotheses:
            self.store.add_hypothesis_lineage(
                engagement_id,
                source_hypothesis_id=str(source["hypothesis_id"]),
                target_hypothesis_id=str(merged["hypothesis_id"]),
                relationship="MERGED_INTO",
                rationale=rationale,
            )
        self._record_quality(merged, confidence=confidence, mode=str(merged["mode"]))
        return merged

    def revise_hypothesis(
        self,
        hypothesis_id: str,
        *,
        claim: str,
        confidence: str,
        rationale: str,
        evidence_ids: list[str] | None = None,
        claim_scope: dict[str, object] | None = None,
    ) -> dict[str, object]:
        if not claim.strip() or not rationale.strip():
            raise ValueError("Revision requires a claim and rationale")
        revised = self.store.update_hypothesis(
            hypothesis_id,
            claim=claim,
            confidence=confidence,
            evidence_ids=evidence_ids,
            claim_scope=claim_scope,
            rationale=rationale,
        )
        self._record_quality(
            revised, confidence=confidence, mode=str(revised["mode"])
        )
        return revised

    def record_attempt_result(
        self,
        attempt_id: str,
        *,
        result: str,
        evidence_ids: list[str] | None = None,
        rationale: str = "",
    ) -> dict[str, object]:
        """Record only the attempt outcome; never infer a hypothesis conclusion."""
        attempt = self.store.get_test_attempt(attempt_id)
        if attempt is None:
            raise KeyError("Test attempt does not exist")
        if attempt["result"] is None:
            completed = self.store.complete_test_attempt(
                attempt_id, result, evidence_ids=evidence_ids, rationale=rationale
            )
        elif str(attempt["result"]) == result:
            completed = attempt
        else:
            raise ValueError("Test attempt already has a different result")
        return completed

    def evaluate_conclusion(
        self,
        hypothesis_id: str,
        *,
        rationale: str = "",
    ) -> dict[str, object]:
        """Consume an independent structured conclusion verification record."""
        from research_core.claim_integrity import validate_claim_scope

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
        current_attempt_ids = sorted(
            str(item["test_attempt_id"]) for item in attempts
        )
        verification = self.store.latest_conclusion_verification(hypothesis_id)
        verification_attempt_ids = (
            sorted(json.loads(str(verification["attempt_ids_json"])))
            if verification is not None
            else []
        )
        current_conclusion = str(hypothesis["conclusion"])
        current_lifecycle = str(hypothesis["lifecycle"])
        applied = False
        if current_conclusion in {
            HypothesisConclusion.CONFIRMED.value,
            HypothesisConclusion.DISPROVEN.value,
        } and current_lifecycle == HypothesisLifecycle.CONCLUDED.value:
            conclusion = current_conclusion
            reason = (
                "Hypothesis is already concluded; new conclusions require the "
                "explicit reopening/review workflow"
            )
        elif not validation["precise"]:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = "Claim scope is not precise: " + "; ".join(
                validation["reasons"]
            )
        elif verification is None:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = "Independent conclusion verification has not been recorded"
        elif verification_attempt_ids != current_attempt_ids:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = (
                "Conclusion verification is stale relative to the current attempt set"
            )
        elif not _claim_binding_matches(hypothesis, verification) or (
            verification["verifier_kind"] != "DETERMINISTIC_CLAIM_REVIEW"
            or verification["provider"] != "local-claim-fixture"
            or verification.get("guarantee") != "DETERMINISTIC_VALIDATION"
            or json.loads(str(verification["scope_json"])) != scope
        ):
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = (
                "Conclusion verification provenance, guarantee, version, or "
                "tested scope does not match"
            )
        elif verification["outcome"] == "VERIFIED_POSITIVE":
            conclusion = HypothesisConclusion.CONFIRMED.value
            reason = str(verification["rationale"])
        elif verification["outcome"] == "VERIFIED_NEGATIVE":
            conclusion = HypothesisConclusion.DISPROVEN.value
            reason = str(verification["rationale"])
        elif verification["outcome"] == "CONFLICT":
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = "Conflicting claim-relevant Evidence requires researcher review"
        else:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = str(verification["rationale"])
        if conclusion in {
            HypothesisConclusion.CONFIRMED.value,
            HypothesisConclusion.DISPROVEN.value,
        } and current_lifecycle != HypothesisLifecycle.CONCLUDED.value:
            applied, _ = self.store.conclude_hypothesis(
                hypothesis_id,
                conclusion=conclusion,
                rationale=rationale or reason,
            )
        return {
            "hypothesis_id": hypothesis_id,
            "conclusion": conclusion,
            "lifecycle": (
                HypothesisLifecycle.CONCLUDED.value
                if conclusion
                in {
                    HypothesisConclusion.CONFIRMED.value,
                    HypothesisConclusion.DISPROVEN.value,
                }
                else current_lifecycle
            ),
            "reason": reason,
            "applied": applied,
            "claim_precise": bool(validation["precise"]),
            "scope_validation": validation,
            "verification_id": (
                verification["verification_id"] if verification is not None else None
            ),
            "verification_outcome": (
                verification["outcome"] if verification is not None else None
            ),
            "attempt_ids": current_attempt_ids,
            "verification_attempt_ids": verification_attempt_ids,
            "attempts": [
                {
                    "attempt_id": str(item["test_attempt_id"]),
                    "result": item["result"],
                }
                for item in attempts
            ],
        }

    def reopen(
        self,
        hypothesis_id: str,
        *,
        new_evidence_ids: list[str],
        rationale: str,
    ) -> dict[str, object]:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        if hypothesis["conclusion"] != "DISPROVEN":
            raise ValueError("Only a DISPROVEN hypothesis may be reopened on new evidence")
        if not new_evidence_ids:
            raise ValueError("Reopening requires new Evidence")
        return self.store.update_hypothesis(
            hypothesis_id,
            lifecycle=HypothesisLifecycle.READY_FOR_TESTING.value,
            conclusion="UNRESOLVED",
            evidence_ids=new_evidence_ids,
            rationale=rationale,
        )
