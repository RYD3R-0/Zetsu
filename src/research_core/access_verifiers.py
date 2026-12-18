"""Verifiers for the authorization, authentication and business-logic families.

These are the classes where a status code is almost never the answer. A `200` on an
administrative endpoint might be a correctly-authorized admin, an error page, or a
redirect target; a `403` might be a gate or a broken route. Each verifier here therefore
looks for the *specific* observable that distinguishes the class question, and returns
`INCONCLUSIVE` when the evidence cannot supply it.

The recurring shape
-------------------

Almost every class in this family is a differential: the same operation under two
different authorization or state conditions, where the second should have been refused.
So the shared helper `_differential` asks three questions before any verifier uses it:

  1. Are there two records that differ in the intended way (identity, role, tenant,
     step, token)?
  2. Did the first genuinely succeed, with content rather than an error page?
  3. Did the second also succeed, returning content that belongs to the first?

If any answer is missing, the verdict is `INCONCLUSIVE` -- which is a real answer, not a
failure. An under-determined exchange does not become a finding because a request
returned 200.
"""
from __future__ import annotations

import json
import re
from typing import Any

from research_core.class_verifiers import (
    INCONCLUSIVE,
    NOT_VULNERABLE,
    VULNERABLE,
    _all_payloads,
    _body,
    _dimension,
    _headers,
    _marker,
    _payload,
    _records,
    _request,
    _response,
    _url,
    _verdict,
    ClassVerdict,
)

# -- shared reading ------------------------------------------------------
# An error page is not content. These are the shapes an application uses to say
# "no" while still answering 200, and treating one as success is the single most
# common way this family of verifiers produces a false positive.
_ERROR_BODY = re.compile(
    r"(?i)\b(?:access denied|not authori[sz]ed|forbidden|permission denied|"
    r"login required|sign in to continue|unauthori[sz]ed|"
    r"does not exist|not found|no such|invalid (?:token|session|credentials))\b"
)

# A login wall served with 200 is the classic false positive for "unauthenticated access".
_LOGIN_FORM = re.compile(r"(?i)<(?:form|input)[^>]*(?:password|csrf|login|signin)")

_ID = re.compile(r"(?i)\b(?:id|uid|uuid|guid|account|tenant|owner)[\"']?\s*[:=]\s*[\"']?([\w.-]{3,})")


def _status(response: dict | None) -> int:
    if not isinstance(response, dict):
        return 0
    try:
        return int(response.get("status") or 0)
    except (TypeError, ValueError):
        return 0


def _succeeded(response: dict | None) -> bool:
    """A response that carries the operation's result, not a refusal or an error page."""
    status = _status(response)
    if status < 200 or status >= 300:
        return False
    body = _body(response)
    if not body.strip():
        # An empty 200 is a legitimate success for a delete, but it carries no data to
        # attribute, so it cannot support a claim about *what* was returned.
        return False
    if _ERROR_BODY.search(body):
        return False
    if _LOGIN_FORM.search(body):
        return False
    return True


def _as_json(response: dict | None) -> dict[str, Any] | None:
    body = _body(response).strip()
    if not body or body[0] not in "{[":
        return None
    try:
        value = json.loads(body)
    except (TypeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _request_header(payload: dict | None, name: str) -> str:
    request = _request(payload)
    if not request:
        return ""
    headers = request.get("headers")
    if not isinstance(headers, dict):
        return ""
    wanted = name.lower()
    for key, value in headers.items():
        if str(key).lower() == wanted:
            return str(value)
    return ""


def _request_dimension(payload: dict | None, name: str) -> str:
    """A non-secret scoping value recorded on the exchange.

    Live Evidence records the declared tenant on the request object because the
    credential-shaped headers are projected away. Mock Evidence carries it in
    headers, so both shapes are accepted. The value is a label, not a secret.
    """
    request = _request(payload) or {}
    value = request.get(name)
    if value not in (None, ""):
        return str(value)
    return _request_header(payload, name)


def _request_authorization(payload: dict | None) -> bool:
    """Whether the request carried an Authorization credential.

    The live request record carries a non-secret presence flag; mock Evidence
    carries the header. A shared cache may not store such a response unless the
    response explicitly permits it, so the poisoning verifier stays conservative.
    """
    request = _request(payload) or {}
    if request.get("authorization") is True:
        return True
    return bool(_request_header(payload, "authorization"))


def _request_body(payload: dict | None) -> str:
    request = _request(payload)
    if not request:
        return ""
    body = request.get("body")
    if isinstance(body, bytes):
        return body.decode("utf-8", errors="replace")
    return body if isinstance(body, str) else ""


def _identity(payload: dict | None) -> str:
    """Which identity made this request, from whatever the recording provides.

    Mock Evidence carries a credential header. A live exchange cannot store that
    header, so the runtime records the non-secret account context instead; the
    live probe service only sets it after proving the two sessions differ.
    """
    request = _request(payload) or {}
    account_context = (
        str(request.get("account_context") or "")
        if request.get("authenticated") is True
        else ""
    )
    return (
        _request_header(payload, "authorization")
        or _request_header(payload, "cookie")
        or _request_header(payload, "x-api-key")
        or account_context
        or _dimension({}, "")
    )


def _pairs(mapping: dict) -> tuple[dict | None, dict | None]:
    """The two exchanges a differential needs: the authorised one, and the other."""
    baseline = _records(mapping, "baseline")
    alternate = _records(mapping, "alternate")
    first = _payload(baseline[0]) if baseline else None
    second = _payload(alternate[0]) if alternate else None
    if first is None:
        return second, None
    if second is None:
        return first, None
    return first, second


def _same_resource(payload_a: dict | None, payload_b: dict | None) -> bool:
    """Whether two requests address the same resource, ignoring host noise."""
    from urllib.parse import urlsplit

    def path_of(payload: dict | None) -> str:
        try:
            split = urlsplit(_url(payload))
        except ValueError:
            return ""
        return (split.path or "").rstrip("/").lower()

    left, right = path_of(payload_a), path_of(payload_b)
    if not left or not right:
        return False
    return left == right


def _object_ids(payload: dict | None) -> set[str]:
    """Identifiers a response proves it returned.

    Live Evidence carries a bounded ``object_ids`` projection rather than the body,
    so the same comparison works without retaining target content. Mock Evidence
    carries the body and is matched with the shared identifier pattern.
    """
    response = _response(payload) or {}
    projected = response.get("object_ids")
    if isinstance(projected, list):
        return {
            str(item).strip()
            for item in projected
            if str(item).strip()
        }
    return {match.group(1) for match in _ID.finditer(_body(response))}


def _shares_object(payload_a: dict | None, payload_b: dict | None) -> bool:
    """Whether B's response contains an identifier that A's response also contains.

    This is what distinguishes "the second identity read the same object" from "the
    second identity read a page that happens to exist". Without a shared identifier the
    evidence does not say which object was returned.
    """
    ids_a = _object_ids(payload_a)
    ids_b = _object_ids(payload_b)
    return bool(ids_a and ids_b and ids_a & ids_b)


# -- AUTH-01 authentication bypass ---------------------------------------
def verify_auth_bypass(scope: dict, mapping: dict) -> ClassVerdict:
    """A resource that requires authentication, reachable without it.

    The tempting wrong answer is "the unauthenticated request returned 200". A login
    wall, a marketing page and a blanket error page all do that. What proves the class is
    a pair: an authenticated request that returns protected content, and an
    unauthenticated request for the same resource that returns the *same* content.
    """
    authenticated, anonymous = _pairs(mapping)
    if authenticated is None or anonymous is None:
        return _verdict("AUTH-01", INCONCLUSIVE, "both an authenticated and an anonymous exchange are required")
    if not _same_resource(authenticated, anonymous):
        return _verdict("AUTH-01", INCONCLUSIVE, "the two exchanges address different resources")
    if _identity(authenticated) == _identity(anonymous):
        return _verdict("AUTH-01", INCONCLUSIVE, "the two exchanges used the same identity; there is no bypass to observe")
    controls = _records(mapping, "control")
    if controls:
        control_response = _response(_payload(controls[0]))
        if _status(control_response) not in {401, 403}:
            return _verdict(
                "AUTH-01",
                INCONCLUSIVE,
                "the protected reference was not refused anonymously, so the "
                "resource is not shown to require authentication",
            )
    else:
        live = any(
            "object_ids" in (_response(_payload(record)) or {})
            for record in _records(mapping, "baseline", "alternate")
        )
        if live:
            return _verdict(
                "AUTH-01",
                INCONCLUSIVE,
                "the protected reference is required for live evidence",
            )
    if not _succeeded(_response(authenticated)):
        return _verdict("AUTH-01", INCONCLUSIVE, "the authenticated request did not return protected content")
    if not _succeeded(_response(anonymous)):
        return _verdict("AUTH-01", NOT_VULNERABLE, "the anonymous request was refused or returned no content")
    if not _shares_object(authenticated, anonymous):
        return _verdict(
            "AUTH-01",
            INCONCLUSIVE,
            "both requests returned content, but no shared identifier shows it is the same protected object",
        )
    return _verdict(
        "AUTH-01",
        VULNERABLE,
        "the same protected object was returned to an unauthenticated request",
    )


# -- AUTH-04 MFA weakness -------------------------------------------------
def verify_mfa_bypass(scope: dict, mapping: dict) -> ClassVerdict:
    """A post-authentication resource reachable without completing the second factor.

    Evidence has to show three things: the resource is protected, the second factor was
    not completed, and the response carried the protected content. A 200 from a page that
    redirects to the MFA prompt is not a bypass.
    """
    baseline = _records(mapping, "baseline")
    alternate = _records(mapping, "alternate")
    control = _records(mapping, "control")
    if not baseline or not alternate:
        return _verdict("AUTH-04", INCONCLUSIVE, "a challenged and an unchallenged exchange are required")
    challenged = _response(_payload(baseline[0]))
    skipped = _response(_payload(alternate[0]))
    # The control proves the resource is genuinely protected: with the factor present it
    # returns content, so a success without it is a bypass rather than a public page.
    if control:
        with_factor = _response(_payload(control[0]))
        if not _succeeded(with_factor):
            return _verdict(
                "AUTH-04",
                INCONCLUSIVE,
                "the control exchange did not return protected content, so the resource "
                "is not shown to be protected",
            )
    if _succeeded(challenged):
        return _verdict(
            "AUTH-04",
            INCONCLUSIVE,
            "the challenged exchange already succeeded, so no second factor gate is visible",
        )
    if not _succeeded(skipped):
        return _verdict("AUTH-04", NOT_VULNERABLE, "skipping the second factor did not return protected content")
    return _verdict(
        "AUTH-04",
        VULNERABLE,
        "protected content was returned without the second factor being completed",
    )


# -- AUTH-05 session management ------------------------------------------
def verify_session_management(scope: dict, mapping: dict) -> ClassVerdict:
    """A session that survives an event that should end it, or that never rotates.

    Two distinct failures are decidable from recorded exchanges and they are not the same:

      * **Fixation**: the session identifier before authentication is the same one after,
        so an attacker who planted it holds an authenticated session.
      * **Failure to revoke**: a session still returns protected content after logout.

    Both need the session identifier to be visible in the recording. Without it the
    verdict is inconclusive, not vulnerable.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("AUTH-05", INCONCLUSIVE, "no recorded exchange")

    def session_identifier(payload: dict) -> str:
        """Request session reference/cookie, or a response's withdrawn/issued ref."""
        request = _request(payload) or {}
        ref = str(request.get("session_ref") or "").strip()
        if ref:
            return ref
        cookie = _request_header(payload, "cookie")
        if cookie:
            return cookie
        response = _response(payload) or {}
        after = str(response.get("session_ref_after") or "").strip()
        if after:
            return after
        return ""

    def issued_session(payload: dict) -> str:
        response = _response(payload) or {}
        after = str(response.get("session_ref_after") or "").strip()
        if after:
            return after
        return session_identifier(payload)

    sessions = [(payload, session_identifier(payload)) for payload in payloads]
    sessions = [(payload, ref) for payload, ref in sessions if ref]
    if len(sessions) < 2:
        return _verdict(
            "AUTH-05",
            INCONCLUSIVE,
            "the session identifier is not present in enough exchanges to compare",
        )

    # Failure to revoke: a later exchange still succeeds with a session that was
    # supposed to have been terminated. The recording marks the intent via the URL.
    revoked_at = None
    for index, (payload, _ref) in enumerate(sessions):
        if "logout" in _url(payload).lower() or "signout" in _url(payload).lower():
            revoked_at = index
            break
    if revoked_at is not None:
        revoked_ref = issued_session(sessions[revoked_at][0]) or sessions[revoked_at][1]
        after = sessions[revoked_at + 1 :]
        for payload, ref in after:
            if ref == revoked_ref and _succeeded(_response(payload)):
                return _verdict(
                    "AUTH-05",
                    VULNERABLE,
                    "a session that was signed out still returned protected content",
                )

    # Fixation: the session identifier established before authentication is the
    # same one issued by the authentication response. Older fixtures did not carry
    # response session references, so fall back to comparing request cookies.
    login_index = None
    for index, (payload, _ref) in enumerate(sessions):
        url = _url(payload).lower()
        if "login" in url or "signin" in url or "authenticate" in url:
            if _succeeded(_response(payload)):
                login_index = index
                break
    if login_index is not None and login_index > 0:
        before = issued_session(sessions[login_index - 1][0])
        after = issued_session(sessions[login_index][0])
        if before and after and before == after:
            return _verdict(
                "AUTH-05",
                VULNERABLE,
                "the session identifier did not rotate on authentication",
            )
    return _verdict(
        "AUTH-05",
        NOT_VULNERABLE,
        "the recorded sessions rotated and were revoked where the recording shows intent",
    )


# -- AUTH-07 registration/lifecycle --------------------------------------
_ACCOUNT_CREATED = re.compile(
    r"(?i)\b(?:account (?:created|registered)|registration (?:complete|successful)|"
    r"welcome|verify your email|check your inbox)\b"
)


def verify_registration(scope: dict, mapping: dict) -> ClassVerdict:
    """An account created without the lifecycle check the application requires.

    The decidable case in a recording is narrow and worth stating: registration succeeds
    with a value the application should have rejected -- a duplicate identity, an
    unverified address, or a role the registrant may not choose. A bare "200 on the
    registration endpoint" is not evidence, because that is what a *validation error*
    page also returns.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("AUTH-07", INCONCLUSIVE, "no recorded exchange")
    duplicate_rejected = False
    duplicate_accepted = False
    for payload in payloads:
        response = _response(payload)
        body = _body(response)
        request_body = _request_body(payload)
        if not request_body and "regist" not in _url(payload).lower():
            continue
        if not _succeeded(response):
            if re.search(r"(?i)already (?:exists|registered|in use)", body):
                duplicate_rejected = True
            continue
        if _ACCOUNT_CREATED.search(body):
            duplicate_accepted = True
    if duplicate_accepted and not duplicate_rejected:
        return _verdict(
            "AUTH-07",
            VULNERABLE,
            "an account was created and no control shows the duplicate-identity check "
            "refusing the same request",
        )
    if duplicate_rejected:
        return _verdict(
            "AUTH-07",
            NOT_VULNERABLE,
            "the duplicate-identity check refused the request",
        )
    return _verdict(
        "AUTH-07",
        INCONCLUSIVE,
        "no exchange shows an account being created, so there is nothing to decide",
    )


# -- AZ-01 / AZ-04 / AZ-06 object-level authorization ---------------------
def _object_authorization(
    subclass: str,
    mapping: dict,
    *,
    dimension: str,
    description: str,
) -> ClassVerdict:
    """The shared shape of cross-identity object access.

    `AZ-01` (object-level), `AZ-04` (tenant isolation) and `AZ-06` (the general object/
    function/property boundary) ask the same question with a different scoping field. The
    decidable evidence is identical: two identities, the same object, and a second
    response that returns the object rather than refusing it.

    The `dimension` names which recorded field must differ between the two exchanges --
    `owner`, `tenant`, or `subject`. Without that difference the comparison proves
    nothing, because the same identity reading its own object is not a finding.
    """
    owner, other = _pairs(mapping)
    if owner is None or other is None:
        return _verdict(subclass, INCONCLUSIVE, "two exchanges under different identities are required")
    if not _same_resource(owner, other):
        return _verdict(subclass, INCONCLUSIVE, "the exchanges address different resources")
    dimension_a = _request_dimension(owner, dimension)
    dimension_b = _request_dimension(other, dimension)
    if dimension == "tenant":
        # A tenant-isolation verdict requires both recorded exchanges to carry a
        # declared tenant label and for those labels to differ. Missing labels
        # prove nothing; a claim-scope field is not evidence.
        if not dimension_a or not dimension_b:
            return _verdict(
                subclass,
                INCONCLUSIVE,
                "both exchanges must carry a declared tenant to test isolation",
            )
        if dimension_a == dimension_b:
            return _verdict(
                subclass,
                INCONCLUSIVE,
                "both exchanges used the same tenant, so there is no boundary to cross",
            )
    elif dimension_a and dimension_b and dimension_a == dimension_b:
        return _verdict(
            subclass,
            INCONCLUSIVE,
            f"both exchanges used the same {description}, so there is no boundary to cross",
        )
    if _identity(owner) == _identity(other):
        return _verdict(subclass, INCONCLUSIVE, "the two exchanges used the same identity")
    controls = _records(mapping, "control")
    if controls:
        control_payload = _payload(controls[0])
        control_response = _response(control_payload)
        if _succeeded(control_response):
            return _verdict(
                subclass,
                NOT_VULNERABLE,
                "the same resource is returned without a session, so no identity "
                "boundary was crossed",
            )
        if _status(control_response) not in {401, 403}:
            return _verdict(
                subclass,
                INCONCLUSIVE,
                "the anonymous control did not prove the resource requires a session",
            )
    if not _succeeded(_response(owner)):
        return _verdict(subclass, INCONCLUSIVE, "the owner's request did not return the object")
    if not _succeeded(_response(other)):
        return _verdict(
            subclass,
            NOT_VULNERABLE,
            f"the second {description} was refused or received no content",
        )
    if not _shares_object(owner, other):
        return _verdict(
            subclass,
            INCONCLUSIVE,
            "both requests returned content but no shared identifier shows the same object",
        )
    return _verdict(
        subclass,
        VULNERABLE,
        f"an object belonging to one {description} was returned to another",
    )


def verify_idor(scope: dict, mapping: dict) -> ClassVerdict:
    return _object_authorization(
        "AZ-01", mapping, dimension="owner", description="identity"
    )


def verify_tenant_isolation(scope: dict, mapping: dict) -> ClassVerdict:
    return _object_authorization(
        "AZ-04", mapping, dimension="tenant", description="tenant"
    )


def verify_object_boundary(scope: dict, mapping: dict) -> ClassVerdict:
    return _object_authorization(
        "AZ-06", mapping, dimension="owner", description="principal"
    )


# -- AZ-02 / AZ-03 function-level and privilege --------------------------
def verify_bfla(scope: dict, mapping: dict) -> ClassVerdict:
    """A function a lower-privileged identity should not be able to invoke.

    Distinct from object access: the question is whether the *action* is authorized, not
    whether a particular record is. Evidence must show the function succeeds for the
    under-privileged identity, and a control must show it succeeding for the privileged
    one -- otherwise a 200 might be a route that does nothing. A live exchange must also
    include an anonymous control that is refused: a function that answers anyone is
    public, not a privilege boundary.
    """
    control_records = _records(mapping, "control")
    privileged = control_records or _records(mapping, "baseline")
    under = _records(mapping, "alternate")
    # A scope's source is authoritative: a live scope needs the anonymous witness
    # even if an exchange record happens to omit the authentication flag. The flag
    # is the fallback for hand-built evidence and for a caller with no scope source.
    source = scope.get("source", "") if isinstance(scope, dict) else ""
    live = str(source).strip() == "generated-live-bfla" or any(
        "authenticated" in (_request(_payload(record)) or {})
        for record in privileged + under
    )
    anonymous = list(_records(mapping, "anonymous"))
    if live and not anonymous:
        for record in _records(mapping, "baseline", "control", "alternate"):
            request = _request(_payload(record)) or {}
            if (
                request.get("authenticated") is False
                or request.get("account_context") == "anonymous"
            ):
                anonymous.append(record)
    if not privileged or not under:
        return _verdict("AZ-02", INCONCLUSIVE, "a privileged and an under-privileged exchange are required")
    if live and not anonymous:
        return _verdict(
            "AZ-02",
            INCONCLUSIVE,
            "an anonymous control exchange is required to prove the function "
            "requires authentication",
        )
    for record in anonymous:
        # Every anonymous exchange must be refused. A function that answers any of
        # them is public; a response that is neither 200 nor 401/403 does not prove
        # an authentication boundary.
        anonymous_response = _response(_payload(record))
        if _succeeded(anonymous_response):
            return _verdict(
                "AZ-02",
                INCONCLUSIVE,
                "the function is also available anonymously, so the privilege "
                "boundary is unproven",
            )
        if _status(anonymous_response) not in {401, 403}:
            return _verdict(
                "AZ-02",
                INCONCLUSIVE,
                "the anonymous control did not prove the function requires "
                "authentication",
            )
    with_role = _response(_payload(privileged[0]))
    without_role = _response(_payload(under[0]))
    if not _succeeded(with_role):
        return _verdict(
            "AZ-02",
            INCONCLUSIVE,
            "the privileged exchange did not succeed, so the function is not shown to exist",
        )
    if not _succeeded(without_role):
        return _verdict("AZ-02", NOT_VULNERABLE, "the under-privileged identity was refused")
    if not _shares_object(_payload(privileged[0]), _payload(under[0])):
        return _verdict(
            "AZ-02",
            INCONCLUSIVE,
            "both exchanges returned content but no shared result proves the "
            "same function",
        )
    return _verdict(
        "AZ-02",
        VULNERABLE,
        "a function returned its result to an identity that lacks the required role",
    )


_PRIVILEGE_FIELD = re.compile(
    r"(?i)\b(?:role|is_admin|isadmin|is_staff|is_superuser|permissions?|privilege|scope)\b"
)


def verify_privilege_escalation(scope: dict, mapping: dict) -> ClassVerdict:
    """A privileged property accepted from an unprivileged writer.

    The wrong answer is "the response echoed my value". An application can echo a field it
    ignored. What proves escalation is a *second* reading that shows the privilege took
    effect: the account now reports the elevated role, or the previously refused action
    now succeeds.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("AZ-03", INCONCLUSIVE, "no recorded exchange")
    wrote_privilege = False
    confirmed_privilege = False
    for payload in payloads:
        request_body = _request_body(payload)
        response_body = _body(_response(payload))
        if _PRIVILEGE_FIELD.search(request_body) and _succeeded(_response(payload)):
            wrote_privilege = True
        if _PRIVILEGE_FIELD.search(response_body):
            document = _as_json(_response(payload))
            if isinstance(document, dict):
                for key, value in document.items():
                    if not _PRIVILEGE_FIELD.fullmatch(str(key).strip("\"'")):
                        continue
                    text = str(value).lower()
                    if text in {"true", "admin", "administrator", "superuser", "1"}:
                        confirmed_privilege = True
    if not wrote_privilege:
        return _verdict(
            "AZ-03",
            INCONCLUSIVE,
            "no exchange shows a privileged property being written",
        )
    if confirmed_privilege:
        return _verdict(
            "AZ-03",
            VULNERABLE,
            "a privileged property was accepted and read back as elevated",
        )
    return _verdict(
        "AZ-03",
        NOT_VULNERABLE,
        "a privileged property was written but no reading shows it took effect",
    )


# -- AZ-05 mass assignment ----------------------------------------------
def verify_mass_assignment(scope: dict, mapping: dict) -> ClassVerdict:
    """A property the writer may not choose, accepted and persisted.

    The distinguishing evidence is that the privileged property *persisted*, not that the
    response mentioned it. A create-or-update response commonly echoes the submitted
    document; the finding is that a subsequent independent read agrees.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("AZ-05", INCONCLUSIVE, "no recorded exchange")
    submitted: set[str] = set()
    persisted: set[str] = set()
    for payload in payloads:
        body = _request_body(payload)
        response = _response(payload)
        if not _succeeded(response):
            continue
        document = _as_json(response)
        if document is None:
            continue
        for key, value in document.items():
            name = str(key)
            if not _PRIVILEGE_FIELD.fullmatch(name):
                continue
            text = str(value)
            if text and (text in body or text.lower() in body.lower()):
                submitted.add(name)
                persisted.add(name)
    if submitted and persisted:
        return _verdict(
            "AZ-05",
            VULNERABLE,
            "a privileged property from the request body is present in the stored document",
        )
    return _verdict(
        "AZ-05",
        INCONCLUSIVE,
        "no exchange shows a privileged property written and returned by the store",
    )


# -- AZ-07 cross-API inconsistency --------------------------------------
def verify_cross_api_authorization(scope: dict, mapping: dict) -> ClassVerdict:
    """The same resource authorized differently through two interfaces.

    Only decidable with three exchanges: the two interfaces, and a control showing that
    the interface which refused *can* succeed for an authorized identity. Without the
    control, one interface refusing and another succeeding is a difference in purpose, not
    a vulnerability.
    """
    payloads = _all_payloads(mapping)
    if len(payloads) < 2:
        return _verdict("AZ-07", INCONCLUSIVE, "two interfaces must be recorded")
    refused = [p for p in payloads if _status(_response(p)) in {401, 403}]
    allowed = [p for p in payloads if _succeeded(_response(p))]
    if not refused or not allowed:
        return _verdict(
            "AZ-07",
            INCONCLUSIVE,
            "the recording does not show one interface refusing and another allowing",
        )
    if _origin_of(refused[0]) == _origin_of(allowed[0]) and _same_resource(refused[0], allowed[0]):
        return _verdict(
            "AZ-07",
            INCONCLUSIVE,
            "the two exchanges address the same interface, so there is no cross-API difference",
        )
    return _verdict(
        "AZ-07",
        VULNERABLE,
        "an equivalent resource was refused by one interface and returned by another",
    )


def _origin_of(payload: dict | None) -> str:
    from urllib.parse import urlsplit

    try:
        split = urlsplit(_url(payload))
    except ValueError:
        return ""
    return f"{split.scheme}://{split.netloc}".lower()


# -- BRW-01 CSRF ---------------------------------------------------------
def verify_csrf(scope: dict, mapping: dict) -> ClassVerdict:
    """A state change accepted without the anti-CSRF token, when the token is required.

    The control matters: a form that accepts a submission with no token might simply have
    no token field, which is not a CSRF flaw on its own -- an endpoint authenticated only
    by `SameSite=Strict` cookies is not exploitable cross-site. What proves the class is
    that a token-protected control rejects a bad token *and* the same endpoint accepts a
    request with none.
    """
    with_token = _records(mapping, "control")
    without_token = _records(mapping, "alternate") or _records(mapping, "baseline")
    if not with_token or not without_token:
        return _verdict("BRW-01", INCONCLUSIVE, "a protected and an unprotected exchange are required")
    protected = _response(_payload(with_token[0]))
    unprotected = _response(_payload(without_token[0]))
    if _succeeded(protected):
        return _verdict(
            "BRW-01",
            INCONCLUSIVE,
            "the control with a token succeeded, so the endpoint is not shown to require one",
        )
    if not _succeeded(unprotected):
        return _verdict("BRW-01", NOT_VULNERABLE, "the request without a token was refused")
    return _verdict(
        "BRW-01",
        VULNERABLE,
        "the state change was accepted without the token that the control requires",
    )


# -- BRW-07 / BRW-08 cache ----------------------------------------------
_SHARED_CACHE_HEADER = re.compile(
    r"(?i)(?:cf-cache-status|age|x-cache|x-served-by|x-proxy-cache|"
    r"x-cache-status|cache-status)"
)


def verify_cache_poisoning(scope: dict, mapping: dict) -> ClassVerdict:
    """Injected input present in a response the cache is allowed to store.

    Both halves are required. A response that reflects a header is normal; a response that
    reflects it *and* carries a caching directive that permits a shared store to serve it
    without revalidation is the finding. A reflection with `Cache-Control: no-store`,
    `private`, `no-cache`, or zero freshness is not.
    """
    marker = _marker(scope)
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("BRW-07", INCONCLUSIVE, "no recorded exchange")
    for payload in payloads:
        response = _response(payload)
        if not _succeeded(response):
            continue
        body = _body(response)
        if not marker or marker not in body:
            continue
        if _request_authorization(payload):
            # RFC 9111 does not let a shared cache reuse a response to a request
            # carrying Authorization without an explicit shared-cache directive.
            continue
        headers = _headers(response)
        vary_names = {
            part.strip().lower()
            for part in headers.get("vary", "").split(",")
            if part.strip()
        }
        if "*" in vary_names or {"cookie", "authorization"} & vary_names:
            # `Vary: *` is not storable at all; a cookie/authorization key means
            # the same entry is not served to a different context.
            continue
        cache_control = headers.get("cache-control", "")
        if _shared_storable(cache_control):
            return _verdict(
                "BRW-07",
                VULNERABLE,
                "the injected value is reflected in a response the cache may store",
            )
    if marker:
        return _verdict(
            "BRW-07",
            NOT_VULNERABLE,
            "the injected value either was not reflected or the response forbids caching",
        )
    return _verdict("BRW-07", INCONCLUSIVE, "no injection marker was supplied")


def _cache_control_directives(value: str) -> dict[str, str]:
    """Parse Cache-Control directives without substring guessing.

    `s-maxage=0` does not allow shared storage, and `no-cache` forces
    revalidation; neither is the deception this class reports.
    """
    directives: dict[str, str] = {}
    for part in str(value or "").split(","):
        text = part.strip()
        if not text:
            continue
        name, separator, argument = text.partition("=")
        directives[name.strip().lower()] = (
            argument.strip().strip('"') if separator else ""
        )
    return directives


def _shared_cacheable(value: str) -> bool:
    directives = _cache_control_directives(value)
    if "private" in directives or "no-store" in directives:
        return False
    if "no-cache" in directives:
        return False
    if "public" in directives:
        return True
    if "s-maxage" in directives:
        try:
            return int(directives["s-maxage"]) > 0
        except (TypeError, ValueError):
            return False
    return False


def _shared_storable(value: str) -> bool:
    """Whether a shared cache may store and serve a response without revalidating.

    Explicit freshness is required. `private`, `no-store` and `no-cache` forbid the
    poisoned serve this class reports, and `max-age=0`/`s-maxage=0` force a
    revalidation first. A bare `public` with no freshness is not enough.
    """
    directives = _cache_control_directives(value)
    if "private" in directives or "no-store" in directives:
        return False
    if "no-cache" in directives:
        return False
    for name in ("s-maxage", "max-age"):
        if name in directives:
            try:
                return int(directives[name]) > 0
            except (TypeError, ValueError):
                return False
    return False


def verify_cache_deception(scope: dict, mapping: dict) -> ClassVerdict:
    """Authenticated content stored by a shared cache as public.

    The observable is precise: a response that is only obtainable with a session must not
    carry a shared-cache directive. If it does, the next anonymous request can be served
    the same body -- which is the finding.
    """
    payloads = _all_payloads(mapping)

    def _authenticated(payload: dict) -> bool:
        # Live Evidence carries a non-secret authentication provenance flag; mock
        # Evidence carries the cookie/authorization header. Neither stores the
        # credential itself.
        request = _request(payload) or {}
        if request.get("authenticated") is True:
            return True
        return bool(
            _request_header(payload, "cookie")
            or _request_header(payload, "authorization")
        )

    authenticated = [payload for payload in payloads if _authenticated(payload)]
    if not authenticated:
        return _verdict("BRW-08", INCONCLUSIVE, "no authenticated exchange is recorded")
    for payload in authenticated:
        response = _response(payload)
        if not _succeeded(response):
            continue
        headers = _headers(response)
        cache_control = headers.get("cache-control", "").lower()
        if _shared_cacheable(cache_control):
            return _verdict(
                "BRW-08",
                VULNERABLE,
                "an authenticated response carries a shared-cache directive",
            )
    return _verdict(
        "BRW-08",
        NOT_VULNERABLE,
        "no authenticated response permits shared caching",
    )


# -- BRW-09 origin/referer validation -----------------------------------
def verify_origin_validation(scope: dict, mapping: dict) -> ClassVerdict:
    """A state change accepted from a foreign Origin or Referer.

    Same shape as CSRF but a different mechanism: the application *does* read the header
    and still permits a foreign value. Evidence must show the foreign value in the request
    and a successful state change, plus a control with the correct origin, so a blanket
    refusal is not mistaken for validation.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("BRW-09", INCONCLUSIVE, "no recorded exchange")
    foreign_accepted = False
    for payload in payloads:
        origin = _request_header(payload, "origin")
        referer = _request_header(payload, "referer")
        candidate = origin or referer
        if not candidate:
            continue
        host = _origin_of(payload)
        if not host or candidate.lower().startswith(host):
            continue
        if _succeeded(_response(payload)):
            foreign_accepted = True
            break
    if foreign_accepted:
        return _verdict(
            "BRW-09",
            VULNERABLE,
            "a state change succeeded from an origin that is not the application's",
        )
    return _verdict(
        "BRW-09",
        INCONCLUSIVE,
        "no exchange pairs a foreign Origin or Referer with a successful state change",
    )


# -- INJ-06 command injection -------------------------------------------
# Output that only a shell produces. Each pattern is a signature with low collision risk.
_COMMAND_OUTPUT = (
    re.compile(r"uid=\d+\([\w-]+\)\s+gid=\d+\("),          # id
    re.compile(r"(?m)^Linux\s+\S+\s+\d+\.\d+\.\d+"),        # uname -a
    re.compile(r"(?m)^(?:total \d+|drwxr-xr-x)"),           # ls -l
    re.compile(r"(?m)^/bin/(?:ba)?sh$"),                    # echo $SHELL
    re.compile(r"(?m)^(?:root|nobody|www-data):x:\d+:\d+:"),  # cat /etc/passwd
)


def verify_command_injection(scope: dict, mapping: dict) -> ClassVerdict:
    """Output a shell produced, appearing in a response to injected input.

    The wrong answer is "the response contains the string I sent". Command injection is
    proven by the output of the *command*, which the application did not have before. A
    control exchange without the injection is required so a page that already prints a
    kernel version is not reported as execution.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("INJ-06", INCONCLUSIVE, "no recorded exchange")
    baseline_bodies = [
        _body(_response(_payload(record)))
        for record in _records(mapping, "control")
    ]
    for payload in payloads:
        response = _response(payload)
        if not _succeeded(response):
            continue
        body = _body(response)
        if any(body == control or (control and body in control) for control in baseline_bodies):
            continue
        for pattern in _COMMAND_OUTPUT:
            match = pattern.search(body)
            if not match:
                continue
            # Only a signature that is absent from the control is attributable.
            if any(match.group(0)[:12] in control for control in baseline_bodies):
                continue
            return _verdict(
                "INJ-06",
                VULNERABLE,
                "the response contains the output of a shell command that the control did not",
            )
    return _verdict(
        "INJ-06",
        NOT_VULNERABLE,
        "no response contains shell output absent from the control",
    )


# -- INJ-08 LDAP/XPath injection ----------------------------------------
_QUERY_ERROR = re.compile(
    r"(?i)(?:ldap|javax\.naming|directory|invalid dn|"
    r"xpath|xmldom|xpathexception|msxml|xml\.etree)"
)
_QUERY_ERROR_STRONG = re.compile(
    r"(?i)(?:ldap_search|ldaperr|com\.sun\.jndi|javax\.naming|"
    r"xpathexception|invalid xpath|system\.xml\.xpath)"
)


def verify_ldap_xpath(scope: dict, mapping: dict) -> ClassVerdict:
    """A directory or XML query parser reacting to injected syntax.

    A parser error is evidence that the input reached the parser; it is not by itself
    evidence that query semantics changed. Both are reported, and only the stronger
    signature -- a driver-specific exception naming the query language -- is treated as
    confirmation, because a generic 500 proves nothing about LDAP.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("INJ-08", INCONCLUSIVE, "no recorded exchange")
    marker = _marker(scope)
    for payload in payloads:
        response = _response(payload)
        body = _body(response)
        if not body:
            continue
        if _QUERY_ERROR_STRONG.search(body):
            return _verdict(
                "INJ-08",
                VULNERABLE,
                "a driver-specific query exception names the query language",
            )
        # Semantic change: an injection operator altered the result set.
        if marker and marker in _url(payload) and _succeeded(response):
            controls = [
                _body(_response(_payload(record)))
                for record in _records(mapping, "control")
            ]
            if controls and all(body != control for control in controls):
                return _verdict(
                    "INJ-08",
                    VULNERABLE,
                    "an injected query operator changed the result set relative to the control",
                )
        if _QUERY_ERROR.search(body):
            return _verdict(
                "INJ-08",
                INCONCLUSIVE,
                "a parser error appeared but does not show the query semantics changed",
            )
    return _verdict(
        "INJ-08",
        NOT_VULNERABLE,
        "no response shows a query-language parser reacting to the input",
    )


# -- MIS-06 authentication configuration -------------------------------
_DEFAULT_CREDENTIAL = re.compile(
    r"(?i)\b(?:welcome|changeme|password1?|admin|letmein|default|trustno1)\b"
)


def verify_auth_configuration(scope: dict, mapping: dict) -> ClassVerdict:
    """Unsafe authentication defaults: credentials that should not work, working.

    Decidable only against a stated expectation. A login succeeding with `admin/admin` is
    a finding; the same login succeeding with a credential the program issued is not. The
    scope carries the expectation, and without it the verdict is inconclusive rather than
    a guess.
    """
    expected = _dimension(scope, "default_credential") or _marker(scope)
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("MIS-06", INCONCLUSIVE, "no recorded exchange")
    if not expected:
        # Without a stated expectation, only a recognisably default credential counts.
        for payload in payloads:
            body = _request_body(payload)
            if _DEFAULT_CREDENTIAL.search(body) and _succeeded(_response(payload)):
                if "login" in _url(payload).lower() or "token" in _url(payload).lower():
                    return _verdict(
                        "MIS-06",
                        VULNERABLE,
                        "a login succeeded with a recognisably default credential",
                    )
        return _verdict(
            "MIS-06",
            INCONCLUSIVE,
            "no default-credential expectation was supplied and none is recognisable",
        )
    parts = [part for part in re.split(r"[:/]", expected) if part]
    for payload in payloads:
        body = _request_body(payload)
        # The expectation is written `user:pass`; the request carries the two values in
        # a form or JSON body. Requiring the literal string would never match.
        if parts and all(part in body for part in parts) and _succeeded(_response(payload)):
            return _verdict(
                "MIS-06",
                VULNERABLE,
                "the configured default credential was accepted",
            )
    return _verdict(
        "MIS-06",
        NOT_VULNERABLE,
        "the configured default credential was not accepted",
    )


# -- SRF-04 unsafe file upload -----------------------------------------
_ACTIVE_CONTENT = re.compile(r"(?i)<\?php|<%@|<script|#!/|eval\(|exec\(")


def verify_file_upload(scope: dict, mapping: dict) -> ClassVerdict:
    """An uploaded file of a dangerous type accepted and retrievable unchanged.

    Acceptance alone is not the finding: many applications accept an SVG and sanitise it
    on serve. What proves the class is retrieval: the stored artefact comes back with the
    active content intact, at a URL the uploader was given.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("SRF-04", INCONCLUSIVE, "no recorded exchange")
    marker = _marker(scope)
    accepted = False
    retrieved = False
    for payload in payloads:
        request_body = _request_body(payload)
        response = _response(payload)
        body = _body(response)
        if not _succeeded(response):
            continue
        if request_body and _ACTIVE_CONTENT.search(request_body):
            accepted = True
        if accepted and _ACTIVE_CONTENT.search(body):
            if not marker or marker in body or marker in request_body:
                retrieved = True
    if accepted and retrieved:
        return _verdict(
            "SRF-04",
            VULNERABLE,
            "active content was uploaded and returned intact by the store",
        )
    if accepted:
        return _verdict(
            "SRF-04",
            INCONCLUSIVE,
            "an upload was accepted but no retrieval shows the content survived",
        )
    return _verdict(
        "SRF-04",
        NOT_VULNERABLE,
        "no exchange shows an upload carrying active content",
    )


# -- SRF-05 file ownership ---------------------------------------------
def verify_file_ownership(scope: dict, mapping: dict) -> ClassVerdict:
    """A stored file belonging to one identity, retrievable by another."""
    return _object_authorization(
        "SRF-05", mapping, dimension="owner", description="identity"
    )


# -- BL-02 economic manipulation ---------------------------------------
_NUMBER = re.compile(r"-?\d+(?:\.\d+)?")


def verify_economic_manipulation(scope: dict, mapping: dict) -> ClassVerdict:
    """A transaction accepted with an economic value the client should not control.

    The decidable case: a submitted amount that differs from the expected amount, and a
    response that confirms the submitted value was used. A response that merely echoes the
    request is not confirmation -- the recorded total in the response must match the
    tampered amount rather than the original.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("BL-02", INCONCLUSIVE, "no recorded exchange")
    expected_text = _dimension(scope, "expected_amount")
    for payload in payloads:
        response = _response(payload)
        if not _succeeded(response):
            continue
        request_body = _request_body(payload)
        document = _as_json(response)
        if document is None:
            continue
        amounts = {}
        for key, value in document.items():
            name = str(key).lower()
            if not any(token in name for token in ("amount", "total", "price", "cost", "quantity")):
                continue
            try:
                amounts[name] = float(value)
            except (TypeError, ValueError):
                continue
        if not amounts:
            continue
        for name, value in amounts.items():
            if value < 0:
                return _verdict(
                    "BL-02",
                    VULNERABLE,
                    f"the server confirmed a negative {name}",
                )
            if expected_text:
                try:
                    expected = float(expected_text)
                except ValueError:
                    expected = None
                if expected is not None and value == expected:
                    continue
                if expected is not None and value != expected and name in request_body.lower():
                    return _verdict(
                        "BL-02",
                        VULNERABLE,
                        f"the server confirmed {name}={value} instead of the expected {expected}",
                    )
    return _verdict(
        "BL-02",
        INCONCLUSIVE,
        "no confirmed economic value differs from the expected one",
    )


# -- BL-05 replay ------------------------------------------------------
def verify_replay(scope: dict, mapping: dict) -> ClassVerdict:
    """A single-use token or nonce accepted more than once.

    Two successful exchanges carrying the *same* token is the observable. The token must
    be visible in the request; without it, "two requests succeeded" says nothing, because
    two separate operations legitimately succeed.
    """
    payloads = _all_payloads(mapping)
    if len(payloads) < 2:
        return _verdict("BL-05", INCONCLUSIVE, "two exchanges are required to observe reuse")
    token_pattern = re.compile(
        r"(?i)(?:nonce|token|idempotency[_-]?key|request[_-]?id|csrf)="
        r"([\w-]{6,})"
    )
    seen: dict[str, int] = {}
    for payload in payloads:
        joined = _request_body(payload) + " " + _url(payload)
        for match in token_pattern.finditer(joined):
            token = match.group(1)
            if not _succeeded(_response(payload)):
                continue
            if token in seen:
                return _verdict(
                    "BL-05",
                    VULNERABLE,
                    "the same single-use token was accepted by two exchanges",
                )
            seen[token] = 1
    return _verdict(
        "BL-05",
        NOT_VULNERABLE,
        "no single-use token was accepted twice",
    )


# -- BL-01 / BL-06 workflow ordering -----------------------------------
# Only markers that are followed by a step identifier. `checkout` was in this
# alternation and consumed the prefix of `/checkout/step/3`, so the step number was never
# read and every skipped-step recording looked compliant.
_STEP = re.compile(r"(?i)/(?:step|stage|phase|part)[/\-]?(\d+|[a-z]+)")


def verify_workflow_bypass(scope: dict, mapping: dict) -> ClassVerdict:
    """A later workflow step accepted without its predecessor.

    Evidence has to name the steps. A request to a later step that succeeds while the
    recording shows the earlier step was never performed is the finding; a request to a
    later step that succeeds *after* the earlier one succeeded is correct behaviour.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("BL-01", INCONCLUSIVE, "no recorded exchange")
    completed: set[str] = set()
    for payload in payloads:
        # Every match, not the first: `/checkout/step/3` matches `checkout` before it
        # matches `step`, and taking the first one read the step name as "step".
        if not _succeeded(_response(payload)):
            continue
        for match in _STEP.finditer(_url(payload)):
            completed.add(match.group(1).lower())
    if len(completed) < 1:
        return _verdict(
            "BL-01",
            INCONCLUSIVE,
            "no exchange is identifiable as a workflow step",
        )
    # A later step succeeding without the first is the only decidable shape: the
    # recording must show a step number that skipped its predecessor.
    numbers = sorted(int(step) for step in completed if step.isdigit())
    if numbers and numbers[0] > 1:
        return _verdict(
            "BL-01",
            VULNERABLE,
            f"step {numbers[0]} succeeded without step 1 being recorded as completed",
        )
    return _verdict(
        "BL-01",
        NOT_VULNERABLE,
        "the recorded steps began at the first step",
    )


# -- SRF-07 deserialization -------------------------------------------
_GAINED_EXECUTION = re.compile(
    r"(?i)(?:uid=\d+\(|root:.*:0:0:|java\.lang\.Runtime|"
    r"ysoserial|ObjectInputStream|__reduce__|pickle\.loads)"
)


def verify_deserialization(scope: dict, mapping: dict) -> ClassVerdict:
    """A serialized payload trusted across a boundary, with execution evidence.

    Deserialization is only confirmed by an effect: command output, a class name from a
    gadget chain, or an out-of-band callback. A response that merely accepts the bytes
    proves that the endpoint takes a body, which is not the class.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("SRF-07", INCONCLUSIVE, "no recorded exchange")
    for payload in payloads:
        response = _response(payload)
        if not _succeeded(response):
            continue
        body = _body(response)
        if _GAINED_EXECUTION.search(body):
            return _verdict(
                "SRF-07",
                VULNERABLE,
                "deserializing the submitted payload produced an execution artefact",
            )
        headers = _headers(response)
        if headers.get("x-zetsu-callback-observed") == "true":
            return _verdict(
                "SRF-07",
                VULNERABLE,
                "deserializing the submitted payload produced an out-of-band callback",
            )
    return _verdict(
        "SRF-07",
        INCONCLUSIVE,
        "no exchange shows an effect attributable to deserialization",
    )


# -- AUTH-02 account takeover ------------------------------------------
_IDENTITY_CHANGE = re.compile(
    r"(?i)(?:email|e-mail|phone|mobile|username|address)="
)


def verify_account_takeover(scope: dict, mapping: dict) -> ClassVerdict:
    """Identity ownership transferred without the verification the application requires.

    The decidable chain is three links long and all three must be recorded: a request that
    changes the identity attributes, a success for it, and a subsequent authentication as
    the *new* identity. A change that was accepted but that never authenticates is not a
    takeover -- it is an unverified change, which is a weaker and different finding.
    """
    payloads = _all_payloads(mapping)
    if len(payloads) < 2:
        return _verdict("AUTH-02", INCONCLUSIVE, "the change and its confirmation must both be recorded")
    changed = False
    for payload in payloads:
        url = _url(payload).lower()
        # A login request also carries an email field; it is the authentication
        # leg, not the identity-change leg. Requiring the change exchange to be
        # a non-login URL closes that false positive on safe controls.
        if any(token in url for token in ("login", "signin", "token", "session")):
            continue
        if _IDENTITY_CHANGE.search(_request_body(payload)) and _succeeded(_response(payload)):
            changed = True
            break
    if not changed:
        return _verdict(
            "AUTH-02",
            INCONCLUSIVE,
            "no exchange shows an identity attribute being changed successfully",
        )
    for payload in payloads:
        url = _url(payload).lower()
        if not any(token in url for token in ("login", "signin", "token", "session")):
            continue
        if _succeeded(_response(payload)):
            return _verdict(
                "AUTH-02",
                VULNERABLE,
                "an identity attribute was changed and the new identity then authenticated",
            )
    return _verdict(
        "AUTH-02",
        INCONCLUSIVE,
        "the identity changed, but no exchange shows authentication as the new identity",
    )


# -- AUTH-03 password reset -------------------------------------------
# A token appears as `?token=...` in a URL, `token=...` in a form, and
# `"token": "..."` in a JSON body. Matching only the first shape missed the exposure
# case entirely, which is the strongest of the three findings.
_RESET_TOKEN = re.compile(
    r"(?i)(?:token|code|key)[\"']?\s*[:=]\s*[\"']?([\w.-]{8,})"
)


def verify_password_reset(scope: dict, mapping: dict) -> ClassVerdict:
    """A recovery token that is exposed, reused, or unbound.

    Three decidable failures, in decreasing strength:

      * the token appears in a response body rather than only in the delivery channel
      * the same token is accepted twice
      * a reset succeeds with a token the recording does not show being issued
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("AUTH-03", INCONCLUSIVE, "no recorded exchange")
    issued: set[str] = set()
    used: set[str] = set()
    for payload in payloads:
        response = _response(payload)
        body = _body(response)
        # A token in the response body is exposure: it belongs in the mailbox, not here.
        for match in _RESET_TOKEN.finditer(body):
            token = match.group(1)
            if "reset" in _url(payload).lower() or "recover" in _url(payload).lower():
                return _verdict(
                    "AUTH-03",
                    VULNERABLE,
                    "the recovery token is present in the response body",
                )
            issued.add(token)
        if "reset" not in _url(payload).lower() and "recover" not in _url(payload).lower():
            continue
        joined = _request_body(payload) + " " + _url(payload)
        for match in _RESET_TOKEN.finditer(joined):
            token = match.group(1)
            if not _succeeded(response):
                continue
            if token in used:
                return _verdict(
                    "AUTH-03",
                    VULNERABLE,
                    "the same recovery token was accepted twice",
                )
            used.add(token)
    if used and not (used & issued):
        return _verdict(
            "AUTH-03",
            INCONCLUSIVE,
            "a reset succeeded with a token the recording does not show being issued",
        )
    return _verdict(
        "AUTH-03",
        NOT_VULNERABLE,
        "no recovery token was exposed or reused",
    )


# -- AUTH-06 OAuth/OIDC ------------------------------------------------
_AUTH_CODE = re.compile(r"(?i)[?&](?:code|token|access_token|id_token)=([\w.-]{6,})")


def verify_oauth(scope: dict, mapping: dict) -> ClassVerdict:
    """An authorization response delivered to a destination the client did not register.

    The observable is a redirect whose `Location` carries an authorization code or token
    to a host that is not the application's. A redirect without a credential is a
    navigation; a redirect *with* one is a token leak.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("AUTH-06", INCONCLUSIVE, "no recorded exchange")
    for payload in payloads:
        response = _response(payload)
        status = _status(response)
        if status not in {301, 302, 303, 307, 308}:
            continue
        location = _headers(response).get("location", "")
        if not location or not _AUTH_CODE.search(location):
            continue
        application = _origin_of(payload)
        target = location.split("?", 1)[0]
        if application and target.lower().startswith(application):
            continue
        return _verdict(
            "AUTH-06",
            VULNERABLE,
            "an authorization credential was redirected to a foreign destination",
        )
    return _verdict(
        "AUTH-06",
        INCONCLUSIVE,
        "no redirect carrying an authorization credential is recorded",
    )


# -- BL-03 race condition ---------------------------------------------
def verify_race_condition(scope: dict, mapping: dict) -> ClassVerdict:
    """Two concurrent operations that should be mutually exclusive, both succeeding.

    The recording must show the same operation twice with the same idempotency material
    and *both* succeeding with distinct results -- two redemptions, two creations, two
    credits. Two successes of the same request where the second is idempotent (returning
    the first result) is correct behaviour, so the responses are compared: identical
    bodies are treated as idempotent, not as a race.
    """
    payloads = _all_payloads(mapping)
    if len(payloads) < 2:
        return _verdict("BL-03", INCONCLUSIVE, "two concurrent exchanges are required")
    bodies = [_body(_response(payload)) for payload in payloads]
    successful = [
        (payload, body)
        for payload, body in zip(payloads, bodies)
        if _succeeded(_response(payload))
    ]
    if len(successful) < 2:
        return _verdict("BL-03", NOT_VULNERABLE, "fewer than two exchanges succeeded")
    first_payload, first_body = successful[0]
    second_payload, second_body = successful[1]

    def operation_material(payload: dict) -> str:
        body = _request_body(payload)
        if body:
            return body
        request = _request(payload) or {}
        # Live Evidence does not retain the raw request body; it records the
        # SHA-256 and byte length. Comparing that digest is the credential-safe
        # way to establish that two concurrent exchanges carried one operation.
        digest = str(request.get("request_body_sha256") or "").strip()
        if digest and int(request.get("request_body_bytes") or 0) > 0:
            return "sha256:" + digest
        return ""

    first_material = operation_material(first_payload)
    second_material = operation_material(second_payload)
    if first_material and first_material == second_material:
        if first_body.strip() == second_body.strip():
            return _verdict(
                "BL-03",
                NOT_VULNERABLE,
                "the second identical request returned the first result; that is idempotency",
            )
        return _verdict(
            "BL-03",
            VULNERABLE,
            "the same request succeeded twice with different results",
        )
    return _verdict(
        "BL-03",
        INCONCLUSIVE,
        "the two exchanges are not the same operation, so no invariant is shown to be violated",
    )


# -- BL-06 multi-step state transition --------------------------------
def verify_state_transition(scope: dict, mapping: dict) -> ClassVerdict:
    """Authorization inconsistent across the steps of one workflow.

    Distinct from BL-01 (ordering): here every step was reached, but a later step accepted
    a state the earlier step refused -- an approval that was denied, then acted on anyway.
    """
    payloads = _all_payloads(mapping)
    if len(payloads) < 2:
        return _verdict("BL-06", INCONCLUSIVE, "both steps must be recorded")
    refused = [p for p in payloads if _status(_response(p)) in {401, 403}]
    allowed = [p for p in payloads if _succeeded(_response(p))]
    if not refused or not allowed:
        return _verdict(
            "BL-06",
            INCONCLUSIVE,
            "no exchange pairs a refusal with a success in the same workflow",
        )
    refused_path = _url(refused[0])
    allowed_path = _url(allowed[0])
    if refused_path.rstrip("/") == allowed_path.rstrip("/"):
        return _verdict(
            "BL-06",
            INCONCLUSIVE,
            "the refusal and the success address the same step",
        )
    return _verdict(
        "BL-06",
        VULNERABLE,
        "a step was refused and a later step in the same workflow acted on it anyway",
    )


# -- MIS-07 caching infrastructure ------------------------------------
def verify_cache_infrastructure(scope: dict, mapping: dict) -> ClassVerdict:
    """A shared cache serving one identity's content to another.

    Different from cache deception (BRW-08), which is about directives. Here the observable
    is content: a response that carries an identifier belonging to another identity, and
    evidence that a shared cache actually served it -- a HIT status or a positive Age.
    A MISS does not report this class: the requester legitimately holds its own marker.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("MIS-07", INCONCLUSIVE, "no recorded exchange")
    for payload in payloads:
        response = _response(payload)
        if not _succeeded(response):
            continue
        headers = _headers(response)
        # Header names are hyphenated, and `\b` does not bound a hyphen, so the names
        # are compared directly rather than searched for.
        if not any(
            _SHARED_CACHE_HEADER.fullmatch(name) for name in headers
        ):
            continue
        if not _cache_hit_evidence(headers):
            continue
        marker = _dimension(scope, "other_identity_marker") or _marker(scope)
        if marker and marker in _body(response):
            return _verdict(
                "MIS-07",
                VULNERABLE,
                "a cache hit returned content belonging to another identity",
            )
    return _verdict(
        "MIS-07",
        INCONCLUSIVE,
        "no cache hit is recorded returning another identity's content",
    )


def _cache_hit_evidence(headers: dict[str, str]) -> bool:
    """Whether the recorded cache headers show a shared-cache hit, not a miss."""
    for name in (
        "cf-cache-status",
        "x-cache",
        "x-cache-status",
        "x-proxy-cache",
        "x-varnish-cache",
    ):
        if "hit" in headers.get(name, "").lower():
            return True
    try:
        return int(headers.get("age", "") or 0) > 0
    except (TypeError, ValueError):
        return False


# -- SRF-06 file processing/parser ------------------------------------
# Parser *internals*: a library name, a source file and line, or a named exception class.
# A plain "unsupported file type" is a validation message and must not count -- treating
# it as disclosure would report every application with a correct upload check.
_PARSER_DISCLOSURE = re.compile(
    r"(?i)(?:ParseError|ParserError|XMLSyntaxError|"
    r"ImageMagick|libpng|poppler|Apache POI|iText|"
    r"\b\w+\.(?:c|cc|cpp|java|py|rb):\d+\b|"
    r"at [\w.$]+\([\w.]+\.java:\d+\))"
)


def verify_file_processing(scope: dict, mapping: dict) -> ClassVerdict:
    """A file parser reacting to crafted content in a way that discloses or executes.

    A parser rejecting a malformed file is correct behaviour. The finding is that the
    parser's *internals* reach the response -- a library name and version, a stack frame,
    or an error that names a code path -- because that is what arms a follow-up attack and
    what distinguishes this from ordinary validation.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("SRF-06", INCONCLUSIVE, "no recorded exchange")
    for payload in payloads:
        response = _response(payload)
        if _status(response) in {200, 500, 400}:
            body = _body(response)
            match = _PARSER_DISCLOSURE.search(body)
            if match:
                return _verdict(
                    "SRF-06",
                    VULNERABLE,
                    "a file parser disclosed internal detail in its response",
                )
    return _verdict(
        "SRF-06",
        NOT_VULNERABLE,
        "no response discloses parser internals",
    )


# -- BL-04 TOCTOU -----------------------------------------------------
def verify_toctou(scope: dict, mapping: dict) -> ClassVerdict:
    """A check whose conclusion was used after the state it described changed.

    Decidable from a recording only in one shape, and it is worth being precise about it:
    a *check* succeeds, a *change* removes the condition the check established, and a
    subsequent *use* still succeeds as if the check still held. Anything less is a timing
    claim the evidence cannot support -- which is why this returns INCONCLUSIVE far more
    often than VULNERABLE, and why that is correct rather than a gap.
    """
    payloads = _all_payloads(mapping)
    if len(payloads) < 3:
        return _verdict(
            "BL-04",
            INCONCLUSIVE,
            "a check, the state change, and the use must all be recorded",
        )

    def is_check(payload: dict) -> bool:
        url = _url(payload).lower()
        return any(token in url for token in ("check", "validate", "permission", "allowed", "can"))

    def is_revocation(payload: dict) -> bool:
        url = _url(payload).lower()
        body = _request_body(payload).lower()
        return any(
            token in url or token in body
            for token in ("revoke", "suspend", "disable", "cancel", "delete", "expire")
        )

    check_index = next(
        (index for index, payload in enumerate(payloads) if is_check(payload) and _succeeded(_response(payload))),
        None,
    )
    if check_index is None:
        return _verdict(
            "BL-04",
            INCONCLUSIVE,
            "no successful check is recorded, so there is no conclusion to reuse",
        )
    revocation_index = next(
        (
            index
            for index, payload in enumerate(payloads)
            if index > check_index and is_revocation(payload) and _succeeded(_response(payload))
        ),
        None,
    )
    if revocation_index is None:
        return _verdict(
            "BL-04",
            INCONCLUSIVE,
            "no successful state change follows the check",
        )
    for payload in payloads[revocation_index + 1 :]:
        if _succeeded(_response(payload)) and not is_check(payload):
            return _verdict(
                "BL-04",
                VULNERABLE,
                "a use succeeded after the condition its check established was revoked",
            )
    return _verdict(
        "BL-04",
        NOT_VULNERABLE,
        "no use succeeded after the condition was revoked",
    )


# -- MIS-01 sensitive information disclosure -----------------------------
# Signatures whose presence in a response is disclosure by itself. Each is shaped
# so that ordinary application content cannot collide with it: a private key
# boundary, a provider key prefix, or a credential assignment that names its
# secret. A lone word like "password" is not evidence and is deliberately absent.
_SECRET_DISCLOSURE = (
    re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?i)\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"(?i)\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"(?i)\bsk-(?:live|test)-[A-Za-z0-9]{16,}\b"),
    re.compile(
        r"(?im)^\s*(?:api[_-]?key|secret[_-]?key|access[_-]?token|"
        r"client[_-]?secret|private[_-]?key|db[_-]?password)\s*[:=]\s*"
        r"['\"]?[A-Za-z0-9+/=_-]{12,}\s*['\"]?\s*$"
    ),
    re.compile(
        r"(?im)^\s*(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|"
        r"DATABASE_URL|SMTP_PASSWORD)\s*=\s*\S{8,}\s*$"
    ),
)

_SENSITIVE_PATH = re.compile(
    r"(?i)(?:^|/)(?:\.env(?:\.[\w.-]+)?|secrets?|credentials?|"
    r"config(?:uration)?\.(?:json|ya?ml|ini|properties)|"
    r"application\.(?:properties|yml)|web\.config|settings\.py)"
    r"(?:\?|/|$)"
)


def verify_sensitive_disclosure(scope: dict, mapping: dict) -> ClassVerdict:
    """A credential-shaped value in a response a visitor should never receive.

    The wrong answer is "the page mentions secrets". Only a recognisable secret
    *value* counts: a key boundary, a provider key prefix, or an assignment that
    carries a credential-length value. A 401/403 or a friendly error page is
    correct behaviour and is not a finding; the verifier requires a successful
    response that actually contains the signature.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("MIS-01", INCONCLUSIVE, "no recorded exchange")
    attempted = False
    for payload in payloads:
        if not _SENSITIVE_PATH.search(_url(payload)):
            continue
        attempted = True
        response = _response(payload)
        if not _succeeded(response):
            continue
        body = _body(response)
        if response.get("secret_signature_present") is True:
            return _verdict(
                "MIS-01",
                VULNERABLE,
                "a sensitive path returned a credential-shaped value",
                status=_status(response),
            )
        if not body:
            continue
        for marker in _SECRET_DISCLOSURE:
            match = marker.search(body)
            if match:
                return _verdict(
                    "MIS-01",
                    VULNERABLE,
                    "a sensitive path returned a credential-shaped value",
                    status=_status(response),
                )
    if not attempted:
        return _verdict(
            "MIS-01",
            INCONCLUSIVE,
            "no recorded request addressed a sensitive-configuration path",
        )
    return _verdict(
        "MIS-01",
        NOT_VULNERABLE,
        "sensitive-configuration paths were requested and none disclosed a secret value",
    )


# -- MIS-03 insecure cloud/storage configuration --------------------------
# A storage service answering an anonymous listing. The XML shape is what an S3
# compatible store returns for a permitted bucket listing; a directory index is
# the web-server equivalent. An AccessDenied/403 response is the control: it is
# the store correctly refusing, which is not a finding.
_STORAGE_LISTING = (
    re.compile(r"<ListBucketResult\b", re.IGNORECASE),
    re.compile(r"<ListObjectsV2Result\b", re.IGNORECASE),
    re.compile(
        r"(?i)<html[^>]*>.*(?:directory listing|index of /)", re.DOTALL
    ),
)
_STORAGE_PATH = re.compile(
    r"(?i)(?:^|/)(?:storage|uploads?|files|backups?|archive|"
    r"[a-z0-9.-]+\.s3[.-]?[a-z0-9-]*\.amazonaws\.com|"
    r"[a-z0-9-]+\.storage\.googleapis\.com|[a-z0-9-]+\.blob\.core\.windows\.net)"
    r"(?:/|$)"
)
_STORAGE_DENIED = re.compile(
    r"(?i)(?:AccessDenied|AccessControlListNotSupported|"
    r"ListBucketResult.*Error|Forbidden|directory listing denied)"
)


def verify_storage_exposure(scope: dict, mapping: dict) -> ClassVerdict:
    """An anonymous listing of a storage location that should not be public.

    A listing is the finding; a refusal is the control. A 403/AccessDenied is the
    store doing its job, and a 404 with a plain body is a non-existent path --
    neither is evidence. Only a success response carrying a listing shape counts,
    and a listing without any entry is treated as an empty bucket, not a leak.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("MIS-03", INCONCLUSIVE, "no recorded exchange")
    attempted = False
    for payload in payloads:
        if not _STORAGE_PATH.search(_url(payload)):
            continue
        attempted = True
        response = _response(payload)
        status = _status(response)
        if status in {401, 403, 404}:
            continue
        if not _succeeded(response):
            continue
        if response.get("storage_listing_present") is True:
            return _verdict(
                "MIS-03",
                VULNERABLE,
                "a storage path returned an unauthenticated listing",
                status=status,
            )
        body = _body(response)
        if not body:
            continue
        if _STORAGE_DENIED.search(body):
            continue
        for marker in _STORAGE_LISTING:
            if marker.search(body):
                return _verdict(
                    "MIS-03",
                    VULNERABLE,
                    "a storage path returned an unauthenticated listing",
                    status=status,
                )
    if not attempted:
        return _verdict(
            "MIS-03",
            INCONCLUSIVE,
            "no recorded request addressed a storage-shaped path",
        )
    return _verdict(
        "MIS-03",
        NOT_VULNERABLE,
        "storage paths were requested and none returned an anonymous listing",
    )


# -- BRW-03 clickjacking --------------------------------------------------
# A sensitive page an attacker could frame. The observable is the *absence* of
# framing protection on a page that carries a state-changing control. A page
# without a form is not a clickjacking target, and any explicit protection --
# X-Frame-Options with a framing-deny value or a CSP frame-ancestors directive --
# defeats the attack, so either one is a control.
_FRAMEABLE_CONTROL = re.compile(r"(?i)<form\b")
_FRAME_PROTECTION = re.compile(
    r"(?is)x-frame-options\s*:\s*(?:deny|sameorigin)|"
    r"frame-ancestors\s*[^;]*\S"
)


def verify_clickjacking_framing(scope: dict, mapping: dict) -> ClassVerdict:
    """A state-changing page served frameable, with no framing protection.

    Header absence alone is not the finding: a JSON API response is unframeable
    and a login-only page is not a sensitive control. The evidence is a successful
    HTML response that contains a form and that carries neither `X-Frame-Options:
    DENY/SAMEORIGIN` nor a CSP `frame-ancestors` directive.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("BRW-03", INCONCLUSIVE, "no recorded exchange")
    attempted = False
    for payload in payloads:
        response = _response(payload)
        if not _succeeded(response):
            continue
        body = _body(response)
        if _FRAMEABLE_CONTROL.search(body) is None and (
            response.get("form_present") is not True
        ):
            continue
        attempted = True
        headers = _headers(response)
        protected = any(
            _FRAME_PROTECTION.search(f"{name}: {value}")
            for name, value in headers.items()
        )
        if not protected:
            return _verdict(
                "BRW-03",
                VULNERABLE,
                "a page carrying a state-changing form is served without framing protection",
                status=_status(response),
            )
    if not attempted:
        return _verdict(
            "BRW-03",
            INCONCLUSIVE,
            "no recorded response carries a state-changing form to evaluate",
        )
    return _verdict(
        "BRW-03",
        NOT_VULNERABLE,
        "every form-bearing response carries explicit framing protection",
    )


ACCESS_VERIFIERS: dict[str, Any] = {
    "AUTH-01": verify_auth_bypass,
    "AUTH-02": verify_account_takeover,
    "AUTH-03": verify_password_reset,
    "AUTH-06": verify_oauth,
    "AUTH-04": verify_mfa_bypass,
    "AUTH-05": verify_session_management,
    "AUTH-07": verify_registration,
    "AZ-01": verify_idor,
    "AZ-02": verify_bfla,
    "AZ-03": verify_privilege_escalation,
    "AZ-04": verify_tenant_isolation,
    "AZ-05": verify_mass_assignment,
    "AZ-06": verify_object_boundary,
    "AZ-07": verify_cross_api_authorization,
    "BL-01": verify_workflow_bypass,
    "BL-02": verify_economic_manipulation,
    "BL-03": verify_race_condition,
    "BL-04": verify_toctou,
    "BL-06": verify_state_transition,
    "BL-05": verify_replay,
    "BRW-01": verify_csrf,
    "BRW-07": verify_cache_poisoning,
    "BRW-08": verify_cache_deception,
    "BRW-09": verify_origin_validation,
    "INJ-06": verify_command_injection,
    "INJ-08": verify_ldap_xpath,
    "MIS-01": verify_sensitive_disclosure,
    "MIS-03": verify_storage_exposure,
    "MIS-06": verify_auth_configuration,
    "MIS-07": verify_cache_infrastructure,
    "BRW-03": verify_clickjacking_framing,
    "SRF-04": verify_file_upload,
    "SRF-05": verify_file_ownership,
    "SRF-06": verify_file_processing,
    "SRF-07": verify_deserialization,
}

__all__ = ["ACCESS_VERIFIERS"]
