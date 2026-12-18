"""Class verifiers: one registry, many real checks over recorded evidence.

Every verifier answers the same question in the same way: given a claim's precise
scope and the exchanges that were actually recorded, what did the response prove?

The contract
------------

    verifier(scope: dict, mapping: dict) -> ClassVerdict

`scope` carries the claim's dimensions (subclass, marker, expected behaviour).
`mapping` carries the recorded exchanges, as produced by `map_attempt_evidence`:
`baseline`, `alternate`, `control`, and `mapped`, each a list of records whose
`_payload` holds the request and response that were observed.

A verifier may only **withhold** a positive. It never grants one the generic evidence
path refused: `verify_claim_evidence` downgrades `reproducible` and
`impact_demonstrated` when `confirms` is false, and that is the only authority it has.

Why a registry rather than a chain of `if`s
-------------------------------------------

The dispatch used to be an if/elif chain of four branches. With fifty-three
subclasses that structure guarantees that a new verifier is either forgotten or
silently routed to the wrong branch. A registry makes the mapping explicit, testable,
and complete: a subclass either has a verifier or it does not, and that fact is
reported rather than implied by falling through.

The three verdicts
-------------------

    VULNERABLE      the response proves the claimed behaviour
    NOT_VULNERABLE  the response proves the behaviour is absent or handled
    INCONCLUSIVE    the exchange cannot decide it

`INCONCLUSIVE` is not a failure. A claim whose Evidence is a plain server exchange
cannot decide a DOM question, and saying so is more useful than a guess.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit


@dataclass(frozen=True)
class ClassVerdict:
    subclass: str
    verdict: str
    confirms: bool
    reason: str
    detail: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "subclass": self.subclass,
            "verdict": self.verdict,
            "confirms": self.confirms,
            "reason": self.reason,
            **self.detail,
        }


VULNERABLE = "VULNERABLE"
NOT_VULNERABLE = "NOT_VULNERABLE"
INCONCLUSIVE = "INCONCLUSIVE"


def _verdict(
    subclass: str,
    verdict: str,
    reason: str,
    **detail: Any,
) -> ClassVerdict:
    return ClassVerdict(
        subclass=subclass,
        verdict=verdict,
        confirms=verdict == VULNERABLE,
        reason=reason,
        detail=detail,
    )


# -- shared accessors ------------------------------------------------------
def _records(mapping: dict, *keys: str) -> list[dict]:
    """Every mapped record, flattened, in a stable order."""
    out: list[dict] = []
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, dict):
            out.append(value)
        elif isinstance(value, list):
            out.extend(item for item in value if isinstance(item, dict))
    return out


def _payload(record: dict) -> dict | None:
    inner = record.get("_payload")
    return inner if isinstance(inner, dict) else None


def _response(payload: dict | None) -> dict | None:
    if not isinstance(payload, dict):
        return None
    response = payload.get("response")
    return response if isinstance(response, dict) else None


def _request(payload: dict | None) -> dict | None:
    if not isinstance(payload, dict):
        return None
    request = payload.get("request")
    return request if isinstance(request, dict) else None


def _body(response: dict | None) -> str:
    if not isinstance(response, dict):
        return ""
    body = response.get("body")
    if isinstance(body, bytes):
        return body.decode("utf-8", errors="replace")
    return body if isinstance(body, str) else ""


def _headers(response: dict | None) -> dict[str, str]:
    if not isinstance(response, dict):
        return {}
    raw = response.get("headers")
    if not isinstance(raw, dict):
        return {}
    return {str(key).lower(): str(value) for key, value in raw.items()}


def _url(payload: dict | None) -> str:
    request = _request(payload)
    return str(request.get("url") or "") if request else ""


def _origin(url: str) -> str:
    try:
        split = urlsplit(url)
    except ValueError:
        return ""
    if not split.scheme or not split.hostname:
        return ""
    port = f":{split.port}" if split.port else ""
    return f"{split.scheme.lower()}://{split.hostname.lower()}{port}"


def _marker(scope: dict) -> str:
    dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
    return str(dimensions.get("synthetic_payload") or dimensions.get("marker") or "")


def _dimension(scope: dict, name: str) -> str:
    dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
    return str(dimensions.get(name) or "")


def _first_payload(mapping: dict) -> dict | None:
    for record in _records(mapping, "baseline", "alternate", "control", "mapped"):
        payload = _payload(record)
        if payload is not None:
            return payload
    return None


def _all_payloads(mapping: dict) -> list[dict]:
    out: list[dict] = []
    for record in _records(mapping, "baseline", "alternate", "control", "mapped"):
        payload = _payload(record)
        if payload is not None:
            out.append(payload)
    return out


def _recorded_oast_callback(mapping: dict) -> dict | None:
    """Return the first correlated OAST callback, if one was recorded.

    `map_attempt_evidence` validates the callback's Engagement, evidence
    provenance and token-to-request correlation before putting it in
    ``oast_callbacks``. The legacy response-header marker is still accepted for
    fixture compatibility, but a live SSRF/XXE confirmation should come from the
    separately stored encrypted callback Evidence.
    """
    if not isinstance(mapping, dict):
        return None
    callbacks = mapping.get("oast_callbacks")
    if isinstance(callbacks, list):
        for item in callbacks:
            if isinstance(item, dict) and item.get("valid", True) is not False:
                return item
    for payload in _all_payloads(mapping):
        headers = _headers(_response(payload))
        if str(headers.get("x-zetsu-callback-observed", "")).lower() == "true":
            return {"source": "response-header"}
    return None


# -- SSTI -----------------------------------------------------------------
_SSTI_EXPECTED = "49"  # {{7*7}}
_SSTI_PAYLOADS = ("{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{7*7}")


def verify_ssti(scope: dict, mapping: dict) -> ClassVerdict:
    """Server-side template injection, decided by arithmetic evaluation.

    The test is observationally clean: send a template expression and look for its
    *result* in the response. A page that renders 49 from `{{7*7}}` evaluated it; a
    page that echoes `{{7*7}}` did not.

    Arithmetic is used rather than a system call because it produces the strongest
    signal with no side effect. A payload that reads a file or runs a command proves
    more, and also changes the target -- which a verifier must not do to decide a
    claim.

    A response containing `49` for an unrelated reason is the false positive this
    guards against: the payload must also appear *unevaluated* in the baseline, or
    the 49 is not attributable to the expression.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("INJ-07", INCONCLUSIVE, "no recorded exchange to evaluate")
    marker = _marker(scope)
    expression = next((p for p in _SSTI_PAYLOADS if p in marker), "")
    if not expression:
        expression = next(
            (
                p
                for payload in payloads
                for p in _SSTI_PAYLOADS
                if p in _url(payload) or p in _body(_response(payload))
            ),
            "",
        )
    if not expression:
        return _verdict(
            "INJ-07",
            INCONCLUSIVE,
            "the claim records no template expression, so evaluation cannot be attributed",
        )
    from urllib.parse import unquote

    baseline_without_expression = [
        _body(_response(_payload(record)))
        for record in _records(mapping, "baseline")
        if expression not in unquote(_url(_payload(record)))
    ]
    baseline_has_expected = any(
        _SSTI_EXPECTED in body for body in baseline_without_expression
    )
    evaluated: list[str] = []
    echoed: list[str] = []
    for payload in payloads:
        body = _body(_response(payload))
        # A payload in a query string arrives percent-encoded. Matching the raw URL
        # would miss `%7B%7B7*7%7D%7D` and report a real evaluation as inconclusive.
        request_url = _url(payload)
        try:
            from urllib.parse import unquote

            decoded_url = unquote(request_url)
        except Exception:
            decoded_url = request_url
        # Echo means the *response* contains the expression; the request always
        # does, so including it here made every evaluation look like an echo.
        if expression in body:
            echoed.append(body)
        elif _SSTI_EXPECTED in body:
            # `49` alone is not evidence: a page can contain that number for its own
            # reasons. It only counts if the recorded request carried the expression,
            # so the result is attributable to what was sent. Without this check the
            # verifier reported a page listing "49 results" as template injection.
            if expression not in decoded_url:
                continue
            evaluated.append(body)
    if evaluated and not echoed:
        if baseline_has_expected:
            return _verdict(
                "INJ-07",
                INCONCLUSIVE,
                "the expected value appears in a baseline request without the "
                "expression, so the evaluation is not attributable",
            )
        return _verdict(
            "INJ-07",
            VULNERABLE,
            f"{expression} produced {_SSTI_EXPECTED} in the response without appearing "
            "unevaluated, so the template engine evaluated it",
            expression=expression,
            expected=_SSTI_EXPECTED,
        )
    if echoed and not evaluated:
        return _verdict(
            "INJ-07",
            NOT_VULNERABLE,
            f"{expression} was reflected verbatim and never evaluated",
            expression=expression,
        )
    return _verdict(
        "INJ-07",
        INCONCLUSIVE,
        "the expression appears both evaluated and unevaluated across the recorded "
        "exchanges, so the observation is not attributable to one context",
        expression=expression,
    )


# -- Path traversal -------------------------------------------------------
# Signatures that only appear if a real file was read. A traversal that returns a
# 404 or the application's own error page is not a finding.
_FILE_SIGNATURES = (
    re.compile(r"root:.*:0:0:"),  # /etc/passwd
    re.compile(r"\[extensions\]", re.IGNORECASE),  # winnt.ini
    re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY"),
    re.compile(r"<\?xml[^>]*\?>\s*<configuration", re.IGNORECASE),  # web.config
)
_TRAVERSAL_PATTERNS = ("../", "..\\", "%2e%2e%2f", "..%2f", "%252e%252e")


def verify_path_traversal(scope: dict, mapping: dict) -> ClassVerdict:
    """Path traversal, decided by whether a file's contents came back.

    A status or a body length proves nothing: many applications return 200 with an
    error page. The only evidence that a traversal succeeded is content that belongs
    to a file outside the served directory, so this looks for signatures that cannot
    be produced by a template.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("SRF-03", INCONCLUSIVE, "no recorded exchange to evaluate")
    attempted = False
    for payload in payloads:
        request = _request(payload) or {}
        surface = _url(payload)
        raw_headers = request.get("headers")
        if isinstance(raw_headers, dict):
            surface += " " + " ".join(
                f"{key}: {value}" for key, value in raw_headers.items()
            )
        lowered = surface.lower()
        if not any(pattern.lower() in lowered for pattern in _TRAVERSAL_PATTERNS):
            continue
        attempted = True
        body = _body(_response(payload))
        for signature in _FILE_SIGNATURES:
            if signature.search(body):
                return _verdict(
                    "SRF-03",
                    VULNERABLE,
                    "a traversal sequence returned content matching a file signature "
                    "outside the served directory",
                    signature=signature.pattern,
                )
    if not attempted:
        return _verdict(
            "SRF-03",
            INCONCLUSIVE,
            "no recorded request contains a traversal sequence, so nothing was tested",
        )
    return _verdict(
        "SRF-03",
        NOT_VULNERABLE,
        "traversal sequences were sent and no file signature came back",
    )


# -- Open redirect --------------------------------------------------------
def verify_open_redirect(scope: dict, mapping: dict) -> ClassVerdict:
    """Open redirect, decided by the Location header.

    A redirect to a path on the same origin is ordinary navigation. Only a Location
    whose origin differs from the request's proves the parameter controls the
    destination.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("BRW-04", INCONCLUSIVE, "no recorded exchange to evaluate")
    external: list[str] = []
    internal: list[str] = []
    for payload in payloads:
        response = _response(payload) or {}
        status = int(response.get("status") or 0)
        headers = _headers(response)
        location = headers.get("location", "")
        if not location:
            continue
        request_origin = _origin(_url(payload))
        target_origin = _origin(location) or (
            _origin(f"{request_origin}{location}") if location.startswith("/") else ""
        )
        if not target_origin:
            # A relative Location stays on the origin by definition.
            internal.append(location)
            continue
        if request_origin and target_origin != request_origin:
            external.append(location)
        elif 300 <= status < 400:
            internal.append(location)
    if external:
        return _verdict(
            "BRW-04",
            VULNERABLE,
            "a redirect placed the client at a different origin than the request",
            location=external[0][:200],
        )
    if internal:
        return _verdict(
            "BRW-04",
            NOT_VULNERABLE,
            "the recorded redirect stayed on the request's own origin",
        )
    return _verdict(
        "BRW-04",
        INCONCLUSIVE,
        "no recorded response carried a Location header, so redirection was not observed",
    )


# -- CORS -----------------------------------------------------------------
def verify_cors(scope: dict, mapping: dict) -> ClassVerdict:
    """CORS misconfiguration, decided by the response headers.

    The dangerous shape is specific: the server echoes an arbitrary Origin *and*
    permits credentials. Either alone is far weaker -- a wildcard without credentials
    cannot read authenticated data, and a reflected origin without credentials needs
    a stolen token anyway.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("BRW-02", INCONCLUSIVE, "no recorded exchange to evaluate")
    reflected_any = False
    reflected_with_credentials = False
    observed: list[str] = []
    for payload in payloads:
        request = _request(payload) or {}
        raw_headers = request.get("headers")
        origin = ""
        if isinstance(raw_headers, dict):
            for key, value in raw_headers.items():
                if str(key).lower() == "origin":
                    origin = str(value)
                    break
        if not origin:
            continue
        headers = _headers(_response(payload))
        allowed = headers.get("access-control-allow-origin", "")
        credentials = headers.get("access-control-allow-credentials", "").lower()
        observed.append(allowed)
        if allowed in {"*", origin}:
            reflected_any = True
        if allowed == origin and credentials == "true":
            reflected_with_credentials = True
    if not observed:
        return _verdict(
            "BRW-02",
            INCONCLUSIVE,
            "no recorded request carried an Origin header, so CORS was not exercised",
        )
    if reflected_with_credentials:
        return _verdict(
            "BRW-02",
            VULNERABLE,
            "the server reflected the request Origin and permitted credentials, so a "
            "foreign page could read authenticated responses",
            observed=observed,
        )
    if reflected_any:
        return _verdict(
            "BRW-02",
            NOT_VULNERABLE,
            "the origin was permitted but credentials were not, which does not expose "
            "authenticated data",
            observed=observed,
        )
    return _verdict(
        "BRW-02",
        NOT_VULNERABLE,
        "no permissive Access-Control-Allow-Origin header was returned",
        observed=observed,
    )


# -- Security headers -----------------------------------------------------
_REQUIRED_HEADERS: dict[str, tuple[str, ...]] = {
    "content-security-policy": (),
    "x-content-type-options": ("nosniff",),
    "x-frame-options": ("deny", "sameorigin"),
    "strict-transport-security": (),
}


def verify_security_headers(scope: dict, mapping: dict) -> ClassVerdict:
    """Missing browser-security headers, decided from the response.

    This is a *weakness* class: absence of a header is evidence of absence, and only
    for a document response. Reporting it for a JSON API would be noise, so a
    non-HTML content type is treated as not applicable rather than vulnerable.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("MIS-04", INCONCLUSIVE, "no recorded exchange to evaluate")
    document_seen = False
    for payload in payloads:
        response = _response(payload) or {}
        headers = _headers(response)
        content_type = headers.get("content-type", "")
        body = _body(response)
        is_document = "html" in content_type or "<html" in body.lower()[:400]
        if not is_document:
            continue
        document_seen = True
        missing = [
            name
            for name, allowed in _REQUIRED_HEADERS.items()
            if name not in headers
            or (allowed and headers.get(name, "").strip().lower() not in allowed)
        ]
        if missing:
            return _verdict(
                "MIS-04",
                VULNERABLE,
                "a document response omitted browser-security headers the policy "
                "expects",
                missing=sorted(missing),
            )
    if not document_seen:
        return _verdict(
            "MIS-04",
            NOT_VULNERABLE,
            "no document response was recorded, so the header policy does not apply",
        )
    return _verdict(
        "MIS-04",
        NOT_VULNERABLE,
        "every recorded document response carried the expected security headers",
    )


# -- Host header ----------------------------------------------------------
def verify_host_header(scope: dict, mapping: dict) -> ClassVerdict:
    """Host header injection, decided by reflection of a forged host.

    Reflecting an attacker-controlled Host into a link, a redirect, or a password-reset
    body is the mechanism behind reset poisoning. Reflection *alone* is not a
    finding -- the important question is whether the forged value reached a
    security-relevant sink. This reports VULNERABLE only when the injected host
    appears in a Location header or in a body that looks like a generated link.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("BRW-06", INCONCLUSIVE, "no recorded exchange to evaluate")
    marker = _marker(scope).strip()
    forged = marker or "zetsu-host-probe.invalid"
    injected_seen = False
    for payload in payloads:
        request = _request(payload) or {}
        raw_headers = request.get("headers")
        sent = ""
        if isinstance(raw_headers, dict):
            for key, value in raw_headers.items():
                if str(key).lower() in {"host", "x-forwarded-host"}:
                    sent = str(value)
                    break
        if forged not in sent:
            continue
        injected_seen = True
        response = _response(payload) or {}
        headers = _headers(response)
        location = headers.get("location", "")
        body = _body(response)
        if forged in location:
            return _verdict(
                "BRW-06",
                VULNERABLE,
                "a forged Host value controlled the redirect destination",
                location=location[:200],
            )
        if forged in body and re.search(r"(?i)href=|action=|<form|reset|verify", body):
            return _verdict(
                "BRW-06",
                VULNERABLE,
                "a forged Host value was reflected into a generated link",
            )
    if not injected_seen:
        return _verdict(
            "BRW-06",
            INCONCLUSIVE,
            "no recorded request carried a forged Host value, so nothing was tested",
        )
    return _verdict(
        "BRW-06",
        NOT_VULNERABLE,
        "the forged Host value reached no redirect or generated link",
    )


# -- HTML injection -------------------------------------------------------
def verify_html_injection(scope: dict, mapping: dict) -> ClassVerdict:
    """HTML injection, decided by whether injected markup was rendered as markup.

    Distinct from XSS on purpose: markup that renders but cannot execute a script is
    an injection, not script execution. The verdict names what was observed.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("INJ-09", INCONCLUSIVE, "no recorded exchange to evaluate")
    marker = _marker(scope)
    if not marker:
        return _verdict(
            "INJ-09",
            INCONCLUSIVE,
            "the claim records no injection marker",
        )
    import html as _html

    for payload in payloads:
        body = _body(_response(payload))
        if not body:
            continue
        if marker in body:
            return _verdict(
                "INJ-09",
                VULNERABLE,
                "injected HTML was returned unescaped in the response body",
                marker=marker[:120],
            )
        if _html.escape(marker) in body:
            return _verdict(
                "INJ-09",
                NOT_VULNERABLE,
                "the injected markup was escaped and rendered as text",
            )
    return _verdict(
        "INJ-09",
        NOT_VULNERABLE,
        "the injection marker did not appear in any recorded response body",
    )


# -- NoSQL injection ------------------------------------------------------
_NOSQL_TRUE = ('{"$ne": null}', '[$ne]=1', '{"$gt": ""}', '[$gt]=')
_NOSQL_FALSE = (
    '{"$eq": "__nope__"}',
    '[$eq]=__nope__',
    '{"$eq": 1}',
    '[$eq]=1',
)


def _response_length(payload: dict | None) -> int | None:
    """The response size the NoSQL differential compares, or None.

    A projected live exchange carries only ``body_length``; mock Evidence carries
    the body. Both use the same comparison without ever requiring the live body.
    A missing or non-2xx response is not a length: treating it as zero made a
    failed probe look like a small response and could confirm the class.
    """
    response = _response(payload) or {}
    status = response.get("status")
    if status is not None:
        try:
            code = int(status)
        except (TypeError, ValueError):
            return None
        if not (200 <= code < 300):
            return None
    value = response.get("body_length")
    if type(value) is int:
        return value
    body = _body(response)
    if not body and status is None:
        return None
    return len(body)


def verify_nosqli(scope: dict, mapping: dict) -> ClassVerdict:
    """NoSQL injection by operator differential.

    Same reasoning as the SQL verifier: a single response proves nothing. What
    distinguishes operator injection is that a query object with a *true* operator
    returns more than the same query with a false one.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("INJ-05", INCONCLUSIVE, "no recorded exchange to evaluate")
    true_lengths: list[int] = []
    false_lengths: list[int] = []
    for payload in payloads:
        surface = _url(payload) + " " + json.dumps(_request(payload) or {})
        is_true = any(token in surface for token in _NOSQL_TRUE)
        is_false = any(token in surface for token in _NOSQL_FALSE)
        if not is_true and not is_false:
            continue
        length = _response_length(payload)
        if length is None:
            return _verdict(
                "INJ-05",
                INCONCLUSIVE,
                "a true/false response is missing or not successful, so the "
                "differential is not attributable",
            )
        if is_true:
            true_lengths.append(length)
        else:
            false_lengths.append(length)
    if not true_lengths or not false_lengths:
        return _verdict(
            "INJ-05",
            INCONCLUSIVE,
            "the differential needs both a true and a false operator in the recorded "
            "requests; at least one was not present",
        )
    true_larger = any(
        true_length > false_length
        for true_length in true_lengths
        for false_length in false_lengths
    )
    if true_larger:
        return _verdict(
            "INJ-05",
            VULNERABLE,
            "a true operator returned a larger response than a false one",
        )
    return _verdict(
        "INJ-05",
        NOT_VULNERABLE,
        "the true operator did not return a larger response than the false one, so "
        "the operator was not evaluated",
    )


# -- SSRF / XXE via callback evidence -------------------------------------
def verify_ssrf(scope: dict, mapping: dict) -> ClassVerdict:
    """SSRF, decided by whether an internal destination was reached.

    Without a callback the honest answer is INCONCLUSIVE. A response that merely
    mentions an internal host proves nothing: the application may have echoed the
    input. What proves SSRF is evidence that a fetch happened -- a callback recorded
    on a listener the verifier controlled, or content that only an internal service
    could produce.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("SRF-01", INCONCLUSIVE, "no recorded exchange to evaluate")
    callback = _recorded_oast_callback(mapping)
    if callback is not None:
        return _verdict(
            "SRF-01",
            VULNERABLE,
            "the controlled OAST listener recorded a request the target made on our behalf",
            callback_id=str(callback.get("callback_id") or ""),
        )
    for payload in payloads:
        response = _response(payload) or {}
        body = _body(response)
        for signature in (
            re.compile(r"ami-id|instance-id|iam/security-credentials"),
            re.compile(r"<(?:html|title)>[^<]*?(?:router|admin panel|internal)", re.I),
        ):
            if signature.search(body):
                return _verdict(
                    "SRF-01",
                    VULNERABLE,
                    "the response contained content only an internal destination would "
                    "produce",
                )
    return _verdict(
        "SRF-01",
        INCONCLUSIVE,
        "no callback or internal-service content was recorded, so a fetch was not "
        "demonstrated",
    )


def verify_xxe(scope: dict, mapping: dict) -> ClassVerdict:
    """XXE, decided by entity resolution evidence.

    Two things prove it: a callback from the parser resolving an external entity, or
    a file's contents appearing where the entity was declared. Echoing the DOCTYPE
    proves nothing.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("SRF-02", INCONCLUSIVE, "no recorded exchange to evaluate")
    sent_entity = False
    callback = _recorded_oast_callback(mapping)
    for payload in payloads:
        request = _request(payload) or {}
        sent = json.dumps(request)
        if (
            request.get("request_body_declares_xml_entity") is not True
            and "<!ENTITY" not in sent
            and "<!DOCTYPE" not in sent
        ):
            continue
        sent_entity = True
        if callback is not None:
            return _verdict(
                "SRF-02",
                VULNERABLE,
                "the controlled OAST listener recorded the parser resolving an external entity",
                callback_id=str(callback.get("callback_id") or ""),
            )
        response = _response(payload) or {}
        body = _body(response)
        for signature in _FILE_SIGNATURES:
            if signature.search(body):
                return _verdict(
                    "SRF-02",
                    VULNERABLE,
                    "an external entity resolved to file content",
                    signature=signature.pattern,
                )
    if not sent_entity:
        return _verdict(
            "SRF-02",
            INCONCLUSIVE,
            "no recorded request declared an external entity, so nothing was tested",
        )
    return _verdict(
        "SRF-02",
        NOT_VULNERABLE,
        "an external entity was declared and no callback or file content came back",
    )


# -- Backup / sensitive file exposure -------------------------------------
# Files whose mere presence is the finding. Matched on the *response body or the
# requested path*, because a backup is often served with a generic content type and a
# directory that 200s on everything would otherwise look vulnerable.
_BACKUP_PATTERNS = (
    re.compile(r"<\?php", re.IGNORECASE),
    re.compile(r"^\s*(?:CREATE TABLE|INSERT INTO|SET FOREIGN_KEY_CHECKS)", re.IGNORECASE | re.MULTILINE),
    re.compile(r"DB_(?:PASSWORD|NAME|HOST)\s*=", re.IGNORECASE),
    re.compile(r"^\s*\[mysqld\]", re.IGNORECASE | re.MULTILINE),
    re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY"),
)
_BACKUP_PATH = re.compile(
    r"(?i)\.(?:bak|backup|old|orig|save|swp|sql|sql\.gz|tar|tar\.gz|tgz|zip|7z|"
    r"env|ini|cfg|conf|log|dump)(?:\?|$)"
)


def verify_backup_exposure(scope: dict, mapping: dict) -> ClassVerdict:
    """Backup or sensitive-file exposure, decided by what the path returned.

    The tempting wrong answer is "the URL returned 200". Many applications answer 200
    for every path with a friendly error page, so a status alone would make every
    backup path look exposed. What proves exposure is either source-like content or a
    backup-shaped path returning content that is not the application's own page.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("MIS-05", INCONCLUSIVE, "no recorded exchange to evaluate")
    attempted = False
    for payload in payloads:
        request_url = _url(payload)
        if not _BACKUP_PATH.search(request_url):
            continue
        attempted = True
        response = _response(payload) or {}
        if response.get("body_is_html") is True:
            # A projected evidence record reports whether the original body was an
            # HTML page. A catch-all page for /backup.zip is not an exposed archive.
            continue
        status = int(response.get("status") or 0)
        if status >= 400:
            continue
        body = _body(response)
        if not body.strip():
            continue
        for pattern in _BACKUP_PATTERNS:
            if pattern.search(body):
                return _verdict(
                    "MIS-05",
                    VULNERABLE,
                    "a backup-shaped path returned content that is not a rendered page",
                    status=status,
                )
        # A backup-shaped path that serves a full HTML document is more likely the
        # application's catch-all than an exposed file.
        if "<html" in body.lower()[:300]:
            continue
        return _verdict(
            "MIS-05",
            VULNERABLE,
            "a backup-shaped path returned non-page content with a success status",
            status=status,
        )
    if not attempted:
        return _verdict(
            "MIS-05",
            INCONCLUSIVE,
            "no recorded request addressed a backup-shaped path",
        )
    return _verdict(
        "MIS-05",
        NOT_VULNERABLE,
        "backup-shaped paths were requested and none returned file content",
    )


# -- Debug / administrative exposure --------------------------------------
_DEBUG_MARKERS = (
    re.compile(r"Traceback \(most recent call last\)"),
    re.compile(r"<b>(?:Fatal error|Parse error|Warning)</b>:\s+\w+"),
    re.compile(r"at [\w.$]+\([\w.]+\.java:\d+\)"),
    re.compile(r"Stack trace:", re.IGNORECASE),
    re.compile(r"Django Version:|DEBUG = True|SQLSTATE\["),
    re.compile(r'"trace"\s*:\s*"', re.IGNORECASE),
)
_DEBUG_PATH = re.compile(
    r"(?i)/(?:debug|phpinfo|server-status|server-info|actuator|console|"
    r"trace|env|metrics|health/detail)(?:\?|/|$)"
)


def verify_debug_exposure(scope: dict, mapping: dict) -> ClassVerdict:
    """Debug or administrative exposure, decided by what leaked.

    An administrative path answering 401 is *correct* behaviour, not a finding. The
    evidence that matters is disclosure: a stack trace, framework version, or
    configuration value that a visitor should never see.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("MIS-02", INCONCLUSIVE, "no recorded exchange to evaluate")
    attempted = False
    for payload in payloads:
        if not _DEBUG_PATH.search(_url(payload)):
            continue
        attempted = True
        response = _response(payload) or {}
        status = int(response.get("status") or 0)
        body = _body(response)
        # The body is judged first, whatever the status. A gated endpoint that still
        # returns a stack trace has leaked internals; skipping it because it answered
        # 403 would excuse the disclosure.
        for marker in _DEBUG_MARKERS:
            if marker.search(body):
                return _verdict(
                    "MIS-02",
                    VULNERABLE,
                    "a debug or administrative path disclosed internal detail"
                    + (" despite a gating status" if status in {401, 403} else ""),
                    status=status,
                )
        # A gating status with no leak simply falls through: nothing was disclosed,
        # so this exchange does not support the claim. No `continue` is needed -- the
        # body check above is the only thing that can return early.
        _ = status
    if not attempted:
        return _verdict(
            "MIS-02",
            INCONCLUSIVE,
            "no recorded request addressed a debug or administrative path",
        )
    return _verdict(
        "MIS-02",
        NOT_VULNERABLE,
        "debug paths were requested and none disclosed internal detail",
    )


# -- DOM XSS --------------------------------------------------------------
def verify_dom_xss(scope: dict, mapping: dict) -> ClassVerdict:
    """DOM XSS decided from a two-navigation rendered browser observation.

    A plain server exchange cannot establish this class: the payload may never
    appear in HTML and only executes after the page's own JavaScript runs. The
    Evidence must therefore be a ``BROWSER_DOM_OBSERVATION`` containing a
    rendered accessibility snapshot and both the payload and benign canary reads.
    Without that shape the honest verdict is INCONCLUSIVE.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("INJ-03", INCONCLUSIVE, "no recorded browser observation")
    payload = next(
        (
            item
            for item in payloads
            if isinstance(item.get("response"), dict)
            and "snapshot" in item["response"]
        ),
        None,
    )
    if payload is None:
        return _verdict(
            "INJ-03",
            INCONCLUSIVE,
            "the recorded Evidence is not a rendered browser observation",
        )
    response = payload["response"]
    dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
    canary = str(dimensions.get("canary") or payload.get("canary") or "")
    marker = str(
        dimensions.get("marker")
        or dimensions.get("synthetic_payload")
        or payload.get("marker")
        or ""
    )
    if not canary:
        return _verdict(
            "INJ-03", INCONCLUSIVE, "the observation records no canary"
        )
    from research_core.dom_xss_verification import classify_rendered_page

    finding = classify_rendered_page(
        canary=canary,
        snapshot=str(response.get("snapshot") or ""),
        canary_value=response.get("canary_value"),
        baseline_value=response.get("baseline_value"),
        marker=marker,
    )
    return _verdict(
        "INJ-03",
        finding.verdict,
        finding.reason,
        marker_rendered_as_markup=finding.marker_rendered_as_markup,
        canary_executed=finding.canary_executed,
        canary_executes_without_payload=finding.canary_executes_without_payload,
        sink_context=finding.sink_context,
    )


# -- INJ-10 client-side data-flow / DOM security ----------------------------
# Sinks that actually execute markup or code in the page context. Assigning the
# same value to textContent or an attribute does not reach this set, which is
# what separates a real flow from a static string in the page.
_CLIENT_FLOW_EXECUTING_SINKS = frozenset(
    {
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "document.writeln",
        "eval",
        "setTimeout",
    }
)


def verify_client_side_flow(scope: dict, mapping: dict) -> ClassVerdict:
    """A marker reaching an executing client-side sink in the browser.

    The verdict requires an observed source-to-sink flow from the instrumented
    browser: a recorded sink invocation whose value carries the inert marker,
    with the page origin matching the claimed endpoint. Static absence of a
    sink call, or a marker reaching a safe text sink, is not a finding.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("INJ-10", INCONCLUSIVE, "no recorded browser flow exchange")
    marker = _marker(scope)
    if not marker:
        return _verdict("INJ-10", INCONCLUSIVE, "the claim scope records no marker")
    observed = False
    for payload in payloads:
        response = _response(payload)
        if not isinstance(response, dict):
            continue
        flows = response.get("flows")
        if not isinstance(flows, list):
            continue
        observed = True
        page_origin = _origin(_url(payload))
        for flow in flows[:50]:
            if not isinstance(flow, dict):
                continue
            sink = str(flow.get("sink") or "").strip()
            value = str(flow.get("value") or "")
            origin = str(flow.get("origin") or "").strip().lower()
            if sink not in _CLIENT_FLOW_EXECUTING_SINKS:
                continue
            if marker not in value:
                continue
            if origin and page_origin and origin.rstrip("/") != page_origin.rstrip("/"):
                continue
            return _verdict(
                "INJ-10",
                VULNERABLE,
                "the inert marker reached an executing client-side sink",
                sink=sink,
                source=str(flow.get("source") or "url_query"),
                execution_context=str(flow.get("context") or ""),
                origin=origin or page_origin,
            )
    if observed:
        return _verdict(
            "INJ-10",
            NOT_VULNERABLE,
            "no observed client-side sink received the marker",
        )
    return _verdict(
        "INJ-10", INCONCLUSIVE, "the browser observation carried no flow records"
    )


# -- BRW-05 HTTP request smuggling ----------------------------------------
def verify_request_smuggling(scope: dict, mapping: dict) -> ClassVerdict:
    """A real front/back-end parser disagreement plus observed smuggled request.

    The verifier requires both halves: the two explicit parser models disagree
    on the exact probe bytes' request boundaries, and the recorded response
    contains the inert marker placed in the smuggled request path. An operator
    disagreement without the observed marker is inconclusive, never verified.
    """
    payloads = _all_payloads(mapping)
    if not payloads:
        return _verdict("BRW-05", INCONCLUSIVE, "no recorded parser-pair exchange")
    marker = _marker(scope)
    if not marker:
        return _verdict("BRW-05", INCONCLUSIVE, "the claim scope records no marker")
    disagreement_seen = False
    observed_any = False
    for payload in payloads:
        request = _request(payload) or {}
        response = _response(payload) or {}
        observed_any = True
        disagreement = request.get("disagreement") is True
        front = request.get("frontend_requests")
        back = request.get("backend_requests")
        if isinstance(front, list) and isinstance(back, list):
            front_shapes = [
                (str(item.get("method") or ""), str(item.get("target") or ""))
                for item in front
                if isinstance(item, dict)
            ]
            back_shapes = [
                (str(item.get("method") or ""), str(item.get("target") or ""))
                for item in back
                if isinstance(item, dict)
            ]
            if front_shapes != back_shapes:
                disagreement_seen = True
        if disagreement:
            disagreement_seen = True
        smuggled = response.get("smuggled_marker_observed") is True
        body = _body(response)
        if disagreement and smuggled and (marker in body or not body):
            return _verdict(
                "BRW-05",
                VULNERABLE,
                "the two parser models disagreed on the request boundary and "
                "the smuggled request marker reached the back end",
                frontend_requests=len(front) if isinstance(front, list) else 0,
                backend_requests=len(back) if isinstance(back, list) else 0,
                smuggled_marker_observed=True,
            )
    if not observed_any:
        return _verdict("BRW-05", INCONCLUSIVE, "no parser-pair exchange was observed")
    if disagreement_seen:
        if any(
            isinstance(_response(payload), dict)
            and _body(_response(payload))
            and _response(payload).get("smuggled_marker_observed") is False
            for payload in payloads
        ):
            return _verdict(
                "BRW-05",
                NOT_VULNERABLE,
                "the target did not exhibit a smuggled request under its actual "
                "parsers",
            )
        return _verdict(
            "BRW-05",
            INCONCLUSIVE,
            "the parser models disagreed but no smuggled marker was observed",
        )
    return _verdict(
        "BRW-05",
        NOT_VULNERABLE,
        "no parser boundary disagreement or smuggled request was observed",
    )


# -- the registry ---------------------------------------------------------
Verifier = Callable[[dict, dict], ClassVerdict]

VERIFIERS: dict[str, Verifier] = {
    "INJ-03": verify_dom_xss,
    "INJ-10": verify_client_side_flow,
    "BRW-05": verify_request_smuggling,
    "INJ-05": verify_nosqli,
    "INJ-07": verify_ssti,
    "INJ-09": verify_html_injection,
    "BRW-02": verify_cors,
    "BRW-04": verify_open_redirect,
    "BRW-06": verify_host_header,
    "MIS-02": verify_debug_exposure,
    "MIS-04": verify_security_headers,
    "MIS-05": verify_backup_exposure,
    "SRF-01": verify_ssrf,
    "SRF-02": verify_xxe,
    "SRF-03": verify_path_traversal,
}


# The authorization, authentication and business-logic families live in their own module
# because they share a different shape from the injection verifiers: almost all of them
# are differentials between two authorization states, and they share the reading helpers
# that decide whether a response is content or a refusal. Imported here, at the bottom,
# so those helpers are already defined when the module loads.
from research_core.access_verifiers import ACCESS_VERIFIERS  # noqa: E402

VERIFIERS.update(ACCESS_VERIFIERS)


def has_verifier(subclass_id: str) -> bool:
    return str(subclass_id) in VERIFIERS


def verify(subclass_id: str, scope: dict, mapping: dict) -> ClassVerdict | None:
    """Run the registered verifier, or None when the class has none.

    Returning None rather than a default is what keeps the generic evidence path
    unchanged for the classes that do not have a class-specific check.
    """
    verifier = VERIFIERS.get(str(subclass_id))
    if verifier is None:
        return None
    return verifier(scope, mapping)
