"""Response differential robustness and endpoint volatility helpers.

Native equivalents of two high-value scanner techniques:

* introduced-content token-multiset comparison against baseline responses, so a
  replay diff is not dominated by one shared wrapper or volatile field;
* bounded endpoint stability sampling (status/content-type/body signature),
  so a flapping or dynamic endpoint is visible as VOLATILE rather than silently
  treated as a stable baseline.

All outputs are bounded and credential-safe: only token counts and SHA-256
hashes are returned, never raw response bodies or token values. These helpers
are advisory verification aids; they do not execute requests or create findings.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Callable

MAX_BODY_BYTES = 1 * 1024 * 1024
MAX_TOKENS = 4000
MAX_SAMPLES = 16
_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{2,}|[0-9]{1,8}")
_VOLATILE_HEX = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_VOLATILE_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_DIGITS = re.compile(r"\d+")


def _response_text(response: object) -> str:
    if not isinstance(response, dict):
        return ""
    body = response.get("body")
    if isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
        return raw[:MAX_BODY_BYTES].decode("utf-8", errors="replace")
    if isinstance(body, str):
        return body[:MAX_BODY_BYTES]
    return ""


def _normalise_text(text: str) -> str:
    value = _VOLATILE_UUID.sub("<uuid>", text)
    value = _VOLATILE_HEX.sub("<hex>", value)
    value = _DIGITS.sub("<n>", value)
    return value


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def token_multiset(
    response_or_text: object, *, max_tokens: int = MAX_TOKENS
) -> dict[str, int]:
    """Return bounded token-hash counts (no raw tokens are retained)."""
    text = (
        response_or_text
        if isinstance(response_or_text, str)
        else _response_text(response_or_text)
    )
    normalized = _normalise_text(text)
    counts: Counter[str] = Counter()
    for index, match in enumerate(_TOKEN.finditer(normalized)):
        if index >= max_tokens:
            break
        token = match.group(0).lower()
        counts[_token_hash(token)] += 1
    return dict(counts)


def introduced_content_diff(
    baseline_responses: list[object],
    observed_response: object,
    *,
    max_tokens: int = MAX_TOKENS,
) -> dict[str, object]:
    """Compare observed tokens against the maximum count seen in any baseline.

    A shared wrapper or repeated menu contributes the same tokens to baseline
    and observed and therefore does not count as introduced content. Only
    counts and bounded hashes are returned.
    """
    baselines = [
        item for item in (baseline_responses or []) if isinstance(item, (dict, str))
    ]
    if not baselines:
        return {
            "status": "NO_BASELINE",
            "baseline_count": 0,
            "baseline_token_total": 0,
            "observed_token_total": 0,
            "introduced_token_count": 0,
            "introduced_token_ratio": 0.0,
            "introduced_token_hashes": [],
            "advisory_only": True,
        }
    baseline_max: dict[str, int] = {}
    baseline_total = 0
    for baseline in baselines:
        counts = token_multiset(baseline, max_tokens=max_tokens)
        baseline_total += sum(counts.values())
        for token_hash, count in counts.items():
            if count > baseline_max.get(token_hash, 0):
                baseline_max[token_hash] = count
    observed = token_multiset(observed_response, max_tokens=max_tokens)
    observed_total = sum(observed.values())
    introduced = [
        (token_hash, count)
        for token_hash, count in observed.items()
        if count > baseline_max.get(token_hash, 0)
    ]
    introduced.sort(key=lambda item: (-item[1], item[0]))
    introduced_count = sum(count for _token_hash_value, count in introduced)
    ratio = round(
        introduced_count / observed_total if observed_total else 0.0,
        6,
    )
    return {
        "status": (
            "INTRODUCED_CONTENT"
            if introduced_count
            else "NO_INTRODUCED_CONTENT"
        ),
        "baseline_count": len(baselines),
        "baseline_vocabulary_size": len(baseline_max),
        "baseline_token_total": baseline_total,
        "observed_token_total": observed_total,
        "introduced_token_count": introduced_count,
        "introduced_token_ratio": ratio,
        "introduced_token_hashes": [
            {"hash": token_hash, "count": count}
            for token_hash, count in introduced[:40]
        ],
        "advisory_only": True,
        "values_retained": False,
    }


def _safe_content_type(response: dict[str, object]) -> str:
    explicit = response.get("content_type")
    if explicit:
        return str(explicit).split(";", 1)[0].strip().lower()[:120]
    headers = response.get("headers")
    if isinstance(headers, dict):
        for name, value in headers.items():
            if str(name).lower() == "content-type":
                return str(value).split(";", 1)[0].strip().lower()[:120]
    return ""


def response_stability_signature(response: object) -> dict[str, object]:
    """A bounded signature used for endpoint stability sampling."""
    if not isinstance(response, dict):
        return {
            "available": False,
            "status": 0,
            "content_type": "",
            "body_sha256": "",
            "token_sha256": "",
            "body_bytes": 0,
        }
    try:
        status = int(response.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    body = response.get("body")
    if isinstance(body, (bytes, bytearray)):
        raw = bytes(body)[:MAX_BODY_BYTES]
    elif isinstance(body, str):
        raw = body[:MAX_BODY_BYTES].encode("utf-8", errors="replace")
    else:
        raw = b""
    tokens = token_multiset(response)
    token_fingerprint = hashlib.sha256(
        json.dumps(tokens, sort_keys=True).encode("utf-8")
    ).hexdigest()
    return {
        "available": bool(status or raw),
        "status": status,
        "content_type": _safe_content_type(response),
        "body_sha256": hashlib.sha256(raw).hexdigest() if raw else "",
        "token_sha256": token_fingerprint,
        "body_bytes": len(raw),
    }


def sample_endpoint_volatility(
    sampler: Callable[[int], object],
    *,
    samples: int = 8,
) -> dict[str, object]:
    """Call an injected sampler up to ``samples`` times and classify stability.

    ``sampler(index)`` is expected to return a response dict (or raise on a
    transport failure). The sampler owns all network/execution governance; this
    helper only summarizes the observed responses into bounded hashes/counts.
    """
    if not callable(sampler):
        raise TypeError("volatility sampler must be callable")
    if samples < 2 or samples > MAX_SAMPLES:
        raise ValueError(f"samples must be between 2 and {MAX_SAMPLES}")
    signatures: list[dict[str, object]] = []
    errors: list[str] = []
    for index in range(samples):
        try:
            response = sampler(index)
        except Exception as exc:  # noqa: BLE001 - callers may use domain errors
            errors.append(type(exc).__name__)
            continue
        signature = response_stability_signature(response)
        if signature["available"]:
            signatures.append(signature)
        else:
            errors.append("UNAVAILABLE")
    if not signatures:
        return {
            "status": "UNAVAILABLE",
            "samples_requested": samples,
            "valid_samples": 0,
            "error_count": len(errors),
            "errors": errors[:MAX_SAMPLES],
            "distinct_signatures": 0,
            "signature_hashes": [],
            "advisory_only": True,
        }
    grouped = Counter(
        hashlib.sha256(
            json.dumps(signature, sort_keys=True).encode("utf-8")
        ).hexdigest()[:16]
        for signature in signatures
    )
    statuses = sorted({int(signature["status"]) for signature in signatures})
    content_types = sorted(
        {str(signature["content_type"]) for signature in signatures}
    )
    if errors:
        verdict = "INCOMPLETE"
    elif len(grouped) > 1:
        verdict = "VOLATILE"
    else:
        verdict = "STABLE"
    return {
        "status": verdict,
        "samples_requested": samples,
        "valid_samples": len(signatures),
        "error_count": len(errors),
        "errors": errors[:MAX_SAMPLES],
        "distinct_signatures": len(grouped),
        "signature_hashes": [
            {"hash": key, "count": count}
            for key, count in sorted(grouped.items())
        ],
        "statuses": statuses,
        "content_types": content_types[:10],
        "advisory_only": True,
        "values_retained": False,
    }


__all__ = [
    "MAX_SAMPLES",
    "MAX_TOKENS",
    "introduced_content_diff",
    "response_stability_signature",
    "sample_endpoint_volatility",
    "token_multiset",
]
