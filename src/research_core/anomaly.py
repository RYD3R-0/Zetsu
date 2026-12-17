"""Deterministic baseline comparison for captured responses.

Modern scanners use response-diffing to find endpoints and parameters that behave
differently from the rest of a surface: one status, content type or body size
that does not match its siblings is a lead worth reviewing. This module performs
that comparison locally over recorded responses only. It sends no traffic, invents
no finding, and treats every flagged response as an advisory anomaly, not a
vulnerability.
"""
from __future__ import annotations

import hashlib
import statistics
from collections import Counter, defaultdict
from typing import Iterable


def _header_value(headers: object, name: str) -> str:
    wanted = name.lower()
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).strip().lower() == wanted:
                return str(value or "")
        return ""
    if isinstance(headers, (list, tuple)):
        for item in headers:
            if (
                isinstance(item, (list, tuple))
                and len(item) == 2
                and str(item[0]).strip().lower() == wanted
            ):
                return str(item[1] or "")
    return ""


def _safe_int(value: object) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def summarize_response(response: object) -> dict[str, object] | None:
    """Extract a bounded fingerprint from a captured response object."""
    if not isinstance(response, dict):
        return None
    headers = response.get("headers")
    body = response.get("body")
    if isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
        text = raw.decode("utf-8", errors="replace")
    elif isinstance(body, str):
        raw = body.encode("utf-8", errors="replace")
        text = body
    else:
        raw = b""
        text = ""
    media = str(
        response.get("content_type")
        or _header_value(headers, "content-type")
        or ""
    ).split(";", 1)[0].strip().lower()
    length = len(raw)
    if not length:
        declared = response.get("content_length")
        if declared is None:
            declared = _header_value(headers, "content-length")
        length = _safe_int(declared)
    location = str(
        response.get("location") or _header_value(headers, "location") or ""
    )
    return {
        "status": _safe_int(response.get("status")),
        "content_type": media[:120],
        "length": length,
        "words": len(text.split()) if text else 0,
        "body_sha256": hashlib.sha256(raw).hexdigest() if raw else "",
        "location": location[:256],
    }


def _mode(values: list[object]) -> object:
    if not values:
        return None
    counts = Counter(values)
    best = max(counts.values())
    candidates = [
        item for item, count in counts.items() if count == best
    ]
    candidates.sort(key=str)
    return candidates[0] if candidates else None


def detect_response_anomalies(
    records: Iterable[dict[str, object]],
    *,
    min_baseline: int = 2,
    length_floor: int = 64,
    length_ratio: float = 0.25,
) -> dict[str, object]:
    """Group responses by key and flag deterministic outliers.

    ``records`` entries carry ``key`` (for example ``(method, template)``) and a
    ``response`` dict; ``event_id``/``method``/``template`` are copied through
    when present. A group needs ``min_baseline`` observations before a baseline
    is asserted; smaller groups are returned as unbaselined, never guessed at.
    """
    grouped: dict[str, list[dict[str, object]]] = defaultdict(list)
    labels: dict[str, dict[str, str]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        summary = summarize_response(record.get("response"))
        if summary is None:
            continue
        raw_key = record.get("key")
        if isinstance(raw_key, (list, tuple)):
            key = " ".join(str(part) for part in raw_key)
        else:
            key = str(raw_key or "")
        if not key:
            continue
        grouped[key].append(
            {
                "event_id": str(record.get("event_id") or ""),
                "method": str(record.get("method") or ""),
                "template": str(record.get("template") or ""),
                "summary": summary,
            }
        )
        if key not in labels:
            labels[key] = {
                "method": str(record.get("method") or ""),
                "template": str(record.get("template") or ""),
            }

    anomalies: list[dict[str, object]] = []
    groups: list[dict[str, object]] = []
    for key in sorted(grouped):
        entries = grouped[key]
        summaries = [entry["summary"] for entry in entries]
        statuses = [int(item["status"]) for item in summaries]
        media_types = [
            str(item["content_type"]) for item in summaries if item["content_type"]
        ]
        lengths = [
            int(item["length"]) for item in summaries if int(item["length"]) > 0
        ]
        locations = [str(item["location"]) for item in summaries if item["location"]]
        baseline_status = _mode(statuses)
        baseline_type = _mode(media_types)
        baseline_location = _mode(locations)
        baseline_length = (
            int(statistics.median(lengths)) if lengths else 0
        )
        baselined = len(entries) >= min_baseline
        group = {
            "key": key,
            "method": labels[key]["method"],
            "template": labels[key]["template"],
            "observations": len(entries),
            "baselined": baselined,
            "baseline_status": baseline_status if baselined else None,
            "baseline_content_type": baseline_type if baselined else None,
            "baseline_length": baseline_length if baselined else None,
        }
        groups.append(group)
        if not baselined:
            continue
        for entry in entries:
            summary = entry["summary"]
            reasons: list[str] = []
            if summary["status"] != baseline_status:
                reasons.append(
                    f"status {summary['status']} differs from baseline {baseline_status}"
                )
            if (
                summary["content_type"]
                and baseline_type
                and summary["content_type"] != baseline_type
            ):
                reasons.append(
                    "content-type differs from baseline content-type"
                )
            length = int(summary["length"])
            if length and baseline_length:
                threshold = max(
                    length_floor, int(baseline_length * length_ratio)
                )
                if abs(length - baseline_length) > threshold:
                    reasons.append(
                        f"body length {length} differs from baseline {baseline_length}"
                    )
            if (
                summary["location"]
                and baseline_location
                and summary["location"] != baseline_location
            ):
                reasons.append("redirect location differs from baseline")
            if not reasons:
                continue
            anomalies.append(
                {
                    "event_id": entry["event_id"],
                    "method": entry["method"],
                    "template": entry["template"],
                    "reasons": reasons,
                    "status": summary["status"],
                    "baseline_status": baseline_status,
                    "content_type": summary["content_type"],
                    "baseline_content_type": baseline_type,
                    "length": summary["length"],
                    "baseline_length": baseline_length,
                    "advisory_only": True,
                }
            )
    return {
        "groups": len(groups),
        "baselined_groups": sum(1 for item in groups if item["baselined"]),
        "anomalies": anomalies,
        "anomaly_count": len(anomalies),
        "baselines": groups,
    }


__all__ = [
    "detect_response_anomalies",
    "summarize_response",
]
