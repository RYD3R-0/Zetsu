"""Deterministic parsing and endpoint-template normalization of mock traffic.

Parsing is local and lossless: the original captured request/response JSON stays
in the browser traffic records, and only derived templates/counters are stored.
No request is replayed and no network call is made.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from urllib.parse import parse_qsl, urlsplit

from research_core.anomaly import detect_response_anomalies
from research_core.parameter_intel import classify_parameter
from research_core.store import Store

_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
_NUMBER = re.compile(r"^\d+$")
_ENCODED = re.compile(r"^[A-Za-z0-9_-]{20,}$")


def normalize_endpoint(url: str) -> str:
    parts = urlsplit(url)
    segments: list[str] = []
    for segment in (parts.path or "/").split("/"):
        if not segment:
            segments.append("")
        elif _UUID.match(segment) or _HEX.match(segment) or _NUMBER.match(segment):
            segments.append("{id}")
        elif _ENCODED.match(segment) and any(character.isdigit() for character in segment):
            segments.append("{token}")
        else:
            segments.append(segment)
    normalized = "/".join(segments) or "/"
    if parts.query:
        keys = []
        for pair in parts.query.split("&"):
            key = pair.split("=", 1)[0]
            if key:
                keys.append(f"{key}={{value}}")
        if keys:
            normalized += "?" + "&".join(keys)
    return normalized


def _sanitized_sample_url(request_url: str, template: str) -> str:
    """Keep the origin and normalized template, never query values."""
    split = urlsplit(str(request_url or ""))
    origin = f"{split.scheme}://{split.netloc}" if split.scheme and split.netloc else ""
    if not template.startswith("/"):
        template = "/" + template
    return origin + template if origin else template


class TrafficAnalysis:
    def __init__(self, store: Store):
        self.store = store

    def analyze(self, engagement_id: str) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Traffic analysis requires an Engagement")
        sessions = self.store.list_browser_sessions(engagement_id)
        records = 0
        statuses: Counter[str] = Counter()
        initiators: Counter[str] = Counter()
        templates: dict[tuple[str, str], dict[str, object]] = {}
        anomaly_records: list[dict[str, object]] = []
        parameter_profiles: dict[tuple[str, str], dict[str, dict[str, object]]] = defaultdict(dict)
        for session in sessions:
            events = self.store.list_browser_traffic(str(session["session_id"]))
            for event in events:
                records += 1
                method = str(event["request_method"]).upper()
                template = normalize_endpoint(str(event["request_url"]))
                statuses[str(event["status"])] += 1
                initiators[str(event["initiator"])] += 1
                key = (method, template)
                if key not in templates:
                    templates[key] = self.store.upsert_endpoint_template(
                        engagement_id,
                        method=method,
                        template=template,
                        sample_url=_sanitized_sample_url(
                            str(event["request_url"]), template
                        ),
                    )
                else:
                    templates[key] = self.store.upsert_endpoint_template(
                        engagement_id,
                        method=method,
                        template=template,
                        sample_url=_sanitized_sample_url(
                            str(event["request_url"]), template
                        ),
                    )
                try:
                    request = json.loads(str(event["request_json"]))
                    response = json.loads(str(event["response_json"]))
                except (TypeError, ValueError, json.JSONDecodeError):
                    request, response = {}, {}
                if isinstance(request, dict):
                    pairs: list[tuple[str, object]] = []
                    split = urlsplit(str(event["request_url"]))
                    pairs.extend(parse_qsl(split.query, keep_blank_values=True))
                    raw_params = request.get("params") or request.get("parameters")
                    if isinstance(raw_params, dict):
                        pairs.extend(raw_params.items())
                    elif isinstance(raw_params, list):
                        for item in raw_params:
                            if isinstance(item, dict) and item.get("name"):
                                pairs.append(
                                    (str(item["name"]), item.get("value", ""))
                                )
                    profile = parameter_profiles[key]
                    for name, value in pairs:
                        name_text = str(name or "").strip()
                        if not name_text:
                            continue
                        entry = classify_parameter(
                            name_text, str(value)[:256]
                        )
                        if name_text not in profile or (
                            entry["value_present"]
                            and not profile[name_text]["value_present"]
                        ):
                            profile[name_text] = entry
                anomaly_records.append(
                    {
                        "key": key,
                        "event_id": str(event["event_id"]),
                        "method": method,
                        "template": template,
                        "response": response,
                    }
                )
        stream_analyses: list[dict[str, object]] = []
        from research_core.protocol_intelligence import (
            analyze_websocket_transcript,
            websocket_transcript_from_stream_events,
        )

        for session in sessions:
            stream_events = self.store.list_browser_stream_events(
                str(session["session_id"])
            )
            if not stream_events:
                continue
            transcript = websocket_transcript_from_stream_events(stream_events)
            try:
                analysis = analyze_websocket_transcript(transcript)
            except ValueError:
                continue
            stream_analyses.append(
                {
                    "session_id": str(session["session_id"]),
                    "endpoint_path": analysis.get("endpoint_path", "/ws"),
                    "flow_sha256": analysis.get("flow_sha256", ""),
                    "summary": analysis.get("summary", {}),
                    "risk_indicators": analysis.get("risk_indicators", []),
                    "message_types": analysis.get("message_types", []),
                    "transitions": analysis.get("transitions", []),
                }
            )
        anomaly_report = detect_response_anomalies(anomaly_records)
        parameter_rows = [
            {
                "method": method,
                "template": template,
                "parameters": [
                    profile[name] for name in sorted(profile)
                ],
            }
            for (method, template), profile in sorted(parameter_profiles.items())
        ]
        self.store.publish_event(
            engagement_id,
            event_type="BROWSER_TRAFFIC_ANALYZED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "records": records,
                "templates": len(templates),
                "sessions": len(sessions),
                "anomaly_count": anomaly_report["anomaly_count"],
                "parameter_templates": len(parameter_rows),
                "stream_flows": len(stream_analyses),
            },
        )
        return {
            "engagement_id": engagement_id,
            "records": records,
            "sessions": len(sessions),
            "templates": sorted(templates.values(), key=lambda item: (
                str(item["method"]),
                str(item["template"]),
            )),
            "statuses": dict(statuses),
            "initiators": dict(initiators),
            "anomalies": anomaly_report["anomalies"],
            "anomaly_count": anomaly_report["anomaly_count"],
            "baselined_groups": anomaly_report["baselined_groups"],
            "parameters": parameter_rows,
            "streams": stream_analyses,
            "parsing": "deterministic-baseline",
            "original_preserved": True,
            "advisory_only": True,
        }

    @staticmethod
    def parse_exchange(event: dict[str, object]) -> dict[str, object]:
        """Return parsed request/response views without mutating the original."""
        request = json.loads(str(event["request_json"]))
        response = json.loads(str(event["response_json"]))
        return {
            "request": request,
            "response": response,
            "request_keys": sorted(request),
            "response_keys": sorted(response),
            "content_type": response.get("content_type")
            or response.get("headers", {}).get("content-type"),
        }
