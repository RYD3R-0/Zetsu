"""Deterministic parsing and endpoint-template normalization of mock traffic.

Parsing is local and lossless: the original captured request/response JSON stays
in the browser traffic records, and only derived templates/counters are stored.
No request is replayed and no network call is made.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from urllib.parse import urlsplit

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
                        sample_url=str(event["request_url"]),
                    )
                else:
                    templates[key] = self.store.upsert_endpoint_template(
                        engagement_id,
                        method=method,
                        template=template,
                        sample_url=str(event["request_url"]),
                    )
        self.store.publish_event(
            engagement_id,
            event_type="BROWSER_TRAFFIC_ANALYZED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "records": records,
                "templates": len(templates),
                "sessions": len(sessions),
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
            "parsing": "deterministic-baseline",
            "original_preserved": True,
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
