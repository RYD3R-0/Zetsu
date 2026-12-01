"""Deterministic mock Browser session and traffic capture.

No browser process, socket, DNS, or network client is used. Traffic events are
synthetic fixture records stored as local Evidence.
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from research_core.mock_targets import MockTargetRegistry
from research_core.store import EvidenceStore, Store


@dataclass(frozen=True)
class BrowserCapture:
    session_id: str
    event_count: int
    stream_event_count: int
    evidence_id: str
    evidence_sha256: str


class MockBrowserCapture:
    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        registry: MockTargetRegistry,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.registry = registry

    def capture(self, engagement_id: str, *, origin: str, label: str) -> BrowserCapture:
        target = self.registry.get_target(origin)
        if target is None:
            raise ValueError("No local mock target exists for this origin")
        application = target.application
        session = self.store.create_browser_session(engagement_id, label=label)
        session_id = str(session["session_id"])
        events: list[dict[str, object]] = []
        for feature in application.features:
            page_url = f"{origin}/app/{feature.name.lower().replace(' ', '-')}"
            for endpoint in feature.endpoints:
                request = {
                    "method": endpoint.methods[0],
                    "url": f"{origin}{endpoint.path_template}",
                    "initiator": "page-navigation",
                    "feature": feature.name,
                }
                response = {
                    "status": 200,
                    "content_type": "application/json",
                    "fixture": True,
                    "feature": feature.name,
                }
                event = self.store.add_browser_traffic_event(
                    session_id,
                    page_url=page_url,
                    request_method=endpoint.methods[0],
                    request_url=request["url"],
                    status=200,
                    initiator="page-navigation",
                    request=request,
                    response=response,
                )
                events.append(
                    {
                        "event_id": event["event_id"],
                        "page_url": page_url,
                        "request": request,
                        "response": response,
                    }
                )
        streams: list[dict[str, object]] = []
        websocket_url = f"{origin}/ws/notifications"
        sse_url = f"{origin}/events"
        for kind, url, direction, payload in (
            ("WEBSOCKET", websocket_url, "OPEN", {"fixture": True}),
            ("WEBSOCKET", websocket_url, "SENT", {"action": "subscribe", "channel": "notifications"}),
            ("WEBSOCKET", websocket_url, "RECEIVED", {"event": "notification", "fixture": True}),
            ("WEBSOCKET", websocket_url, "CLOSE", {"code": 1000}),
            ("SSE", sse_url, "RECEIVED", {"event": "heartbeat", "fixture": True}),
        ):
            stream_event = self.store.add_browser_stream_event(
                session_id,
                stream_kind=kind,
                stream_url=url,
                direction=direction,
                payload=payload,
            )
            streams.append(
                {
                    "event_id": stream_event["event_id"],
                    "stream_kind": kind,
                    "stream_url": url,
                    "direction": direction,
                    "payload": payload,
                }
            )
        raw = json.dumps(
            {
                "session_id": session_id,
                "origin": origin,
                "label": label,
                "events": events,
                "stream_events": streams,
            },
            sort_keys=True,
        ).encode("utf-8")
        evidence_id, digest = self.evidence_store.save(
            engagement_id=engagement_id,
            evidence_type="MOCK_BROWSER_TRAFFIC",
            raw_bytes=raw,
            metadata={"session_id": session_id, "origin": origin, "mock": True},
        )
        self.store.publish_event(
            engagement_id,
            event_type="BROWSER_CAPTURE_COMPLETED",
            aggregate_type="browser_session",
            aggregate_id=session_id,
            payload={"events": len(events), "origin": origin},
        )
        return BrowserCapture(
            session_id=session_id,
            event_count=len(events),
            stream_event_count=len(streams),
            evidence_id=evidence_id,
            evidence_sha256=digest,
        )
