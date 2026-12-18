"""Governed AUTH-05 session lifecycle over the live request path.

A session-management finding needs more than one request: a pre-auth request
that establishes a session, a login that should rotate it, a protected request
under the authenticated session, a logout that should revoke it, and a final
request testing whether revocation held. This service sequences that bounded
flow through ``execute_live_request`` rather than bypassing the policy stack:

* every request still requires the ACTIVE Engagement, reviewed program policy,
  active scope, allowlist, activation token and single-use permit;
* the login and logout POST requests are state-changing and require an explicit
  researcher approval bound to their exact operation fingerprint; this service
  only creates the pending approval, sends nothing until the caller supplies the
  approval ID, and the transport consumes it once;
* the raw session cookie lives only in this service instance in memory. Evidence
  records only a SHA-256 session reference plus a status-only body marker via the
  ``AUTH-05`` evidence projection, so a working credential is never written to
  Evidence, logs or the store;
* the flow is loopback-lab only in this release and refuses non-loopback
  destinations, credentials in URLs, cross-origin steps, missing recovery plans
  and requests while the global kill switch is active.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urlsplit

from research_core.class_verifiers import verify as verify_class
from research_core.domain import EngagementState, parse_target_url
from research_core.execution import evidence_projection
from research_core.live_request import execute_live_request
from research_core.origin_policy import is_loopback_origin
from research_core.store import EvidenceStore, Store


class SessionLifecycleRefused(ValueError):
    """The session lifecycle flow was refused before or between governed steps."""


def _parse_set_cookie_header(value: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    text = str(value or "")
    for chunk in re.split(r",\s*(?=[^;,=\s]+=[^;,\s]+)", text):
        first = chunk.split(";", 1)[0].strip()
        name, separator, item = first.partition("=")
        name = name.strip()
        item = item.strip()
        if separator and name and item:
            cookies[name] = item
    return cookies


def _set_cookie_from_response(response: dict[str, object]) -> str:
    headers = response.get("headers")
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "set-cookie":
                return str(value)
    elif isinstance(headers, (list, tuple)):
        for item in headers:
            if (
                isinstance(item, (list, tuple))
                and len(item) == 2
                and str(item[0]).lower() == "set-cookie"
            ):
                return str(item[1])
    return ""


def _cookie_header(jar: dict[str, str]) -> str:
    return "; ".join(f"{name}={value}" for name, value in sorted(jar.items()))


def _with_header(
    headers: tuple[tuple[str, str], ...], name: str, value: str
) -> tuple[tuple[str, str], ...]:
    lowered = name.lower()
    kept = tuple(
        (key, item)
        for key, item in headers
        if str(key).lower() != lowered
    )
    return kept + ((name, value),)


class SessionLifecycleService:
    """A bounded, approval-gated cookie session lifecycle workflow."""

    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store
        self._states: dict[str, dict[str, object]] = {}

    @staticmethod
    def _validate_urls(login_url: str, protected_url: str, logout_url: str) -> tuple[str, str, str]:
        urls = (login_url, protected_url, logout_url)
        origins = set()
        parsed_urls = []
        for url in urls:
            text = str(url or "").strip()
            if not text:
                raise SessionLifecycleRefused("all session lifecycle URLs are required")
            parsed = parse_target_url(text)
            if not is_loopback_origin(text):
                raise SessionLifecycleRefused(
                    "the session lifecycle workflow is loopback-lab only in this release"
                )
            if "?" in text and not urlsplit(text).query:
                raise SessionLifecycleRefused("empty query delimiter is not permitted")
            origins.add(f"{parsed.scheme}://{parsed.host}:{parsed.port}")
            parsed_urls.append(text)
        if len(origins) != 1:
            raise SessionLifecycleRefused(
                "login, protected and logout URLs must share one origin"
            )
        return parsed_urls[0], parsed_urls[1], parsed_urls[2]

    def start(
        self,
        engagement_id: str,
        *,
        login_url: str,
        protected_url: str,
        logout_url: str,
        login_body: bytes = b"{}",
        logout_body: bytes = b"{}",
        login_headers: tuple[tuple[str, str], ...] = (),
        protected_headers: tuple[tuple[str, str], ...] = (),
        logout_headers: tuple[tuple[str, str], ...] = (),
        login_purpose: str = "AUTH-05 governed session login",
        logout_purpose: str = "AUTH-05 governed session logout",
        login_recovery_plan: str = "revoke the synthetic session via the lab logout endpoint",
        logout_recovery_plan: str = "session logout is the recovery action; re-authenticate only with researcher approval",
    ) -> dict[str, object]:
        engagement = self.store.get_engagement(str(engagement_id))
        if engagement is None or engagement.state is not EngagementState.ACTIVE:
            raise SessionLifecycleRefused("an ACTIVE Engagement is required")
        if not engagement.policy_approved:
            raise SessionLifecycleRefused("an approved Engagement policy is required")
        if self.store.is_global_kill_switch_active():
            raise SessionLifecycleRefused("the global kill switch is active")
        login_url, protected_url, logout_url = self._validate_urls(
            login_url, protected_url, logout_url
        )
        if not isinstance(login_body, (bytes, bytearray)) or not isinstance(
            logout_body, (bytes, bytearray)
        ):
            raise SessionLifecycleRefused("login and logout bodies must be bytes")
        if len(login_body) > 64 * 1024 or len(logout_body) > 64 * 1024:
            raise SessionLifecycleRefused("session lifecycle bodies exceed the request budget")
        observed: list[dict[str, object]] = []
        preauth_headers = tuple(protected_headers)
        with evidence_projection("AUTH-05"):
            preauth = execute_live_request(
                store=self.store,
                evidence_store=self.evidence_store,
                engagement_id=str(engagement_id),
                method="GET",
                url=protected_url,
                purpose="AUTH-05 pre-authentication session probe",
                headers=preauth_headers,
                local_lab=True,
                response_observer=observed.append,
            )
        if preauth.get("status") != "COMPLETED" or not preauth.get("evidence_id"):
            raise SessionLifecycleRefused(
                f"pre-authentication probe did not complete ({preauth.get('status')})"
            )
        jar: dict[str, str] = {}
        if observed:
            jar.update(_parse_set_cookie_header(_set_cookie_from_response(observed[-1])))
        cookie = _cookie_header(jar)
        login_all_headers = tuple(login_headers)
        if not any(str(name).lower() == "content-type" for name, _ in login_all_headers):
            login_all_headers += (("Content-Type", "application/json"),)
        if cookie:
            login_all_headers = _with_header(login_all_headers, "Cookie", cookie)
        login_pending = execute_live_request(
            store=self.store,
            evidence_store=self.evidence_store,
            engagement_id=str(engagement_id),
            method="POST",
            url=login_url,
            purpose=login_purpose,
            headers=login_all_headers,
            body=bytes(login_body),
            rollback_plan=login_recovery_plan,
            local_lab=True,
        )
        if login_pending.get("status") != "AWAITING_APPROVAL" or not login_pending.get("approval_id"):
            raise SessionLifecycleRefused(
                "the login operation did not produce a pending approval: "
                f"{login_pending.get('status')} {login_pending.get('message')}"
            )
        self._states[str(engagement_id)] = {
            "stage": "LOGIN_PENDING",
            "login_url": login_url,
            "protected_url": protected_url,
            "logout_url": logout_url,
            "login_body": bytes(login_body),
            "logout_body": bytes(logout_body),
            "login_headers": login_all_headers,
            "protected_headers": tuple(protected_headers),
            "logout_headers": tuple(logout_headers),
            "login_purpose": login_purpose,
            "logout_purpose": logout_purpose,
            "login_recovery_plan": login_recovery_plan,
            "logout_recovery_plan": logout_recovery_plan,
            "jar": jar,
            "cookie": cookie,
            "evidence_ids": [str(preauth["evidence_id"])],
        }
        return {
            "status": "AWAITING_LOGIN_APPROVAL",
            "approval_id": str(login_pending["approval_id"]),
            "operation_id": login_pending.get("operation_id"),
            "evidence_ids": [str(preauth["evidence_id"])],
            "preauth_cookie_captured": bool(jar),
            "network_request_sent": bool(preauth.get("network_request_sent")),
        }

    def complete_login(
        self, engagement_id: str, *, approval_id: str
    ) -> dict[str, object]:
        state = self._states.get(str(engagement_id))
        if state is None or state.get("stage") != "LOGIN_PENDING":
            raise SessionLifecycleRefused("no pending login approval for this Engagement")
        if self.store.get_engagement(str(engagement_id)) is None:
            raise SessionLifecycleRefused("the Engagement no longer exists")
        if self.store.is_global_kill_switch_active():
            raise SessionLifecycleRefused("the global kill switch is active")
        observed: list[dict[str, object]] = []
        with evidence_projection("AUTH-05"):
            result = execute_live_request(
                store=self.store,
                evidence_store=self.evidence_store,
                engagement_id=str(engagement_id),
                method="POST",
                url=str(state["login_url"]),
                purpose=str(state["login_purpose"]),
                headers=tuple(state["login_headers"]),  # type: ignore[arg-type]
                body=bytes(state["login_body"]),  # type: ignore[arg-type]
                rollback_plan=str(state["login_recovery_plan"]),
                approval_id=str(approval_id),
                local_lab=True,
                response_observer=observed.append,
            )
        if result.get("status") != "COMPLETED" or not result.get("evidence_id"):
            return {
                "status": result.get("status") or "REFUSED",
                "message": result.get("message") or "login was not completed",
                "evidence_ids": list(state["evidence_ids"]),
                "approval_consumed": False,
            }
        evidence_ids = list(state["evidence_ids"])
        evidence_ids.append(str(result["evidence_id"]))
        jar = dict(state["jar"])  # type: ignore[arg-type]
        if observed:
            jar.update(_parse_set_cookie_header(_set_cookie_from_response(observed[-1])))
        cookie = _cookie_header(jar)
        state["jar"] = jar
        state["cookie"] = cookie
        state["evidence_ids"] = evidence_ids
        if not cookie:
            self._states.pop(str(engagement_id), None)
            return {
                "status": "INCONCLUSIVE",
                "message": "login completed but no session cookie could be observed",
                "evidence_ids": evidence_ids,
                "approval_consumed": True,
            }
        protected_headers = _with_header(
            tuple(state["protected_headers"]),  # type: ignore[arg-type]
            "Cookie",
            cookie,
        )
        with evidence_projection("AUTH-05"):
            protected = execute_live_request(
                store=self.store,
                evidence_store=self.evidence_store,
                engagement_id=str(engagement_id),
                method="GET",
                url=str(state["protected_url"]),
                purpose="AUTH-05 authenticated session probe",
                headers=protected_headers,
                local_lab=True,
            )
        if protected.get("status") != "COMPLETED" or not protected.get("evidence_id"):
            self._states.pop(str(engagement_id), None)
            return {
                "status": "INCONCLUSIVE",
                "message": "post-login protected request did not complete",
                "evidence_ids": evidence_ids,
                "approval_consumed": True,
            }
        evidence_ids.append(str(protected["evidence_id"]))
        state["evidence_ids"] = evidence_ids
        logout_headers = tuple(state["logout_headers"])  # type: ignore[arg-type]
        if not any(str(name).lower() == "content-type" for name, _ in logout_headers):
            logout_headers += (("Content-Type", "application/json"),)
        logout_headers = _with_header(logout_headers, "Cookie", cookie)
        logout_pending = execute_live_request(
            store=self.store,
            evidence_store=self.evidence_store,
            engagement_id=str(engagement_id),
            method="POST",
            url=str(state["logout_url"]),
            purpose=str(state["logout_purpose"]),
            headers=logout_headers,
            body=bytes(state["logout_body"]),  # type: ignore[arg-type]
            rollback_plan=str(state["logout_recovery_plan"]),
            local_lab=True,
        )
        if logout_pending.get("status") != "AWAITING_APPROVAL" or not logout_pending.get("approval_id"):
            self._states.pop(str(engagement_id), None)
            return {
                "status": "INCONCLUSIVE",
                "message": "logout did not produce a pending approval",
                "evidence_ids": evidence_ids,
                "approval_consumed": True,
            }
        state["stage"] = "LOGOUT_PENDING"
        state["logout_headers"] = logout_headers
        return {
            "status": "AWAITING_LOGOUT_APPROVAL",
            "approval_id": str(logout_pending["approval_id"]),
            "operation_id": logout_pending.get("operation_id"),
            "evidence_ids": evidence_ids,
            "login_approval_consumed": True,
            "session_cookie_captured": True,
        }

    def complete_logout(
        self, engagement_id: str, *, approval_id: str
    ) -> dict[str, object]:
        state = self._states.get(str(engagement_id))
        if state is None or state.get("stage") != "LOGOUT_PENDING":
            raise SessionLifecycleRefused("no pending logout approval for this Engagement")
        if self.store.is_global_kill_switch_active():
            raise SessionLifecycleRefused("the global kill switch is active")
        observed: list[dict[str, object]] = []
        with evidence_projection("AUTH-05"):
            result = execute_live_request(
                store=self.store,
                evidence_store=self.evidence_store,
                engagement_id=str(engagement_id),
                method="POST",
                url=str(state["logout_url"]),
                purpose=str(state["logout_purpose"]),
                headers=tuple(state["logout_headers"]),  # type: ignore[arg-type]
                body=bytes(state["logout_body"]),  # type: ignore[arg-type]
                rollback_plan=str(state["logout_recovery_plan"]),
                approval_id=str(approval_id),
                local_lab=True,
                response_observer=observed.append,
            )
        evidence_ids = list(state["evidence_ids"])  # type: ignore[arg-type]
        if result.get("status") != "COMPLETED" or not result.get("evidence_id"):
            return {
                "status": result.get("status") or "REFUSED",
                "message": result.get("message") or "logout was not completed",
                "evidence_ids": evidence_ids,
            }
        evidence_ids.append(str(result["evidence_id"]))
        jar = dict(state["jar"])  # type: ignore[arg-type]
        if observed:
            for name, value in _parse_set_cookie_header(
                _set_cookie_from_response(observed[-1])
            ).items():
                if value in {"", "deleted"}:
                    jar.pop(name, None)
                else:
                    jar[name] = value
        # The final check deliberately retries the old credential in memory: a
        # server that revoked the session refuses it; a server that did not still
        # serves protected content, which is the finding.
        old_cookie = str(state["cookie"])
        final_headers = _with_header(
            tuple(state["protected_headers"]),  # type: ignore[arg-type]
            "Cookie",
            old_cookie,
        )
        with evidence_projection("AUTH-05"):
            final = execute_live_request(
                store=self.store,
                evidence_store=self.evidence_store,
                engagement_id=str(engagement_id),
                method="GET",
                url=str(state["protected_url"]),
                purpose="AUTH-05 post-logout revocation probe",
                headers=final_headers,
                local_lab=True,
            )
        if final.get("status") != "COMPLETED" or not final.get("evidence_id"):
            self._states.pop(str(engagement_id), None)
            return {
                "status": "INCONCLUSIVE",
                "message": "post-logout protected request did not complete",
                "evidence_ids": evidence_ids,
                "logout_approval_consumed": True,
            }
        evidence_ids.append(str(final["evidence_id"]))
        self._states.pop(str(engagement_id), None)
        verdict = self._verify_evidence(evidence_ids)
        self.store.record_event(
            str(engagement_id),
            "SESSION_LIFECYCLE_COMPLETED",
            {
                "subclass_id": "AUTH-05",
                "verdict": verdict.get("verdict"),
                "evidence_ids": evidence_ids,
            },
        )
        return {
            "status": "COMPLETED",
            "verdict": verdict,
            "evidence_ids": evidence_ids,
            "login_approval_consumed": True,
            "logout_approval_consumed": True,
        }

    def _verify_evidence(self, evidence_ids: list[str]) -> dict[str, object]:
        payloads: list[dict[str, object]] = []
        for evidence_id in evidence_ids:
            try:
                raw = self.evidence_store.read_verified(
                    evidence_id,
                    accessor="session-lifecycle-verifier",
                    purpose="AUTH-05 session lifecycle verification",
                )
                payload = json.loads(raw)
            except Exception:
                continue
            if isinstance(payload, dict):
                payloads.append(payload)
        if not payloads:
            return {
                "subclass": "AUTH-05",
                "verdict": "INCONCLUSIVE",
                "confirms": False,
                "reason": "no readable Evidence for the session lifecycle",
            }
        verdict = verify_class(
            "AUTH-05",
            {"dimensions": {"subclass_id": "AUTH-05"}},
            {"mapped": [{"_payload": payload} for payload in payloads]},
        )
        if verdict is None:
            return {
                "subclass": "AUTH-05",
                "verdict": "INCONCLUSIVE",
                "confirms": False,
                "reason": "the AUTH-05 verifier is not registered",
            }
        return verdict.to_dict()


__all__ = ["SessionLifecycleRefused", "SessionLifecycleService"]
