"""Durable, identity-bound researcher command sessions with continuity."""
from __future__ import annotations

from research_core.dashboard import DashboardService
from research_core.identity import IdentityDenied, LocalIdentityAuthority
from research_core.store import Store


class ResearcherSessionService:
    def __init__(
        self,
        store: Store,
        identity_authority: LocalIdentityAuthority,
        dashboard: DashboardService,
        intervention: object | None = None,
    ):
        self.store = store
        self.identity_authority = identity_authority
        self.dashboard = dashboard
        self.intervention = intervention

    def _claims(self, token: str, engagement_id: str, *, principal_id: str | None = None):
        claims = self.identity_authority.verify(token)
        if claims.role not in {"RESEARCHER", "APPROVER"}:
            raise IdentityDenied("Identity lacks researcher privileges")
        if claims.engagement_id is not None and claims.engagement_id != engagement_id:
            raise IdentityDenied("Identity is bound to another Engagement")
        if principal_id is not None and claims.principal_id != principal_id:
            raise IdentityDenied("Identity does not own this researcher session")
        return claims

    def start(self, engagement_id: str, *, token: str) -> dict[str, object]:
        claims = self._claims(token, engagement_id)
        session = self.store.create_researcher_session(
            engagement_id,
            principal_id=claims.principal_id,
            context={"last_command": None, "command_count": 0},
        )
        return {
            "session_id": session["session_id"],
            "engagement_id": engagement_id,
            "principal_id": claims.principal_id,
            "state": session["state"],
            "context": {"last_command": None, "command_count": 0},
            "note": "The identity token is not stored in the session.",
        }

    def execute(
        self,
        session_id: str,
        *,
        token: str,
        command: str,
        dedup_key: str | None = None,
    ) -> dict[str, object]:
        session = self.store.get_researcher_session(session_id)
        if session is None:
            raise KeyError("Researcher session does not exist")
        claims = self._claims(
            token, str(session["engagement_id"]), principal_id=str(session["principal_id"])
        )
        if session["state"] != "ACTIVE":
            raise ValueError("Researcher session is not active")
        if dedup_key is not None:
            existing = next(
                (
                    item
                    for item in self.store.list_researcher_commands(session_id)
                    if item["dedup_key"] == dedup_key
                ),
                None,
            )
            if existing is not None:
                if existing["status"] == "RUNNING":
                    self.store.finish_researcher_command(
                        str(existing["command_id"]),
                        status="INTERRUPTED",
                        result={"reason": "duplicate observed while running"},
                    )
                    raise ValueError(
                        "Command was interrupted; resume the session before retrying"
                    )
                return {
                    "command_id": existing["command_id"],
                    "status": existing["status"],
                    "duplicate": True,
                    "result": __import__("json").loads(str(existing["result_json"])),
                }
        record = self.store.create_researcher_command(
            session_id,
            engagement_id=str(session["engagement_id"]),
            command_text=command,
            dedup_key=dedup_key,
        )
        try:
            result = self.dashboard.command(str(session["engagement_id"]), command)
        except Exception:
            self.store.finish_researcher_command(
                str(record["command_id"]),
                status="FAILED",
                result={"error": "command execution failed"},
            )
            raise
        finished = self.store.finish_researcher_command(
            str(record["command_id"]), status="COMPLETED", result=result
        )
        context = __import__("json").loads(str(session["context_json"]))
        context["last_command"] = command
        context["last_command_id"] = str(record["command_id"])
        context["last_status"] = "COMPLETED"
        context["command_count"] = int(context.get("command_count", 0)) + 1
        self.store.update_researcher_session(
            session_id, state="ACTIVE", context=context
        )
        return {
            "command_id": finished["command_id"],
            "status": finished["status"],
            "duplicate": False,
            "result": result,
            "principal_id": claims.principal_id,
        }

    def resume(self, session_id: str, *, token: str) -> dict[str, object]:
        session = self.store.get_researcher_session(session_id)
        if session is None:
            raise KeyError("Researcher session does not exist")
        claims = self._claims(
            token, str(session["engagement_id"]), principal_id=str(session["principal_id"])
        )
        interrupted = []
        for command in self.store.list_researcher_commands(session_id):
            if command["status"] == "RUNNING":
                self.store.finish_researcher_command(
                    str(command["command_id"]),
                    status="INTERRUPTED",
                    result={"reason": "resumed after interruption"},
                )
                interrupted.append(command["command_id"])
        context = __import__("json").loads(str(session["context_json"]))
        context["interrupted_commands"] = interrupted
        self.store.update_researcher_session(
            session_id, state=str(session["state"]), context=context
        )
        snapshot = None
        if self.intervention is not None:
            snapshot = self.intervention.snapshot(str(session["engagement_id"]))
        return {
            "session_id": session_id,
            "engagement_id": session["engagement_id"],
            "principal_id": claims.principal_id,
            "state": session["state"],
            "context": context,
            "commands": self.store.list_researcher_commands(session_id),
            "dashboard": self.dashboard.summary(str(session["engagement_id"])),
            "intervention": snapshot,
            "interrupted_commands": interrupted,
            "note": "RUNNING commands are marked INTERRUPTED; no command is blindly replayed.",
        }

    def close(self, session_id: str, *, token: str) -> dict[str, object]:
        session = self.store.get_researcher_session(session_id)
        if session is None:
            raise KeyError("Researcher session does not exist")
        self._claims(
            token, str(session["engagement_id"]), principal_id=str(session["principal_id"])
        )
        context = __import__("json").loads(str(session["context_json"]))
        updated = self.store.update_researcher_session(
            session_id, state="CLOSED", context=context
        )
        return {"session_id": session_id, "state": updated["state"]}

    def switch_engagement(
        self,
        session_id: str,
        *,
        token: str,
        engagement_id: str,
        reason: str = "Researcher switched engagement in the console.",
    ) -> dict[str, object]:
        """Rebind this durable session to another Engagement.

        An identity token that is itself bound to one Engagement cannot be used
        to reach another; that is a scope boundary, not a UI preference. An
        unbound researcher/approver token may switch. The previous Engagement is
        left untouched, so pausing or completing it remains an explicit action.
        """
        session = self.store.get_researcher_session(session_id)
        if session is None:
            raise KeyError("Researcher session does not exist")
        claims = self._claims(
            token,
            engagement_id,
            principal_id=str(session["principal_id"]),
        )
        updated = self.store.rebind_researcher_session(
            session_id,
            engagement_id=engagement_id,
            principal_id=claims.principal_id,
            reason=reason,
        )
        return {
            "session_id": session_id,
            "engagement_id": updated["engagement_id"],
            "principal_id": claims.principal_id,
            "state": updated["state"],
            "previous_engagement_id": session["engagement_id"],
        }
