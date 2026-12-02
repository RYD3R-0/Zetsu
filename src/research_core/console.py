"""Interactive local researcher console over durable command sessions."""
from __future__ import annotations

import json
import shlex
from typing import TextIO

from research_core.researcher_session import ResearcherSessionService


class ResearcherConsole:
    def __init__(
        self,
        sessions: ResearcherSessionService,
        session_id: str,
        token: str,
        *,
        intervention: object | None = None,
        approval_center: object | None = None,
        evidence_hypothesis: object | None = None,
    ):
        self.sessions = sessions
        self.session_id = session_id
        self.token = token
        self.intervention = intervention
        self.approval_center = approval_center
        self.evidence_hypothesis = evidence_hypothesis
        session = sessions.store.get_researcher_session(session_id)
        if session is None:
            raise KeyError("Researcher session does not exist")
        self.engagement_id = str(session["engagement_id"])

    @staticmethod
    def help_text() -> str:
        return (
            "Commands: status, pause, resume, approvals, objections, adaptive, "
            "feedback, recovery, history, help, quit; actions: revise <action_id> "
            "<claim> --confidence --rationale, split <action_id> <title::claim>..., "
            "merge <action_id> <title> <claim>, approve <approval_id>, "
            "reject-approval <approval_id>, resolve <objection_id> <resolution>, "
            "record-feedback <knowledge_id> <ACCEPTED|REJECTED> <reason>"
        )

    def _action(self, action_id: str) -> dict[str, object]:
        action = next(
            (
                item
                for item in self.sessions.store.list_adaptive_actions(
                    self.engagement_id
                )
                if item["action_id"] == action_id
            ),
            None,
        )
        if action is None:
            raise KeyError("Adaptive action does not exist")
        return action

    def execute(self, line: str) -> tuple[bool, str]:
        command = line.strip()
        if not command:
            return True, ""
        if command in {"quit", "exit"}:
            return False, "Session console closed; durable session remains resumable."
        if command == "help":
            return True, self.help_text()
        if command == "history":
            resumed = self.sessions.resume(self.session_id, token=self.token)
            return True, json.dumps(
                {"context": resumed["context"], "commands": resumed["commands"]},
                indent=2,
            )
        try:
            parts = shlex.split(command)
        except ValueError as exc:
            return True, f"error: {exc}"
        verb = parts[0].lower()
        if verb in {"status", "pause", "resume", "approvals", "objections",
                    "adaptive", "feedback", "recovery"}:
            result = self.sessions.execute(
                self.session_id, token=self.token, command=verb
            )
            return True, json.dumps(result, indent=2)
        if verb == "revise" and len(parts) >= 3 and self.intervention is not None:
            action_id, claim = parts[1], parts[2]
            confidence = "MEDIUM"
            rationale = "Console revision."
            for index, part in enumerate(parts):
                if part == "--confidence" and index + 1 < len(parts):
                    confidence = parts[index + 1]
                if part == "--rationale" and index + 1 < len(parts):
                    rationale = parts[index + 1]
            payload = json.loads(str(self._action(action_id)["payload_json"]))
            result = self.intervention.revise_from_action(
                self.engagement_id,
                action_id,
                token=self.token,
                claim=claim,
                confidence=confidence,
                rationale=rationale,
                evidence_ids=payload.get("evidence_ids"),
            )
            return True, json.dumps(result, indent=2)
        if verb == "split" and len(parts) >= 4 and self.evidence_hypothesis is not None:
            action = self._action(parts[1])
            payload = json.loads(str(action["payload_json"]))
            children = []
            for child in parts[2:]:
                if "::" not in child:
                    return True, "error: split child must be title::claim"
                title, claim = child.split("::", 1)
                children.append({"title": title, "claim": claim})
            result = self.evidence_hypothesis.apply_split(
                str(action["hypothesis_id"]),
                token=self.token,
                evidence_ids=payload.get("evidence_ids", []),
                children=children,
                rationale="Console evidence-backed split.",
            )
            return True, json.dumps(result, indent=2)
        if verb == "merge" and len(parts) >= 4 and self.evidence_hypothesis is not None:
            action = self._action(parts[1])
            payload = json.loads(str(action["payload_json"]))
            result = self.evidence_hypothesis.apply_merge(
                [str(item) for item in payload.get("hypothesis_ids", [])],
                token=self.token,
                evidence_ids=payload.get("evidence_ids", []),
                title=parts[2],
                claim=parts[3],
                confidence="MEDIUM",
                rationale="Console evidence-backed merge.",
            )
            return True, json.dumps(result, indent=2)
        if verb in {"approve", "reject-approval"} and len(parts) == 2 and self.approval_center is not None:
            result = self.approval_center.decide(
                self.engagement_id,
                parts[1],
                token=self.token,
                approved=verb == "approve",
            )
            return True, json.dumps(result, indent=2)
        if verb == "resolve" and len(parts) >= 3 and self.intervention is not None:
            result = self.intervention.resolve_objection(
                self.engagement_id,
                parts[1],
                token=self.token,
                resolution=" ".join(parts[2:]),
            )
            return True, json.dumps(result, indent=2)
        if verb == "record-feedback" and len(parts) >= 4 and self.intervention is not None:
            result = self.intervention.record_learning_feedback(
                self.engagement_id,
                token=self.token,
                knowledge_id=parts[1],
                decision=parts[2],
                reason=" ".join(parts[3:]),
            )
            return True, json.dumps(result, indent=2)
        return True, "error: unknown or unsupported command; use help"

    def run(self, input_stream: TextIO, output_stream: TextIO) -> int:
        output_stream.write("Zetsu local researcher console (mock-only)\n")
        output_stream.write(self.help_text() + "\n")
        while True:
            output_stream.write("researcher> ")
            line = input_stream.readline()
            if not line:
                break
            try:
                keep_going, output = self.execute(line)
            except Exception as exc:
                output_stream.write(f"error: {type(exc).__name__}: {exc}\n")
                continue
            if output:
                output_stream.write(output + "\n")
            if not keep_going:
                break
        return 0
