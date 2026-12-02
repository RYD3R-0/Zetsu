"""Interactive local researcher console over durable command sessions."""
from __future__ import annotations

import json
from typing import TextIO

from research_core.researcher_session import ResearcherSessionService


class ResearcherConsole:
    def __init__(
        self,
        sessions: ResearcherSessionService,
        session_id: str,
        token: str,
    ):
        self.sessions = sessions
        self.session_id = session_id
        self.token = token

    @staticmethod
    def help_text() -> str:
        return (
            "Commands: status, pause, resume, approvals, objections, adaptive, "
            "feedback, recovery, history, help, quit"
        )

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
                {
                    "context": resumed["context"],
                    "commands": resumed["commands"],
                },
                indent=2,
            )
        result = self.sessions.execute(
            self.session_id, token=self.token, command=command
        )
        return True, json.dumps(result, indent=2)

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
