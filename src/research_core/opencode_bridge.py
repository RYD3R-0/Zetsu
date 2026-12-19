"""Binding the Dashboard to the OpenCode session that is running Zetsu.

The problem this solves
-----------------------

When Zetsu runs under OpenCode, the Dashboard is not the system: it is a window onto a
system whose actual work is happening in another process, driven by a conversation.
A researcher looking at the Dashboard should be able to tell *which* Zetsu session is
running, on *which* engagement, without reading logs.

What this uses, and why
-----------------------

Only OpenCode's documented HTTP API (`/api/info`, `/api/session`, and the session
detail route), reached through the `opencode` CLI's own service discovery. It does not
read the session database, scrape logs, or parse private storage. Those are internal
formats: they change without notice, and depending on them would make Zetsu break on a
routine upgrade -- the opposite of environment-independent.

What it deliberately refuses to do
----------------------------------

* **It does not monitor unrelated conversations.** A session is only reported as
  Zetsu's when an authoritative Zetsu source says so: the session id is in Zetsu's own
  runtime binding table, or the environment named it at launch. Being a conversation in
  the same directory is not evidence.
* **It does not read conversation content.** Session metadata -- id, title, agent,
  model, timing, working directory -- is the minimum needed to identify the session.
  Prompts, tool output and message bodies are never fetched, so there is nothing to
  leak into the Dashboard or the evidence store.
* **It does not infer the target from the conversation.** A target named in a prompt is
  a candidate, not an engagement. The active engagement comes from Zetsu's own scope
  state; anything else is shown as unconfirmed.
* **It degrades honestly.** With no OpenCode service, or no binding, the Dashboard says
  so and the CLI keeps working. Nothing about the core depends on this module.

The binding is a row, not a guess
---------------------------------

`runtime_bindings` records "session X is running Zetsu engagement Y, in directory D,
bound at T". A binding is written when Zetsu starts under a host that identifies
itself, and confirmed by asking the host about that session id. A binding whose session
the host no longer knows is reported as `STALE` rather than deleted: the researcher
should see that a session ended, not find the record silently gone.
"""
from __future__ import annotations

import json
import os
import shutil
import time
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable

# How long a single `opencode api` call may take. The CLI does its own service
# discovery; a hung call must not hang the Dashboard.
_DEFAULT_TIMEOUT = 8.0

# How long a host session list is reused. Short enough that a session started seconds
# ago appears, long enough that a page read per event does not spawn a subprocess each
# time.
_SESSION_CACHE_TTL = 5.0

# The one field of a session record that identifies Zetsu as the driver. OpenCode
# exposes the agent name, and Zetsu runs under a named agent; anything else is another
# conversation that happens to share a directory.
_ZETSU_AGENT_HINTS = frozenset({"zetsu", "shepherd"})


class OpenCodeUnavailable(RuntimeError):
    """No OpenCode service could be reached. Not an error in Zetsu."""


@dataclass(frozen=True)
class SessionIdentity:
    """The minimum needed to say *which* session this is."""

    session_id: str
    title: str
    agent: str
    directory: str
    updated_at: int
    outcome: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "title": self.title,
            "agent": self.agent,
            "directory": self.directory,
            "updated_at": self.updated_at,
            "outcome": self.outcome,
        }


@dataclass(frozen=True)
class BindingState:
    """One binding, as the Dashboard should present it."""

    session_id: str
    engagement_id: str
    directory: str
    state: str  # CONFIRMED / STALE / UNCONFIRMED
    identity: SessionIdentity | None = None
    note: str = ""
    extras: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "engagement_id": self.engagement_id,
            "directory": self.directory,
            "state": self.state,
            "note": self.note,
            "identity": self.identity.to_dict() if self.identity else None,
            **self.extras,
        }


class OpenCodeSessionClient:
    """Reads session identity from OpenCode's documented HTTP API.

    The transport is injectable so tests can exercise the parser and the refusal
    paths without an OpenCode service, and so a different host integration can reuse
    the parsing without inheriting the subprocess.
    """

    def __init__(
        self,
        *,
        runner: Callable[[list[str]], tuple[int, str]] | None = None,
        executable: str | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
        cache_ttl: float = _SESSION_CACHE_TTL,
    ):
        self._runner = runner
        self._executable = (
            executable
            or os.environ.get("OPENCODE_BIN")
            or shutil.which("opencode")
            or "opencode"
        )
        self._timeout = timeout
        self._cache_ttl = max(0.0, float(cache_ttl))
        # `list_sessions` shells out to the host CLI, which takes a second or two. The
        # Dashboard calls `/api/state` on *every* recorded event, and a state read that
        # blocks on a subprocess makes the live indicator report a failed read while a
        # previous probe is still running. Measured: 6.5 seconds per state read, which
        # is longer than the event interval.
        #
        # Cached for a few seconds rather than not at all, because "which sessions exist
        # right now" does not need sub-second accuracy and a stale answer for five
        # seconds is not a wrong answer about the research state -- the research state
        # comes from the database, not from here.
        self._sessions_cache: tuple[float, list[SessionIdentity]] | None = None

    # -- transport ---------------------------------------------------------
    def _invoke(self, arguments: list[str]) -> tuple[int, str]:
        if self._runner is not None:
            return self._runner(arguments)
        try:
            completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
                [self._executable, "api", *arguments],
                capture_output=True,
                text=True,
                timeout=self._timeout,
                check=False,
                env={**os.environ, "OPENCODE_CLI_NO_UPDATE_CHECK": "1"},
            )
        except FileNotFoundError as exc:
            raise OpenCodeUnavailable(
                "the opencode executable is not available on this host"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise OpenCodeUnavailable(
                f"the opencode service did not answer within {self._timeout:g}s"
            ) from exc
        return completed.returncode, completed.stdout

    def _get(self, path: str) -> Any:
        code, stdout = self._invoke(["get", path])
        if code != 0:
            # The CLI reports connection failures on stderr and exits non-zero. The
            # message is not propagated verbatim: it can contain host paths.
            raise OpenCodeUnavailable("the opencode service is not reachable")
        text = stdout.strip()
        if not text:
            raise OpenCodeUnavailable("the opencode service returned no body")
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise OpenCodeUnavailable(
                "the opencode service returned a body that is not JSON"
            ) from exc

    # -- reads -------------------------------------------------------------
    def available(self) -> bool:
        """Whether a service can be reached at all. Cheap and side-effect free."""
        try:
            self._get("/api/info")
            return True
        except OpenCodeUnavailable:
            return False

    def info(self) -> dict[str, Any]:
        """Return the documented service-info object (version, pid, urls).

        Only identifiers and version information are exposed. A malformed body is
        reported as an unavailable host rather than returning unchecked data.
        """
        payload = self._get("/api/info")
        if not isinstance(payload, dict):
            raise OpenCodeUnavailable(
                "the opencode service info was not a JSON object"
            )
        return payload

    def list_sessions(self, *, limit: int = 50) -> list[SessionIdentity]:
        cached = self._sessions_cache
        if cached is not None and (time.monotonic() - cached[0]) < self._cache_ttl:
            return list(cached[1])[:limit]
        payload = self._get("/api/session")
        records = payload.get("data") if isinstance(payload, dict) else payload
        if not isinstance(records, list):
            raise OpenCodeUnavailable(
                "the opencode session list was not a list of sessions"
            )
        identities: list[SessionIdentity] = []
        for record in records[:limit]:
            identity = _to_identity(record)
            if identity is not None:
                identities.append(identity)
        if self._cache_ttl > 0:
            self._sessions_cache = (time.monotonic(), identities)
        return identities[:limit]

    def invalidate(self) -> None:
        """Drop the cached session list, for a caller that knows it changed."""
        self._sessions_cache = None

    def find(self, session_id: str) -> SessionIdentity | None:
        for identity in self.list_sessions(limit=200):
            if identity.session_id == session_id:
                return identity
        return None

    def child_sessions(self, session_id: str) -> list[SessionIdentity]:
        """Sessions whose work is part of *session_id*'s, by parent link.

        This is how subagent activity is attributed: a child session is a unit of
        work the parent started, so it belongs to the parent's engagement. It is not
        a way to discover new Zetsu sessions -- an unrelated conversation with a
        parent link to something else is never bound.
        """
        payload = self._get("/api/session")
        records = payload.get("data") if isinstance(payload, dict) else payload
        if not isinstance(records, list):
            return []
        children: list[SessionIdentity] = []
        for record in records:
            if not isinstance(record, dict):
                continue
            if str(record.get("parentID") or "") != session_id:
                continue
            identity = _to_identity(record)
            if identity is not None:
                children.append(identity)
        return children


def _to_identity(record: object) -> SessionIdentity | None:
    """Parse one session record, keeping only fields that identify it.

    Anything missing becomes empty rather than an error: a session whose title was
    never set is still a real session, and refusing to show it would hide the running
    system for a cosmetic reason.
    """
    if not isinstance(record, dict):
        return None
    session_id = str(record.get("id") or "").strip()
    if not session_id:
        return None
    location = record.get("location")
    directory = ""
    if isinstance(location, dict):
        directory = str(location.get("directory") or "")
    timing = record.get("time")
    updated = 0
    if isinstance(timing, dict):
        for key in ("updated", "created", "viewed"):
            value = timing.get(key)
            if isinstance(value, (int, float)):
                updated = int(value)
                break
    return SessionIdentity(
        session_id=session_id,
        title=str(record.get("title") or ""),
        agent=str(record.get("agent") or ""),
        directory=directory,
        updated_at=updated,
        outcome=str(record.get("outcome") or ""),
    )


class SessionBinder:
    """Binds a Dashboard engagement to the OpenCode session actually doing the work.

    Binding is explicit. Zetsu does not adopt a session because it looks plausible:
    the session id has to come from Zetsu's own environment at launch, or from a
    recorded binding, and the host has to confirm it exists.
    """

    def __init__(self, store: Any, client: OpenCodeSessionClient | None = None):
        self.store = store
        self.client = client or OpenCodeSessionClient()

    # -- discovery ---------------------------------------------------------
    @staticmethod
    def launch_session_id() -> str:
        """The session Zetsu was launched from, as the host declared it.

        `OPENCODE_SESSION_ID` is set by the host for the process it started. It is
        the only session id that may be adopted automatically, because it is the
        host's own statement about *this* process rather than an inference about
        some other conversation.
        """
        return str(os.environ.get("OPENCODE_SESSION_ID") or "").strip()

    def bind_launch_session(self, engagement_id: str) -> BindingState | None:
        """Bind the launching session to an engagement, once the host confirms it.

        Returns None when there is nothing to bind -- not running under OpenCode, or
        the host does not know the declared session. Absence is reported as absence;
        a binding is never invented.
        """
        session_id = self.launch_session_id()
        if not session_id:
            return None
        identity: SessionIdentity | None = None
        try:
            identity = self.client.find(session_id)
        except OpenCodeUnavailable:
            identity = None
        if identity is None:
            return None
        self.store.upsert_runtime_binding(
            session_id=session_id,
            engagement_id=engagement_id,
            directory=identity.directory,
            agent=identity.agent,
            title=identity.title,
        )
        return BindingState(
            session_id=session_id,
            engagement_id=engagement_id,
            directory=identity.directory,
            state="CONFIRMED",
            identity=identity,
            note="bound from the launching host's declared session id",
        )

    def bind_explicit(self, session_id: str, engagement_id: str) -> BindingState:
        """Bind a session the researcher named.

        The host must confirm the session exists before the binding is recorded: a
        typo would otherwise produce a binding to nothing, which looks identical to a
        session that ended.
        """
        session_id = str(session_id).strip()
        if not session_id:
            raise ValueError("A binding requires a session id")
        try:
            identity = self.client.find(session_id)
        except OpenCodeUnavailable as exc:
            raise ValueError(
                f"Cannot bind: the host session could not be confirmed ({exc})"
            ) from exc
        if identity is None:
            raise ValueError(
                "Cannot bind: no such session is known to the running host"
            )
        self.store.upsert_runtime_binding(
            session_id=session_id,
            engagement_id=engagement_id,
            directory=identity.directory,
            agent=identity.agent,
            title=identity.title,
        )
        return BindingState(
            session_id=session_id,
            engagement_id=engagement_id,
            directory=identity.directory,
            state="CONFIRMED",
            identity=identity,
            note="bound explicitly by the researcher",
        )

    # -- presentation ------------------------------------------------------
    def states(self, engagement_id: str) -> list[BindingState]:
        """Every binding for an engagement, with its *current* truth.

        A binding is a historical fact; whether the session is still running is a
        present one. They are reported together and separately, so the Dashboard can
        say "this was bound, and the host no longer knows it" rather than showing a
        dead session as live.
        """
        bindings = self.store.list_runtime_bindings(engagement_id)
        if not bindings:
            return []
        try:
            known = {item.session_id: item for item in self.client.list_sessions(limit=200)}
        except OpenCodeUnavailable:
            return [
                BindingState(
                    session_id=str(record["session_id"]),
                    engagement_id=str(record["engagement_id"]),
                    directory=str(record.get("directory") or ""),
                    state="UNCONFIRMED",
                    note="the host is not reachable, so this binding is unverified",
                )
                for record in bindings
            ]
        states: list[BindingState] = []
        for record in bindings:
            session_id = str(record["session_id"])
            identity = known.get(session_id)
            if identity is None:
                states.append(
                    BindingState(
                        session_id=session_id,
                        engagement_id=str(record["engagement_id"]),
                        directory=str(record.get("directory") or ""),
                        state="STALE",
                        note="the host no longer knows this session; it has ended",
                    )
                )
                continue
            states.append(
                BindingState(
                    session_id=session_id,
                    engagement_id=str(record["engagement_id"]),
                    directory=identity.directory,
                    state="CONFIRMED",
                    identity=identity,
                    note="running",
                )
            )
        return states

    def activity(self, engagement_id: str) -> dict[str, Any]:
        """A summary of what the bound sessions are doing.

        Deliberately metadata only. It answers "is it working, and on what" without
        reading a single message.
        """
        states = self.states(engagement_id)
        confirmed = [item for item in states if item.state == "CONFIRMED"]
        children: list[SessionIdentity] = []
        for state in confirmed:
            try:
                children.extend(self.client.child_sessions(state.session_id))
            except OpenCodeUnavailable:
                break
        return {
            "bindings": [item.to_dict() for item in states],
            "confirmed": len(confirmed),
            "stale": len([item for item in states if item.state == "STALE"]),
            "host_reachable": states[0].state != "UNCONFIRMED" if states else True,
            "active_work": [
                {
                    "session_id": child.session_id,
                    "title": child.title,
                    "agent": child.agent,
                    "outcome": child.outcome,
                }
                for child in children
            ],
            "working_directory": (
                confirmed[0].directory if confirmed else ""
            ),
        }


def zetsu_agent_hint(agent: str) -> bool:
    """Whether an agent name is one Zetsu itself runs under.

    Used only to *label* a session in the UI. It is never sufficient to bind one:
    a session running the same agent in a different project is a different session.
    """
    return str(agent).strip().lower() in _ZETSU_AGENT_HINTS


__all__ = [
    "BindingState",
    "OpenCodeSessionClient",
    "OpenCodeUnavailable",
    "SessionBinder",
    "SessionIdentity",
    "zetsu_agent_hint",
]
