"""Multi-identity session profile files for live hunts.

A researcher with two accounts currently passes many command-line flags
(``--session-file``, ``--session-host``, ``--session-label``, and ``-b``
variants). This module lets that declaration live in one small reviewed JSON
profile file while keeping credential bytes in separate owner-only header files.
The profile is a declaration only: it contains no header values, never enables
egress, and the CLI still requires live mode and an explicit resume for a
non-active engagement.

Profile shape (all keys are exact and unknown keys are refused)::

    {
      "schema_version": 1,
      "sessions": [
        {
          "label": "account-a",
          "role": "USER",
          "tenant": "tenant-a",
          "headers_file": "account-a.headers",
          "hosts": ["app.example.test"]
        }
      ]
    }

Relative ``headers_file`` paths resolve against the profile directory. One or
two sessions are accepted because Zetsu's boundary classes use the two
``account-a`` / ``account-b`` contexts; more is a configuration mistake, not a
silent truncation.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

MAX_PROFILE_BYTES = 64 * 1024
MAX_SESSIONS = 2
_HOST = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
_ROLE = re.compile(r"^[A-Za-z0-9_.-]{1,40}$")
_ALLOWED_TOP = {"schema_version", "sessions"}
_ALLOWED_SESSION = {"label", "role", "tenant", "headers_file", "hosts"}


def _printable(value: object) -> str:
    text = "".join(
        character
        for character in str(value or "").strip()
        if ord(character) >= 32 and ord(character) != 127
    )
    return text


def _validate_host(value: object) -> str:
    host = str(value or "").strip().lower()
    if not host or len(host) > 253:
        raise ValueError("session host is empty or too long")
    if not _HOST.fullmatch(host) or ".." in host:
        raise ValueError(f"session host {host!r} is not a bare hostname")
    return host


def parse_session_profile(document: object) -> list[dict[str, object]]:
    """Validate the profile structure without reading any header file."""
    if not isinstance(document, dict):
        raise ValueError("session profile root must be a JSON object")
    unknown_top = sorted(set(document) - _ALLOWED_TOP)
    if unknown_top:
        raise ValueError(
            "session profile has unknown top-level key(s): "
            + ", ".join(unknown_top)
        )
    if document.get("schema_version", 1) != 1:
        raise ValueError("unsupported session profile schema_version")
    sessions = document.get("sessions")
    if not isinstance(sessions, list) or not sessions:
        raise ValueError("session profile requires a non-empty sessions array")
    if len(sessions) > MAX_SESSIONS:
        raise ValueError(
            f"session profile allows at most {MAX_SESSIONS} sessions"
        )
    specs: list[dict[str, object]] = []
    labels: set[str] = set()
    for index, entry in enumerate(sessions):
        prefix = f"session[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{prefix} must be an object")
        unknown = sorted(set(entry) - _ALLOWED_SESSION)
        if unknown:
            raise ValueError(
                f"{prefix} has unknown key(s): " + ", ".join(unknown)
            )
        label = _printable(entry.get("label"))
        if not label or len(label) > 80:
            raise ValueError(f"{prefix} label must be printable text (1-80 chars)")
        if label.casefold() in labels:
            raise ValueError("session labels must be distinct")
        labels.add(label.casefold())
        role = _printable(entry.get("role") or "USER")
        if not _ROLE.fullmatch(role):
            raise ValueError(f"{prefix} role contains unsupported characters")
        tenant = _printable(entry.get("tenant") or "")
        if len(tenant) > 64:
            raise ValueError(f"{prefix} tenant must be at most 64 characters")
        headers_file = _printable(entry.get("headers_file"))
        if not headers_file:
            raise ValueError(f"{prefix} headers_file is required")
        hosts_raw = entry.get("hosts")
        if not isinstance(hosts_raw, list) or not hosts_raw:
            raise ValueError(f"{prefix} requires at least one host")
        hosts: list[str] = []
        for host in hosts_raw:
            normalized = _validate_host(host)
            if normalized not in hosts:
                hosts.append(normalized)
        specs.append(
            {
                "account_context": "account-a" if index == 0 else "account-b",
                "label": label,
                "role": role,
                "tenant": tenant,
                "headers_file": headers_file,
                "hosts": tuple(hosts),
            }
        )
    return specs


def load_session_profile(
    path: Path | str,
    *,
    header_reader,
) -> list[dict[str, object]]:
    """Read a profile and its referenced owner-only header files.

    ``header_reader`` is the existing CLI credential reader, so the profile path
    cannot weaken the owner-only/host-binding rules. Header values stay in the
    returned objects for the run and are never echoed in error messages.
    """
    profile_path = Path(path).expanduser()
    if profile_path.is_symlink():
        raise PermissionError("session profile must not be a symlink")
    if not profile_path.is_file():
        raise ValueError("session profile does not exist or is not a regular file")
    size = profile_path.stat().st_size
    if size > MAX_PROFILE_BYTES:
        raise ValueError(
            f"session profile exceeds the {MAX_PROFILE_BYTES}-byte limit"
        )
    try:
        document = json.loads(profile_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"session profile is not valid JSON ({type(exc).__name__})"
        ) from exc
    specs = parse_session_profile(document)
    base = profile_path.resolve().parent
    result: list[dict[str, object]] = []
    for spec in specs:
        candidate = Path(str(spec["headers_file"])).expanduser()
        if not candidate.is_absolute():
            candidate = base / candidate
        if candidate.is_symlink():
            raise PermissionError("session headers file must not be a symlink")
        try:
            headers = header_reader(candidate)
        except (OSError, ValueError, PermissionError) as exc:
            # Do not include the path or header bytes in the error; the caller
            # reports a refusal and the operator knows which profile failed.
            raise ValueError(
                f"session headers for {spec['account_context']} refused: {type(exc).__name__}"
            ) from exc
        result.append({**spec, "headers": headers})
    return result


__all__ = ["load_session_profile", "parse_session_profile"]
