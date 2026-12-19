"""Origin-scoped browser cookie export import into owner-only header files.

Imports a researcher's own exported browser cookies (Playwright/Chrome storage
JSON or Netscape cookies.txt) and writes one host-scoped ``Cookie`` header file
for Zetsu's existing session bindings. This is the native, credential-conscious
equivalent of competitor authenticated-session/profile tooling:

* parsing is local; no browser or network process is started;
* cookies are filtered to the requested host using domain matching with a dot
  boundary (a cookie for ``example.com`` never matches ``notexample.com``);
* malformed cookies, header-injection characters, expired lifetime entries,
  oversized files and unsafe output paths are refused;
* the output header file is created exclusively with mode 0600 and contains
  only the matched ``Cookie`` header;
* summaries and errors list cookie names/counts only, never cookie values.

The imported file is still just a researcher-supplied credential file. It is
read once per live run and is subject to all existing host-binding/redaction
rules; importing it grants no scope or execution authority.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import time
from pathlib import Path

MAX_EXPORT_BYTES = 2 * 1024 * 1024
MAX_COOKIES = 500
MAX_COOKIE_NAME = 128
MAX_COOKIE_VALUE = 4096
MAX_PATH_CHARS = 256

_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_COOKIE_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,128}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _clean_text(value: object, *, limit: int) -> str:
    return str(value if value is not None else "")[:limit]


def normalise_cookie_domain(value: object) -> str:
    raw = _clean_text(value, limit=260).strip().lower().rstrip(".")
    if raw.startswith("."):
        raw = raw[1:]
    if not raw or len(raw) > 253:
        return ""
    if any(character in raw for character in "/\\:@[] \t\r\n") or ".." in raw:
        return ""
    try:
        address = ipaddress.ip_address(raw)
    except ValueError:
        address = None
    if address is not None:
        return str(address)
    labels = raw.split(".")
    if any(not label or not _HOST_LABEL.fullmatch(label) for label in labels):
        return ""
    return raw


def normalise_cookie_host(value: object) -> str:
    raw = _clean_text(value, limit=300).strip().lower()
    if "://" in raw or "/" in raw or raw.startswith("[") or ":" in raw:
        # Bare IPv6 host or host:port is ambiguous for cookie scoping here.
        return ""
    return normalise_cookie_domain(raw)


def _validate_cookie(item: object) -> dict[str, object] | None:
    if not isinstance(item, dict):
        return None
    name = _clean_text(item.get("name"), limit=MAX_COOKIE_NAME)
    if not name or not _COOKIE_NAME.fullmatch(name):
        return None
    value = str(item.get("value") if item.get("value") is not None else "")
    if len(value) > MAX_COOKIE_VALUE or _CONTROL.search(value) or ";" in value:
        return None
    domain_raw = item.get("domain") or item.get("host") or ""
    domain = normalise_cookie_domain(domain_raw)
    if not domain:
        return None
    path = _clean_text(item.get("path") or "/", limit=MAX_PATH_CHARS)
    if not path.startswith("/") or _CONTROL.search(path) or ";" in path or " " in path:
        path = "/"
    expires_raw = item.get("expires", item.get("expirationDate", item.get("expiry")))
    expires: float | None = None
    if expires_raw not in (None, "", -1, 0, "0", "session"):
        try:
            parsed = float(expires_raw)
        except (TypeError, ValueError):
            parsed = None
        if parsed is not None and parsed > 0:
            expires = parsed
    if expires is not None and expires < time.time():
        return None
    host_only = bool(item.get("hostOnly") or item.get("host_only"))
    return {
        "name": name,
        "value": value,
        "domain": domain,
        "raw_domain": str(domain_raw),
        "path": path,
        "secure": bool(item.get("secure")),
        "http_only": bool(item.get("httpOnly") or item.get("http_only")),
        "same_site": _clean_text(
            item.get("sameSite") or item.get("same_site") or "", limit=32
        ),
        "expires": expires,
        "host_only": host_only,
    }


def _parse_netscape_line(line: str) -> dict[str, object] | None:
    text = line.rstrip("\r\n")
    http_only = False
    if text.startswith("#HttpOnly_"):
        http_only = True
        text = text[len("#HttpOnly_") :]
    elif text.lstrip().startswith("#") or not text.strip():
        return None
    fields = text.split("\t")
    if len(fields) < 7:
        return None
    domain, _include_subdomains, path, secure, expiry, name, value = fields[:7]
    parsed: dict[str, object] = {
        "name": name,
        "value": value,
        "domain": domain,
        "path": path or "/",
        "secure": str(secure).strip().upper() == "TRUE",
        "httpOnly": http_only,
    }
    try:
        expiry_number = float(str(expiry).strip())
    except (TypeError, ValueError):
        expiry_number = 0.5
    if expiry_number > 0:
        parsed["expires"] = expiry_number
    return parsed


def parse_cookie_export(data: bytes | str, *, name: str = "") -> dict[str, object]:
    """Parse Playwright/Chrome JSON or Netscape cookie text into normalized items."""
    if isinstance(data, bytes):
        if len(data) > MAX_EXPORT_BYTES:
            raise ValueError("cookie export exceeds the import size limit")
        if b"\x00" in data[:4096]:
            raise ValueError("cookie export contains NUL bytes")
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ValueError("cookie export is not valid UTF-8 text") from exc
    else:
        text = str(data).lstrip("\ufeff")
        if len(text.encode("utf-8", errors="ignore")) > MAX_EXPORT_BYTES:
            raise ValueError("cookie export exceeds the import size limit")
    if not text.strip():
        raise ValueError("cookie export is empty")
    stripped = text.lstrip()
    raw_items: list[object] = []
    export_format = "netscape"
    if stripped.startswith(("{", "[")):
        export_format = "json"
        try:
            document = json.loads(stripped)
        except (json.JSONDecodeError, ValueError) as exc:
            raise ValueError("cookie JSON export is not valid JSON") from exc
        if isinstance(document, dict) and isinstance(document.get("cookies"), list):
            raw_items = list(document["cookies"])
        elif isinstance(document, list):
            raw_items = list(document)
        elif isinstance(document, dict) and not any(
            key in document for key in ("cookies", "name", "value")
        ):
            raise ValueError("cookie JSON export has no cookies list or cookie object")
        else:
            raw_items = [document]
    else:
        raw_items = [
            item
            for item in (_parse_netscape_line(line) for line in text.splitlines())
            if item is not None
        ]
    if not raw_items:
        raise ValueError("cookie export contains no readable cookie entries")
    cookies: dict[tuple[str, str, str], dict[str, object]] = {}
    rejected = 0
    for item in raw_items[: MAX_COOKIES * 4]:
        cookie = _validate_cookie(item)
        if cookie is None:
            rejected += 1
            continue
        key = (
            str(cookie["domain"]),
            str(cookie["name"]),
            str(cookie["path"]),
        )
        cookies[key] = cookie
        if len(cookies) >= MAX_COOKIES:
            break
    if not cookies:
        raise ValueError("cookie export contains no valid, unexpired cookies")
    return {
        "format": export_format,
        "name": Path(str(name or "cookies")).name,
        "cookies": [cookies[key] for key in sorted(cookies)],
        "rejected_entries": rejected,
    }


def cookie_matches_host(cookie: dict[str, object], host: str) -> bool:
    domain = normalise_cookie_domain(cookie.get("domain"))
    target = normalise_cookie_host(host)
    if not domain or not target:
        return False
    if bool(cookie.get("host_only")):
        return target == domain
    return target == domain or target.endswith("." + domain)


def build_cookie_header(
    cookies: list[dict[str, object]], *, host: str
) -> tuple[str, list[str]]:
    """Build one Cookie header from host-matched cookies (values stay internal)."""
    matched = [item for item in cookies if cookie_matches_host(item, host)]
    matched.sort(
        key=lambda item: (-len(str(item.get("path") or "/")), str(item.get("name")))
    )
    seen_names: set[str] = set()
    pairs: list[str] = []
    names: list[str] = []
    for cookie in matched:
        name = str(cookie.get("name") or "")
        if name in seen_names:
            continue
        seen_names.add(name)
        value = str(cookie.get("value") or "")
        if (
            not _COOKIE_NAME.fullmatch(name)
            or _CONTROL.search(value)
            or ";" in value
        ):
            raise ValueError("cookie contains unsafe header characters")
        pairs.append(f"{name}={value}")
        names.append(name)
    if not pairs:
        raise ValueError("no unexpired cookie matches the requested host")
    header = "Cookie: " + "; ".join(pairs)
    if _CONTROL.search(header) or "\r" in header or "\n" in header:
        raise ValueError("cookie header contains unsafe characters")
    return header, names


def import_cookies_to_header_file(
    export_path: Path | str,
    *,
    output_path: Path | str,
    host: str,
    label: str = "",
) -> dict[str, object]:
    """Read a cookie export and create one owner-only host-scoped header file."""
    source = Path(export_path).expanduser()
    if source.is_symlink():
        raise PermissionError("cookie export must not be a symlink")
    if not source.is_file():
        raise ValueError("cookie export does not exist or is not a regular file")
    size = source.stat().st_size
    if size > MAX_EXPORT_BYTES:
        raise ValueError("cookie export exceeds the import size limit")
    try:
        raw = source.read_bytes()
    except OSError as exc:
        raise ValueError(
            f"cookie export could not be read: {type(exc).__name__}"
        ) from exc
    parsed = parse_cookie_export(raw, name=source.name)
    clean_host = normalise_cookie_host(host)
    if not clean_host:
        raise ValueError("cookie import requires a bare hostname (no scheme or port)")
    header, names = build_cookie_header(
        list(parsed["cookies"]), host=clean_host
    )
    target = Path(output_path).expanduser()
    if target.is_symlink():
        raise PermissionError("session header output must not be a symlink")
    if not target.parent.exists() or not target.parent.is_dir():
        raise ValueError("session header output parent directory does not exist")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd: int | None = None
    try:
        fd = os.open(str(target), flags, 0o600)
        os.fchmod(fd, 0o600)
        os.write(fd, (header + "\n").encode("utf-8"))
        os.fsync(fd)
    except FileExistsError as exc:
        raise ValueError("session header output already exists; refusing to overwrite") from exc
    except OSError as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
            fd = None
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
        raise ValueError(
            f"session header output could not be written: {type(exc).__name__}"
        ) from exc
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    return {
        "format": parsed["format"],
        "label": _clean_text(label, limit=120),
        "host": clean_host,
        "cookie_count": len(names),
        "cookie_names": names,
        "rejected_entries": int(parsed["rejected_entries"]),
        "header_file": str(target),
        "permissions": "0600",
        "raw_values_returned": False,
        "network_request_sent": False,
        "note": (
            "Owner-only host-scoped Cookie header file created. Pass it through the "
            "existing --session-file/--session-host binding; it grants no scope or "
            "execution authority."
        ),
    }


__all__ = [
    "build_cookie_header",
    "cookie_matches_host",
    "import_cookies_to_header_file",
    "normalise_cookie_domain",
    "normalise_cookie_host",
    "parse_cookie_export",
]
