"""Onboarding a program from its published page.

The researcher supplies one thing: the URL of a bug bounty program. Everything else --
the program name, what is in scope, what is explicitly excluded, the rate limit, whether a
safe harbour exists -- is *published on that page*, and Zetsu should read it rather than
have it transcribed by hand.

Why a browser is required
-------------------------

Measured against a real Bugcrowd program: the server-rendered HTML is a 109 KB JavaScript
shell. It contains the page title and nothing else useful -- no scope list, no target
hosts. The scope is fetched by the application after load. A plain HTTP fetch therefore
returns a page that *looks* successful and contains no scope at all, and a parser run
against it would either find nothing or, worse, guess.

So discovery goes through a rendered page. When no browser is available the capability
reports that plainly instead of parsing a shell and inventing a scope.

What it will not do
-------------------

* **It does not invent a target.** A scope entry is a token that literally appeared in the
  rendered page. There is no completion, no guessing at a domain from a program name, and
  no "likely" assets.
* **It does not decide what is authorized.** It produces a *draft*: the scope it read, the
  exclusions it read, and a list of things it could not determine. A researcher reviews it
  and activates the engagement. Discovery is not authorisation.
* **It does not silently drop what it could not classify.** A hostname that appeared
  somewhere on the page but not inside a recognised scope section is reported as
  unclassified rather than promoted into scope.

Extraction approach
-------------------

Text, not markup. The page is a React application whose DOM changes with every release, so
tying the parser to class names would break on their next deploy. Instead the rendered text
is scanned for the headings programs actually use ("In scope", "Out of scope", "Rewards",
"Rate limit") and for hostname-shaped tokens near them, with these rules:

  * a token is a candidate host if it looks like a domain (`a.b`, optional leading `*.`,
    optional path) and is not a URL of the platform itself;
  * the section it appears under decides whether it is included or excluded;
  * a token in neither section is reported as unclassified.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# Headings programs use. Matched case-insensitively on their own line or at the start of a
# block, because that is how they survive both plain HTML and a rendered app.
_IN_SCOPE_HEADING = re.compile(
    r"(?im)^\s*(?:in[- ]?scope|scope(?:\s+of\s+the\s+program)?|targets?|"
    r"eligible\s+(?:assets|targets)|what\s+is\s+in\s+scope)\s*:?\s*$"
)
_OUT_SCOPE_HEADING = re.compile(
    r"(?im)^\s*(?:out[- ]of[- ]?scope|not\s+in\s+scope|exclusions?|"
    r"ineligible\s+(?:assets|targets)|do\s+not\s+test)\s*:?\s*$"
)
_RATE_LIMIT = re.compile(
    r"(?i)(?:rate\s*limit|requests?\s*(?:per|/)\s*(?:hour|minute|second|day)|"
    r"no\s+more\s+than)\s*[^.\n]{0,60}?(\d[\d,]{2,})\s*"
    r"(?:requests?)?\s*(?:per|/|a|an|each)\s*(hour|minute|second|day)"
)
_SAFE_HARBOUR = re.compile(
    r"(?i)(?:safe\s*harbou?r|authorized\s+per\s+policy|cfaa|dmca\s+exemption|"
    r"good\s+faith)"
)
_PROGRAM_NAME = re.compile(r"(?i)^\s*(?:bug\s*bounty\s*:?\s*)?(.+?)\s*[-|]\s*(?:bugcrowd|hackerone|intigriti)\s*$")

# A hostname-shaped token: optional wildcard, labels, a dot, a TLD. A trailing path or port
# is kept because a scope entry legitimately includes them.
_HOST = re.compile(
    r"^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
    r"(?::\d{1,5})?(?:/[^\s]*)?$",
    re.IGNORECASE,
)
_IPV4_HOST = re.compile(
    r"^(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/[^\s]*)?$"
)

# Domains that belong to the platform, not to the program. A scope list never includes
# them, and treating one as a target would be a scope error.
_PLATFORM_HOSTS = (
    "bugcrowd.com",
    "hackerone.com",
    "intigriti.com",
    "yeswehack.com",
    "synack.com",
    "bugcrowdusercontent.com",
    "google.com",
    # An app-store listing is a *pointer* to the asset, not the asset. A program that lists
    # an iOS or Android app means "test the app"; it does not authorise scanning a
    # storefront, and turning that URL into a web scope would do exactly that. The
    # storefront hosts are named specifically: excluding all of `apple.com` would silently
    # drop a legitimate scope entry for a program that actually owns that domain.
    "apps.apple.com",
    "itunes.apple.com",
    "play.google.com",
    "github.com",
    "twitter.com",
    "x.com",
    "linkedin.com",
    "youtube.com",
)

# Lines that are navigation or chrome rather than scope entries.
_NOISE = re.compile(
    r"(?i)\b(?:cookie|privacy|terms|log\s*in|sign\s*up|newsletter|"
    r"contact|support|report\s+a\s+bug|disclosure|leaderboard|rewards?\s+total)\b"
)
_METHOD_TOKENS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
_METHOD_RULE_RE = re.compile(
    r"(?i)\b(?:only|permitted|allowed|must\s+be|may\s+use|can\s+use)\b"
)
_NEGATIVE_RULE_RE = re.compile(
    r"(?i)\b(?:not\s+permitted|not\s+allowed|prohibited|forbidden|"
    r"disallowed|do\s+not|don't|must\s+not|never|no\s+destructive|"
    r"no\s+denial|no\s+dos|no\s+spam|no\s+social\s+engineering)\b"
)
_PROHIBITION_PHRASES = (
    "not permitted",
    "not allowed",
    "prohibited",
    "forbidden",
    "disallowed",
    "do not",
    "don't",
    "must not",
    "never",
    "no destructive",
    "no denial",
    "no dos",
    "no spam",
    "no social engineering",
)
_REQUIRED_HEADER_RE = re.compile(
    r"(?i)\b(?:(?:required|mandatory)\s+headers?\s*[:\-]\s*|"
    r"header\s*[:\-]\s*)([A-Za-z0-9-]{2,64})\b"
)
_TESTING_RULE_RE = re.compile(
    r"(?i)(?:\btesting\s+(?:period|is|window|must)\b|\brate\s*limit\b|"
    r"\bsafe\s+harbou?r\b|\bdo\s+not\b|\bmust\s+not\b|"
    r"\bnot\s+(?:permitted|allowed)\b|\bprohibited\b|\bforbidden\b|"
    r"\bdisallowed\b|\b(?:required|mandatory)\s+headers?\b|"
    r"\baccounts?\s+must\b|\bonly\s+interact\b|\bnon-disruptive\b|"
    r"\bresearchers?\s+must\b|\bmust\s+(?:demonstrate|include|be\s+within)\b|"
    r"\bonly\s+test\b|\bwithin\s+the\s+(?:scope|program)\b)"
)
_NAV_LINE_RE = re.compile(
    r"(?i)^(?:engagements?\b|bug\s*bounty\b$|testing\s+period$|"
    r"skipped?\s+to\b|toggle\s+navigation|open\s+menu|close\s+menu)"
)


@dataclass
class DiscoveredProgram:
    """What a program page stated, and what it did not.

    `unclassified` exists so a token the parser could not place is visible. Silently
    dropping it would hide a target the researcher might need; silently promoting it would
    be a scope error.
    """

    source_url: str
    program_name: str = ""
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    unclassified: list[str] = field(default_factory=list)
    rate_limit_per_hour: int = 0
    safe_harbour: bool = False
    methods_permitted: list[str] = field(default_factory=list)
    prohibitions: list[str] = field(default_factory=list)
    required_headers: list[str] = field(default_factory=list)
    testing_rules: list[str] = field(default_factory=list)
    fetched_with: str = ""
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_url": self.source_url,
            "program_name": self.program_name,
            "in_scope": list(self.in_scope),
            "out_of_scope": list(self.out_of_scope),
            "unclassified": list(self.unclassified),
            "rate_limit_per_hour": self.rate_limit_per_hour,
            "safe_harbour": self.safe_harbour,
            "methods_permitted": list(self.methods_permitted),
            "prohibitions": list(self.prohibitions),
            "required_headers": list(self.required_headers),
            "testing_rules": list(self.testing_rules),
            "fetched_with": self.fetched_with,
            "notes": list(self.notes),
        }

    def policy_text(self) -> str:
        """A program policy document built only from what the page stated.

        Shaped like the briefs the ingestor already parses, so the same review path
        applies: ingested as a draft, reviewed by a researcher, and only then active.
        """
        lines = [f"# {self.program_name or 'Program'}", ""]
        lines.append(f"Source: {self.source_url}")
        lines.append("")
        lines.append("## In scope")
        lines.extend(f"- {item}" for item in self.in_scope) if self.in_scope else lines.append(
            "- (none read from the page)"
        )
        if self.out_of_scope:
            lines.append("")
            lines.append("## Out of scope")
            lines.extend(f"- {item}" for item in self.out_of_scope)
        lines.append("")
        lines.append("## Rules")
        if self.methods_permitted:
            lines.append(
                f"- {' and '.join(self.methods_permitted)} requests are permitted"
            )
        else:
            lines.append(
                "- Only GET and HEAD requests are permitted "
                "(conservative Zetsu default: the page did not state permitted methods)"
            )
        rate = self.rate_limit_per_hour or 600
        lines.append(f"- Rate limit: {rate} requests per hour")
        if self.prohibitions:
            for item in self.prohibitions:
                lines.append(f"- {item}")
        else:
            lines.append("- Non-disruptive testing only")
            lines.append("- Only interact with accounts you own")
        for header in self.required_headers:
            lines.append(f"- Required header: {header}")
        return "\n".join(lines) + "\n"


# Snapshot and markup both decorate lines. A heading may arrive as "In scope", as
# `- heading "In scope" [level=3]`, or as `  - text: "In scope"`. Normalising the line
# before matching is what lets one parser read a plain page and an accessibility tree.
def _clean_line(line: str) -> str:
    """Strip list/heading/YAML decoration so headings and tokens can be matched."""
    text = line.strip()
    text = re.sub(r"\[ref=[^\]]*\]", " ", text)
    text = re.sub(r"\[level=\d+\]", " ", text)
    # The list marker comes off before the element-type label. The other order left
    # `heading "In scope` intact, so a snapshot line never matched a heading pattern and
    # the section it opened never existed -- measured while onboarding a real program,
    # where every scope entry fell through to `unclassified`.
    text = text.lstrip("-*\u2022 ").strip()
    text = re.sub(
        r"(?i)^(?:generic|heading|text|listitem|link|paragraph|strong|emphasis|"
        r"statictext|cell|row|button)\b\s*",
        "",
        text,
    )
    text = text.lstrip(":\"\u201c\u2018' ").strip()
    text = text.rstrip("\"\u201d\u2019' ").strip()
    return text


def _normalise(token: str) -> str:
    text = token.strip().strip(".,;:()[]<>\"'").lower()
    if text.startswith("https://"):
        text = text[len("https://"):]
    elif text.startswith("http://"):
        text = text[len("http://"):]
    return text.rstrip("/")


def _is_platform(token: str) -> bool:
    bare = _normalise(token).split("/", 1)[0].split(":", 1)[0]
    return any(bare == host or bare.endswith("." + host) for host in _PLATFORM_HOSTS)


# Final labels that are programming identifiers rather than top-level domains. The
# hostname pattern cannot tell `document.body` from `example.com`, so this is the
# discriminator. It is a stoplist rather than an allowlist of TLDs because the set of real
# TLDs changes and an allowlist would silently reject a legitimate new one.
_NOT_A_TLD = frozenset(
    {
        "body", "innertext", "innerhtml", "outerhtml", "textcontent", "evaluate",
        "text", "json", "js", "html", "css", "php", "py", "md", "yaml", "yml", "map",
        "min", "source", "value", "data", "type", "name", "id", "href", "src", "url",
        "path", "true", "false", "null", "undefined", "function", "return", "length",
        "slice", "split", "push", "call", "apply", "bind", "then", "catch", "log",
        "queryselector", "getelementbyid", "addeventlistener", "tostring", "stringify",
        "parse", "status", "header", "headers", "window", "document", "global",
    }
)


def _looks_like_host(token: str) -> bool:
    text = _normalise(token)
    if not text or len(text) > 200:
        return False
    if text.startswith(("javascript:", "mailto:")):
        return False
    if _NOISE.search(text):
        return False
    if "(" in text or ")" in text or "=" in text:
        # A function call or an assignment is source, not a destination.
        return False
    if _IPV4_HOST.match(text):
        octets = text.split("/", 1)[0].split(":", 1)[0].split(".")
        return all(part.isdigit() and 0 <= int(part) <= 255 for part in octets)
    if not _HOST.match(text):
        return False
    final = text.split("/", 1)[0].split(":", 1)[0].rsplit(".", 1)[-1]
    if final.lower() in _NOT_A_TLD:
        return False
    if len(final) < 2 or not final.isalpha():
        return False
    return True


def parse_rendered_page(text: str, *, source_url: str) -> DiscoveredProgram:
    """Extract a program's stated scope from the rendered text of its page.

    The parser is deliberately conservative in one direction: it would rather report a
    target as unclassified than place it in the wrong bucket.
    """
    program = DiscoveredProgram(source_url=source_url)

    lines = [_clean_line(line) for line in re.split(r"[\r\n]+", text)]
    # The page title gives the program name when it follows the platform's pattern.
    for line in lines[:40]:
        match = _PROGRAM_NAME.match(line)
        if match:
            program.program_name = match.group(1).strip()
            break
    if not program.program_name:
        # Rendered program pages (for example Bugcrowd) often present the name
        # as a standalone heading rather than the old "Name - Bugcrowd" title.
        candidates = []
        for line in lines[:40]:
            candidate = line.strip()
            if (
                8 <= len(candidate) <= 120
                and "bug bounty" in candidate.lower()
                and candidate.lower() not in {"bug bounty", "bug bounty program"}
                and not candidate.lower().endswith("bugcrowd")
            ):
                candidates.append(candidate)
        if candidates:
            # Prefer the concise standalone heading over navigation labels that
            # happen to contain the same phrase (e.g. "Engagements<Name>").
            program.program_name = min(candidates, key=lambda item: (len(item), item))

    # Walk the lines, tracking which scope section is open. A heading opens a section; the
    # next heading of any kind closes it. That is how a brief reads.
    section = ""
    seen: set[str] = set()
    for line in lines:
        if not line:
            continue
        if _IN_SCOPE_HEADING.match(line):
            section = "in"
            continue
        if _OUT_SCOPE_HEADING.match(line):
            section = "out"
            continue
        # Any other short all-caps-ish heading ends the current section.
        if len(line) <= 48 and line.endswith(":") and not _looks_like_host(line):
            section = ""
            continue

        for token in re.split(r"[\s,|]+", line):
            candidate = _normalise(token)
            if not _looks_like_host(candidate):
                continue
            if _is_platform(candidate):
                continue
            if candidate in seen:
                continue
            seen.add(candidate)
            if section == "in":
                program.in_scope.append(candidate)
            elif section == "out":
                program.out_of_scope.append(candidate)
            else:
                program.unclassified.append(candidate)

    rate = _RATE_LIMIT.search(text)
    if rate:
        amount = int(rate.group(1).replace(",", ""))
        unit = rate.group(2).lower()
        multiplier = {"second": 3600, "minute": 60, "hour": 1, "day": 1 / 24}.get(unit, 1)
        program.rate_limit_per_hour = int(amount * multiplier)

    program.safe_harbour = bool(_SAFE_HARBOUR.search(text))

    # Extract rule/ROE statements the page actually states. Keep the parser
    # conservative: only explicit permitted-method statements (uppercase HTTP
    # method tokens near permission language), explicit prohibitions, named
    # required headers and bounded rule lines are recorded. Unknown method rules
    # are never invented; policy_text marks the conservative GET/HEAD default
    # explicitly when the page states none.
    seen_methods: set[str] = set()
    seen_prohibitions: set[str] = set()
    seen_headers: set[str] = set()
    seen_rules: set[str] = set()
    for line in lines:
        compact = re.sub(r"\s+", " ", line).strip()
        if (
            not compact
            or len(compact) > 320
            or len(compact) < 12
            or _looks_like_host(compact)
            or _NAV_LINE_RE.search(compact)
        ):
            continue
        lowered = compact.lower()
        # Preserve the order HTTP method tokens appear in the line.
        methods = sorted(
            {
                method
                for method in _METHOD_TOKENS
                if re.search(rf"\b{method}\b", compact)
            },
            key=lambda item: compact.find(item),
        )
        if (
            methods
            and _METHOD_RULE_RE.search(compact)
            and not _NEGATIVE_RULE_RE.search(compact)
        ):
            for method in methods:
                if method not in seen_methods:
                    seen_methods.add(method)
                    program.methods_permitted.append(method)
        if (
            _NEGATIVE_RULE_RE.search(compact)
            and any(phrase in lowered for phrase in _PROHIBITION_PHRASES)
            and compact not in seen_prohibitions
            and len(program.prohibitions) < 20
        ):
            seen_prohibitions.add(compact)
            program.prohibitions.append(compact)
        for match in _REQUIRED_HEADER_RE.finditer(compact):
            header = match.group(1).strip()
            if (
                header.lower() not in {"http", "https"}
                and header.lower() not in seen_headers
            ):
                seen_headers.add(header.lower())
                program.required_headers.append(header)
        if (
            len(program.testing_rules) < 25
            and compact not in seen_rules
            and _TESTING_RULE_RE.search(compact)
            and not compact.lower().startswith(
                ("log in", "sign up", "privacy", "terms", "cookie")
            )
        ):
            seen_rules.add(compact)
            program.testing_rules.append(compact)

    if not program.methods_permitted and program.in_scope:
        program.notes.append(
            "No explicit permitted-method rule was read from the page; the draft "
            "policy marks the conservative GET/HEAD default for researcher review."
        )
    if program.prohibitions:
        program.notes.append(
            f"{len(program.prohibitions)} page prohibition/restriction statement(s) were "
            "recorded in the draft policy."
        )

    if not program.in_scope:
        program.notes.append(
            "No in-scope targets were read from the page. Either the page states none, or "
            "it did not render: this capability does not guess a scope."
        )
    if program.unclassified:
        program.notes.append(
            f"{len(program.unclassified)} hostname(s) appeared outside a recognised scope "
            "section and were not placed in scope."
        )
    return program


class ProgramDiscovery:
    """Reads a program page and returns what it stated.

    `fetcher` is injected so the caller decides how a page is retrieved -- a browser for a
    rendered application, plain HTTP for a static page -- and so this module never opens a
    connection itself. Keeping the transport out of the parser is what lets the parser be
    tested against recorded text with no network at all.
    """

    def __init__(self, fetcher: Any):
        if not callable(fetcher):
            raise TypeError("ProgramDiscovery requires a callable fetcher(url) -> text")
        self.fetcher = fetcher

    def discover(self, url: str) -> DiscoveredProgram:
        if not str(url).strip():
            raise ValueError("Program discovery requires a URL")
        text = self.fetcher(str(url))
        if not isinstance(text, str):
            raise TypeError("The fetcher must return the page text")
        program = parse_rendered_page(text, source_url=str(url))
        program.fetched_with = str(getattr(self.fetcher, "kind", "unknown"))
        return program


def static_fetcher(url: str) -> str:
    """Plain HTTP. Correct for a static page, and useless for a JavaScript application.

    It exists so discovery can be exercised without a browser and so a failure to find a
    scope can be attributed: if this fetcher returns a page with no targets, the caller
    knows whether that is the page's fault or the parser's.
    """
    import urllib.request

    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Zetsu/1.0 (authorized research; program onboarding)",
            "Accept": "text/html,application/xhtml+xml",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        raw = response.read(4_000_000)
    try:
        return raw.decode("utf-8", errors="replace")
    except Exception:
        return ""


def unwrap_tool_text(text: str) -> str:
    """Recover the page text from an MCP tool result.

    A tool result is framed, and the framing varies by call: sometimes a
    `### Ran Playwright code` block followed by `### Result`, sometimes the result alone,
    sometimes the result as a JSON-quoted string. Measured on the first onboarding run:
    the parser was handed the *expression that had been sent* (`document.body`,
    `page.evaluate`) and dutifully reported those as hostnames.

    So this takes the part after the last framing marker, decodes a JSON-quoted payload
    if that is what it is, turns literal escape sequences into real lines, and drops
    framing headings. It deliberately does not reject a payload for *mentioning* code:
    a real page can quote JavaScript, and the parser's own hostname test is the right
    place to refuse `document.body` -- which is what it now does.
    """
    import json as _json

    value = str(text or "")

    # Prefer the content after the last `### Result`; earlier markers describe the call.
    marker = value.rfind("### Result")
    if marker >= 0:
        value = value[marker + len("### Result"):]
    else:
        # No result marker: drop a leading code block, which is the call description.
        fence = value.find("```")
        if fence >= 0:
            close = value.find("```", fence + 3)
            if close >= 0:
                value = value[close + 3:]

    value = value.strip()
    if value.startswith('"'):
        # A JSON-quoted string may be truncated by the tool; only decode a closed one.
        if value.endswith('"'):
            try:
                decoded = _json.loads(value)
                if isinstance(decoded, str):
                    value = decoded
            except Exception:
                value = value[1:-1] if len(value) > 1 else ""
        else:
            # Playwright returns the result as a quoted string and then echoes the code
            # that produced it, so the value does not end with a quote. Decoding the
            # string at offset 0 keeps the result whole; stripping the opening quote
            # alone left literal `\"` escapes and lost a crawl's `pages` array.
            try:
                decoded, end = _json.JSONDecoder().raw_decode(value)
            except Exception:
                decoded, end = None, 0
            if isinstance(decoded, str):
                value = decoded + value[end:]
            else:
                value = value[1:]

    # A structured JSON payload's escapes belong to JSON. Decoding them here turned
    # page-text newlines into raw control characters and invalidated the crawl result;
    # the caller parses the structure and reads its strings. Validate the value first:
    # text that merely starts with `[` or `{` is not necessarily JSON.
    structured = value.lstrip()
    if structured.startswith(("{", "[")):
        try:
            _json.JSONDecoder(strict=False).raw_decode(structured)
        except ValueError:
            pass
        else:
            return value.strip()

    # The result can be encoded twice: a JSON string whose payload is itself JSON-escaped
    # text. Measured on a real program page -- the scope list arrived as one line
    # containing literal `\n` sequences, so every heading and every token ran together and
    # nothing matched. Decoding the second level is what makes the text line-structured.
    # Unconditional: a payload can mix real line breaks with literal escape sequences, so
    # a guarded decode left half the text glued together.
    if "\\n" in value:
        value = value.replace('\\"', '"').replace("\\n", "\n").replace("\\t", "\t")

    # Framing headings (`### Page`, `### Snapshot`) are structure, not content: drop the
    # line but keep what follows it. Rejecting the whole payload because it opened with a
    # heading is what discarded a complete accessibility snapshot during development.
    lines = [line for line in value.splitlines() if not line.strip().startswith("### ")]
    value = "\n".join(lines).strip()

    return value


def html_to_text(html: str) -> str:
    """Flatten HTML to text, keeping line structure.

    A rendered page and a static page both arrive as text; flattening is what lets one
    parser handle either. Script and style contents are dropped because they contain
    hostnames that are not scope entries -- bundle URLs, analytics endpoints -- and
    including them put platform assets into a scope list during development.
    """
    import html as html_module

    without_scripts = re.sub(
        r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", html or ""
    )
    # A block-level tag is a line break; everything else is a space.
    with_breaks = re.sub(
        r"(?i)</?(?:div|p|li|tr|h[1-6]|section|article|header|footer|br|ul|ol|table)\b[^>]*>",
        "\n",
        without_scripts,
    )
    stripped = re.sub(r"(?s)<[^>]+>", " ", with_breaks)
    text = html_module.unescape(stripped)
    text = re.sub(r"[ \t\u00a0]+", " ", text)
    text = re.sub(r"\n{2,}", "\n", text)
    return text.strip()


__all__ = [
    "DiscoveredProgram",
    "unwrap_tool_text",
    "ProgramDiscovery",
    "html_to_text",
    "parse_rendered_page",
    "static_fetcher",
]
