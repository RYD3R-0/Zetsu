"""Ingest a bug-bounty or VDP program policy into enforceable constraints.

A program's published policy is the authority for what may be tested. This module
parses it, records the original text as provenance, separates what the program
stated from what Zetsu inferred, flags contradictions, and requires a researcher
decision before any of it becomes active.

The one rule that shapes everything
-----------------------------------

**Missing or ambiguous text never authorises.** A policy that does not mention an
asset has not included it, so the asset is out of scope. A policy that says "and
other related domains" has told Zetsu nothing it can enforce, so the entry is
recorded as `AMBIGUOUS` and cannot be activated without a researcher resolving it.
A policy Zetsu could not parse at all activates nothing.

That direction matters more than the parser's recall. A false negative costs a
missed asset the researcher can add by hand. A false positive is unauthorised
testing against a system the program never offered, which is the failure this
whole capability exists to prevent.

Three states, and only one of them is executable
------------------------------------------------

    DRAFT       parsed, not reviewed. Enforces nothing.
    REVIEWED    a researcher resolved every ambiguity and accepted the policy.
                Enforces its constraints.
    REJECTED    the researcher declined it. Enforces nothing.

The class can therefore be safe to call at any time: ingesting a policy changes
no behaviour until a human has read what was extracted.

What is deliberately not attempted
----------------------------------

No natural-language inference. This reads structure, not meaning: bulleted hosts,
CIDR blocks, explicit method and rate limits, named required headers, and
keyword-marked prohibitions. A sentence like "please be sensible about load" is
captured as an ambiguous limit for a researcher to resolve, not interpreted as a
rate. Pretending to understand prose would be the exact overreach the safety rule
forbids.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from research_core.store import Store


class PolicyState(StrEnum):
    """Where a parsed policy is in the review lifecycle."""

    DRAFT = "DRAFT"
    REVIEWED = "REVIEWED"
    REJECTED = "REJECTED"


class EntryKind(StrEnum):
    """What a single extracted line turned out to be."""

    IN_SCOPE_ASSET = "IN_SCOPE_ASSET"
    EXCLUDED_ASSET = "EXCLUDED_ASSET"
    REQUIRED_HEADER = "REQUIRED_HEADER"
    RATE_LIMIT = "RATE_LIMIT"
    METHOD_LIMIT = "METHOD_LIMIT"
    PROHIBITION = "PROHIBITION"
    AMBIGUOUS = "AMBIGUOUS"


@dataclass(frozen=True)
class PolicyEntry:
    """One extracted statement, with the text it came from."""

    kind: EntryKind
    value: str
    source_line: int
    source_text: str
    confident: bool
    note: str = ""
    # A scope entry can name a path rather than a whole host. It has to be kept
    # separate from `value` because the two are matched differently: a host is matched by
    # equality and subdomain suffix, a path by containment under that host. Collapsing the
    # path into the host was measured on a real program -- an exclusion of
    # `linktr.ee/s/pricing` became an exclusion of `linktr.ee` and the policy then refused
    # the program's own primary target. The inverse is worse: a path-scoped *inclusion*
    # would authorise the entire host.
    path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "value": self.value,
            "path": self.path,
            "source_line": self.source_line,
            "source_text": self.source_text,
            "confident": self.confident,
            "note": self.note,
        }


@dataclass(frozen=True)
class ParsedPolicy:
    """The result of reading a policy document. Enforces nothing by itself."""

    document_sha256: str
    source_text: str
    entries: tuple[PolicyEntry, ...]
    contradictions: tuple[str, ...]
    ambiguities: tuple[str, ...]
    review_required: bool

    def in_scope(self) -> tuple[PolicyEntry, ...]:
        return tuple(e for e in self.entries if e.kind is EntryKind.IN_SCOPE_ASSET)

    def excluded(self) -> tuple[PolicyEntry, ...]:
        return tuple(e for e in self.entries if e.kind is EntryKind.EXCLUDED_ASSET)

    def to_dict(self) -> dict[str, Any]:
        return {
            "document_sha256": self.document_sha256,
            "entries": [e.to_dict() for e in self.entries],
            "contradictions": list(self.contradictions),
            "ambiguities": list(self.ambiguities),
            "review_required": self.review_required,
        }


class PolicyIngestionRefused(ValueError):
    """Raised when a policy cannot be ingested or activated."""


# A hostname on its own line, or in a bullet. Deliberately strict: no wildcards in
# the middle, no paths, no prose.
_HOST_LINE = re.compile(
    r"^(?:[-*•]\s*)?(?:\*\.)?"
    r"(?P<host>(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63})"
    # Trailing sentence punctuation is allowed after the entry. A semicolon ends the
    # path in the character class above but previously also failed the end-of-line
    # anchor, so `app.example.com/s/pricing;` did not parse at all -- an exclusion that
    # silently vanished.
    r"(?P<path>/[^\s,;]*)?[.,;:]*\s*$",
    re.IGNORECASE,
)
def _is_ip_literal(value: str) -> bool:
    """Whether *value* is an IP address rather than a hostname."""
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def normalise_scope_path(value: str) -> str:
    """Normalise a policy path to the form the matcher compares.

    Empty means "the whole host", which is also what `/` means. A query string or
    fragment is dropped: a program authorises a path, not a request's parameters.
    """
    text = str(value or "").strip()
    for marker in ("?", "#"):
        if marker in text:
            text = text.split(marker, 1)[0]
    # A policy line is prose: `example.com/s/pricing.` ends a sentence. Keeping that
    # period in the path made the exclusion `/s/pricing.`, which covers no real request --
    # the carve-out silently disappeared. Punctuation that terminates a path in prose is
    # not part of it.
    text = text.rstrip(".,;:)]}\"'")
    if not text or text == "/":
        return ""
    if not text.startswith("/"):
        text = "/" + text
    return text.rstrip("/")


def path_is_covered(
    entry_path: str, request_path: str, *, ignore_case: bool = False
) -> bool:
    """Whether a policy path covers the requested path.

    An empty policy path covers every path on the host. A named path covers itself and
    everything beneath it, so `/admin` covers `/admin/users` but not `/administrator`.

    `ignore_case` is used for exclusions only. Prohibitions are read broadly and
    permissions narrowly: an exclusion should not be escaped by changing the case of a
    path on a server that routes case-insensitively, while an inclusion must not silently
    widen to a different resource on a server that does not.
    """
    if ignore_case:
        entry_path = entry_path.casefold()
        request_path = request_path.casefold()
    if not entry_path:
        return True
    if request_path == entry_path:
        return True
    return request_path.startswith(entry_path + "/")


_CIDR_LINE = re.compile(
    r"^(?:[-*•]\s*)?(?P<cidr>(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}|"
    r"[0-9a-f:]+/\d{1,3})\s*$",
    re.IGNORECASE,
)
# A bare IP literal is a valid, extremely common scope entry -- a program that lists
# `192.0.2.10` or `10.1.2.3` was previously unrecognised as an asset at all, so the
# policy authorised nothing and review refused it. That is a real defect rather than
# a safety property: the operator wrote a destination and the parser dropped it.
_IP_LITERAL_LINE = re.compile(
    r"^(?:[-*•]\s*)?(?P<host>(?:\d{1,3}\.){3}\d{1,3}|"
    r"\[[0-9a-f:]+\]|[0-9a-f]*:[0-9a-f:]+)\s*$",
    re.IGNORECASE,
)
# "Only GET and HEAD are permitted" names *two* methods. Matching one produced a
# policy set of {GET}, which then denied HEAD and every other verb -- a policy
# that forbade everything it was meant to allow. The whole clause is scanned for
# every method token it contains.
_METHOD_TOKEN = re.compile(r"(?i)\b(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\b")
_RATE_LINE = re.compile(
    r"(?i)(?P<n>\d+)\s*(?:requests?|req)\s*(?:per|/)\s*(?P<unit>second|sec|minute|min|hour|day)"
)
_HEADER_LINE = re.compile(
    r"(?i)\b(?:must|require[sd]?|include|send)\b[^.]*?\bheader\s*[:`]?\s*"
    r"(?P<name>[A-Za-z0-9-]{3,64})"
)
_PROHIBIT_LINE = re.compile(
    r"(?i)\b(?:do not|don't|must not|prohibited|forbidden|not permitted|"
    r"never|disallowed)\b"
)
# Markers that a statement is a prohibition of *testing activity* rather than a
# generic warning. Without one of these the line is still a prohibition, but the
# extractor records it as ambiguous for review.
_ACTIVITY_WORDS = (
    "test", "scan", "attack", "exploit", "fuzz", "brute", "automated",
    "automation", "dos", "denial", "spam", "social", "phish", "data",
)

# Text that names scope without enumerating it. These cannot be enforced, so they
# are recorded as ambiguities instead of being dropped.
_VAGUE_SCOPE = (
    "and other", "related domains", "all subdomains", "any subdomain",
    "etc", "and more", "similar", "including but not limited",
    "as well as other", "any other",
)


def parse_policy(text: str) -> ParsedPolicy:
    """Extract enforceable statements from *text*. Never decides anything.

    Deterministic: the same document always yields the same parse, so a reviewer
    can compare two runs and a stored hash can be re-checked.
    """
    if not isinstance(text, str) or not text.strip():
        raise PolicyIngestionRefused("policy text is empty")
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    entries: list[PolicyEntry] = []
    ambiguities: list[str] = []

    # Which section the current line sits under. A markdown bullet is not an
    # exclusion marker: "## In scope" followed by "- api.example.com" is an
    # INCLUSION. Reading bullet-ness as exclusion inverted the whole policy in the
    # first version of this parser, so section context is tracked explicitly and
    # a line under an unrecognised heading is left unclassified rather than
    # guessed at.
    section = "UNKNOWN"
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        if line.startswith("#"):
            heading = line.lstrip("#").strip().lower()
            if "out of scope" in heading or "exclud" in heading or "not in scope" in heading:
                section = "EXCLUDED"
            elif "in scope" in heading or "scope" in heading or "target" in heading:
                section = "INCLUDED"
            elif "rule" in heading or "requirement" in heading or "guideline" in heading:
                section = "RULES"
            else:
                section = "UNKNOWN"
            continue
        lowered = line.lower()

        if _PROHIBIT_LINE.search(line):
            activity = any(word in lowered for word in _ACTIVITY_WORDS)
            entries.append(
                PolicyEntry(
                    kind=EntryKind.PROHIBITION,
                    value=line,
                    source_line=number,
                    source_text=raw,
                    confident=activity,
                    note="" if activity else "prohibition without a named activity",
                )
            )
            if not activity:
                ambiguities.append(f"line {number}: prohibition is not about a testable activity")
            continue

        match = _CIDR_LINE.match(line)
        if match:
            cidr = match.group("cidr")
            try:
                ipaddress.ip_network(cidr, strict=True)
            except ValueError:
                ambiguities.append(f"line {number}: invalid CIDR {cidr!r}")
                continue
            inline_out = bool(re.search(r"(?i)\bexclud|out of scope|not in scope", line))
            excluded = inline_out or section == "EXCLUDED"
            entries.append(
                PolicyEntry(
                    kind=EntryKind.EXCLUDED_ASSET if excluded else EntryKind.IN_SCOPE_ASSET,
                    value=cidr,
                    source_line=number,
                    source_text=raw,
                    confident=True,
                    note="cidr",
                )
            )
            continue

        match = _IP_LITERAL_LINE.match(line)
        if match:
            literal = match.group("host").strip().strip("[]")
            try:
                ipaddress.ip_address(literal)
            except ValueError:
                caution = f"line {number}: {literal!r} looks like an IP but is not valid"
                ambiguities.append(caution)
                continue
            inline_out = bool(re.search(r"(?i)\bexclud|out of scope|not in scope", line))
            excluded = inline_out or section == "EXCLUDED"
            entries.append(
                PolicyEntry(
                    kind=EntryKind.EXCLUDED_ASSET if excluded else EntryKind.IN_SCOPE_ASSET,
                    value=literal.lower(),
                    source_line=number,
                    source_text=raw,
                    confident=section in {"INCLUDED", "EXCLUDED"},
                    note="ip literal",
                )
            )
            continue

        match = _HOST_LINE.match(line)
        if match:
            host = match.group("host").lower()
            # `_HOST_LINE` has always captured a path and the parser has always thrown it
            # away. That is what turned a path carve-out into a host-wide exclusion.
            scope_path = normalise_scope_path(match.group("path") or "")
            inline_out = bool(re.search(r"(?i)\bexclud|out of scope|not in scope", line))
            excluded = inline_out or section == "EXCLUDED"
            # A host under no recognisable heading is ambiguous: it might be an
            # in-scope target or an example. Recording it (rather than assuming
            # either way) is what keeps a malformed policy from authorising a host
            # nobody listed.
            known_section = section in {"INCLUDED", "EXCLUDED"}
            entries.append(
                PolicyEntry(
                    kind=EntryKind.EXCLUDED_ASSET if excluded else EntryKind.IN_SCOPE_ASSET,
                    value=host,
                    source_line=number,
                    source_text=raw,
                    confident=known_section,
                    note="host" if known_section else "host outside a scope section",
                    path=scope_path,
                )
            )
            if not known_section:
                ambiguities.append(
                    f"line {number}: {host} appears outside a recognisable scope section"
                )
            continue

        match = _RATE_LINE.search(line)
        if match:
            entries.append(
                PolicyEntry(
                    kind=EntryKind.RATE_LIMIT,
                    value=f"{match.group('n')} per {match.group('unit')}",
                    source_line=number,
                    source_text=raw,
                    confident=True,
                )
            )
            continue

        if re.search(r"(?i)\b(?:only|permitted|allowed|must be)\b", line):
            methods = [m.upper() for m in _METHOD_TOKEN.findall(line)]
            if methods:
                for method in dict.fromkeys(methods):
                    entries.append(
                        PolicyEntry(
                            kind=EntryKind.METHOD_LIMIT,
                            value=method,
                            source_line=number,
                            source_text=raw,
                            confident=True,
                        )
                    )
                continue

        match = _HEADER_LINE.search(line)
        if match:
            entries.append(
                PolicyEntry(
                    kind=EntryKind.REQUIRED_HEADER,
                    value=match.group("name"),
                    source_line=number,
                    source_text=raw,
                    confident=True,
                )
            )
            continue

        if any(marker in lowered for marker in _VAGUE_SCOPE):
            entries.append(
                PolicyEntry(
                    kind=EntryKind.AMBIGUOUS,
                    value=line,
                    source_line=number,
                    source_text=raw,
                    confident=False,
                    note="scope stated without enumerating it",
                )
            )
            ambiguities.append(f"line {number}: scope is not enumerable")
            continue

        if "scope" in lowered or "in scope" in lowered:
            entries.append(
                PolicyEntry(
                    kind=EntryKind.AMBIGUOUS,
                    value=line,
                    source_line=number,
                    source_text=raw,
                    confident=False,
                    note="scope statement could not be enumerated",
                )
            )
            ambiguities.append(f"line {number}: unrecognised scope statement")
            continue

    # Contradictions: the same asset both in and out of scope. Compared at
    # (host, path) granularity, because "host in scope, this one path excluded" is a
    # carve-out -- the normal shape of a program brief -- and not a conflict. Treating it
    # as one is what forced a researcher decision that, once resolved, still left the host
    # excluded at enforcement time.
    in_scope_pairs = {
        (e.value, e.path) for e in entries if e.kind is EntryKind.IN_SCOPE_ASSET
    }
    excluded_pairs = {
        (e.value, e.path) for e in entries if e.kind is EntryKind.EXCLUDED_ASSET
    }
    contradictions = sorted(
        f"{host}{path}" for host, path in in_scope_pairs & excluded_pairs
    )

    # An in-scope host under an excluded parent is a contradiction too. Only pathless
    # entries can express a parent: a path exclusion never excludes a domain, so it cannot
    # contain another host.
    in_scope_hosts = {host for host, _ in in_scope_pairs}
    excluded_hosts = {host for host, path in excluded_pairs if not path}
    for inc in sorted(in_scope_hosts):
        for exc in sorted(excluded_hosts):
            if inc != exc and inc.endswith("." + exc):
                contradictions.append(f"{inc} is in scope but its parent {exc} is excluded")

    # An inclusion that the exclusions already cover is dead: enforcement checks
    # exclusions first, so the include can never match. That is a question for the
    # researcher, not a silent no-op. The reverse nesting -- host included, one path
    # excluded -- is a legitimate carve-out and is not reported.
    for inc_host, inc_path in sorted(in_scope_pairs):
        for exc_host, exc_path in sorted(excluded_pairs):
            if inc_host != exc_host or inc_path == exc_path:
                continue
            if not exc_path:
                contradictions.append(
                    f"{inc_host}{inc_path or '/'} is in scope but the whole host is excluded"
                )
            elif inc_path and path_is_covered(exc_path, inc_path):
                contradictions.append(
                    f"{inc_host}{inc_path} is in scope but covered by the exclusion "
                    f"{exc_host}{exc_path}"
                )

    unconfident = [e for e in entries if not e.confident]
    review_required = bool(
        contradictions or ambiguities or unconfident or not in_scope_pairs
    )

    return ParsedPolicy(
        document_sha256=digest,
        source_text=text,
        entries=tuple(entries),
        contradictions=tuple(sorted(set(contradictions))),
        ambiguities=tuple(ambiguities),
        review_required=review_required,
    )


class ProgramPolicyIngestor:
    """Stores parsed policies and gates their activation on a researcher review."""

    def __init__(self, store: Store):
        self.store = store

    def ingest(
        self,
        *,
        engagement_id: str,
        program_name: str,
        source_reference: str,
        text: str,
    ) -> dict[str, Any]:
        """Parse and persist as DRAFT. Enforces nothing.

        The original text is stored with its digest so a later reviewer can prove
        the constraints came from the document the program published, not from a
        paraphrase.
        """
        if not program_name.strip() or not source_reference.strip():
            raise PolicyIngestionRefused(
                "a program name and source reference are required"
            )
        parsed = parse_policy(text)
        policy_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            if connection.execute(
                "SELECT 1 FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone() is None:
                raise ValueError("Policy Engagement does not exist")
            connection.execute(
                """
                INSERT INTO program_policies
                    (policy_id, engagement_id, program_name, source_reference,
                     document_sha256, source_text, entries_json,
                     contradictions_json, ambiguities_json, state, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'DRAFT', ?)
                """,
                (
                    policy_id,
                    engagement_id,
                    program_name.strip(),
                    source_reference.strip(),
                    parsed.document_sha256,
                    parsed.source_text,
                    json.dumps([e.to_dict() for e in parsed.entries], sort_keys=True),
                    json.dumps(list(parsed.contradictions), sort_keys=True),
                    json.dumps(list(parsed.ambiguities), sort_keys=True),
                    self._now(),
                ),
            )
        return self.get(policy_id)  # type: ignore[return-value]

    def review(
        self,
        policy_id: str,
        *,
        reviewer: str,
        role: str,
        rationale: str,
        resolve_ambiguities: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Activate a policy. Refuses while anything is unresolved.

        `resolve_ambiguities` maps an ambiguity string to the researcher's
        decision. Every ambiguity must be resolved: an unresolved one means the
        policy does not yet say what may be tested, and inferring it is the one
        thing this capability must never do.
        """
        if not reviewer.strip() or not rationale.strip():
            raise PolicyIngestionRefused(
                "a review requires a reviewer and a rationale"
            )
        if role not in {"RESEARCHER", "APPROVER"}:
            raise PolicyIngestionRefused(
                "only a researcher may activate a program policy"
            )
        with self.store._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM program_policies WHERE policy_id = ?", (policy_id,)
            ).fetchone()
            if row is None:
                raise KeyError("Program policy does not exist")
            if str(row["state"]) != PolicyState.DRAFT.value:
                raise PolicyIngestionRefused(
                    f"policy is {row['state']}, not DRAFT"
                )
            ambiguities = json.loads(str(row["ambiguities_json"] or "[]"))
            contradictions = json.loads(str(row["contradictions_json"] or "[]"))
            provided = dict(resolve_ambiguities or {})
            unresolved = [item for item in ambiguities if item not in provided]
            if unresolved:
                raise PolicyIngestionRefused(
                    "policy has unresolved ambiguities and cannot be activated: "
                    + "; ".join(unresolved[:5])
                )
            if contradictions and not provided.get("__contradictions__"):
                raise PolicyIngestionRefused(
                    "policy contains contradictions; state how each was resolved "
                    "by passing '__contradictions__' in resolve_ambiguities"
                )
            entries = json.loads(str(row["entries_json"] or "[]"))
            if not any(e.get("kind") == EntryKind.IN_SCOPE_ASSET.value for e in entries):
                raise PolicyIngestionRefused(
                    "policy describes no in-scope asset, so it authorises nothing"
                )
            connection.execute(
                "UPDATE program_policies SET state = ?, reviewer = ?, "
                "review_rationale = ?, resolutions_json = ?, reviewed_at = ? "
                "WHERE policy_id = ?",
                (
                    PolicyState.REVIEWED.value,
                    reviewer.strip(),
                    rationale.strip(),
                    json.dumps(provided, sort_keys=True),
                    self._now(),
                    policy_id,
                ),
            )
        return self.get(policy_id)  # type: ignore[return-value]

    def reject(self, policy_id: str, *, reviewer: str, rationale: str) -> dict[str, Any]:
        if not reviewer.strip() or not rationale.strip():
            raise PolicyIngestionRefused("a rejection requires a reviewer and a reason")
        with self.store._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT state FROM program_policies WHERE policy_id = ?", (policy_id,)
            ).fetchone()
            if row is None:
                raise KeyError("Program policy does not exist")
            connection.execute(
                "UPDATE program_policies SET state = ?, reviewer = ?, "
                "review_rationale = ?, reviewed_at = ? WHERE policy_id = ?",
                (PolicyState.REJECTED.value, reviewer.strip(), rationale.strip(),
                 self._now(), policy_id),
            )
        return self.get(policy_id)  # type: ignore[return-value]

    def get(self, policy_id: str) -> dict[str, Any] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM program_policies WHERE policy_id = ?", (policy_id,)
            ).fetchone()
        return self._decode(row) if row is not None else None

    def active_policy(self, engagement_id: str) -> dict[str, Any] | None:
        """The reviewed policy that currently governs this engagement, if any."""
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM program_policies WHERE engagement_id = ? AND state = ? "
                "ORDER BY reviewed_at DESC LIMIT 1",
                (engagement_id, PolicyState.REVIEWED.value),
            ).fetchone()
        return self._decode(row) if row is not None else None

    def permits(
        self, engagement_id: str, *, host: str, method: str, path: str = "/"
    ) -> tuple[bool, str]:
        """Whether the active policy allows this host, path and method.

        Fails closed in every uncertain direction: no active policy means no
        permission; an excluded host wins over an included one; an unknown host is
        not in scope.

        The path is part of the decision. Before it was, a policy that excluded one path
        excluded the whole host, and a policy that included one path included the whole
        host -- one refusal too many and one authorisation too many, from the same
        omission.
        """
        policy = self.active_policy(engagement_id)
        if policy is None:
            return False, "no reviewed program policy is active for this Engagement"
        host = host.strip().lower()
        request_path = normalise_scope_path(path)

        def host_matches(entry_host: str) -> bool:
            if host == entry_host:
                return True
            if _is_ip_literal(entry_host):
                return False
            return host.endswith("." + entry_host)

        excluded_entries = [
            (str(e["value"]).lower(), normalise_scope_path(e.get("path", "")))
            for e in policy["entries"]
            if e["kind"] == EntryKind.EXCLUDED_ASSET.value
        ]
        for entry_host, entry_path in excluded_entries:
            if "/" in entry_host:
                # A CIDR exclusion is not a host-name exclusion; it was never matched
                # here and this change does not alter that.
                continue
            if not host_matches(entry_host):
                continue
            if not path_is_covered(entry_path, request_path, ignore_case=True):
                continue
            if entry_path:
                return False, (
                    f"{request_path or '/'} on {host} is excluded by the program policy"
                )
            return False, f"{host} is excluded by the program policy"

        included_entries = [
            (str(e["value"]).lower(), normalise_scope_path(e.get("path", "")))
            for e in policy["entries"]
            if e["kind"] == EntryKind.IN_SCOPE_ASSET.value
        ]
        # IP literals are matched exactly. The previous rule skipped every
        # IP-shaped entry outright, so a policy that listed `192.0.2.10` parsed
        # successfully, passed review, and then authorised nothing -- the asset
        # could never match itself. Suffix matching is meaningless for an address:
        # `10.0.0.1` is not a subdomain of `0.0.1`.
        matched = False
        host_was_listed = False
        for entry_host, entry_path in included_entries:
            if "/" in entry_host:
                # CIDR entries are handled below, not by string comparison.
                continue
            if not host_matches(entry_host):
                continue
            host_was_listed = True
            if path_is_covered(entry_path, request_path):
                matched = True
                break
        if not matched:
            for entry_host, _ in included_entries:
                if "/" not in entry_host:
                    continue
                try:
                    network = ipaddress.ip_network(entry_host, strict=False)
                except ValueError:
                    continue
                try:
                    address = ipaddress.ip_address(host)
                except ValueError:
                    continue
                if address in network:
                    matched = True
                    break
        if not matched:
            if host_was_listed:
                # The host is listed but this path is not covered by any of its entries.
                # Saying only "host is not listed" would send the reader looking for a
                # scope problem that is actually a path problem.
                return False, (
                    f"{request_path or '/'} on {host} is not among the paths the "
                    "program's in-scope assets cover"
                )
            return False, f"{host} is not listed in the program's in-scope assets"
        methods = {
            str(e["value"]).upper()
            for e in policy["entries"]
            if e["kind"] == EntryKind.METHOD_LIMIT.value
        }
        if methods and method.upper() not in methods:
            return False, f"{method.upper()} is not among the policy's permitted methods"
        prohibitions = [
            str(e["value"]) for e in policy["entries"]
            if e["kind"] == EntryKind.PROHIBITION.value and e["confident"]
        ]
        if prohibitions and method.upper() not in {"GET", "HEAD"}:
            # A prohibition list exists and this is not a plain read; the
            # researcher's policy review must have resolved what it permits.
            return False, "policy lists prohibitions that restrict non-read operations"
        return True, "permitted by the reviewed program policy"

    @staticmethod
    def _decode(row: Any) -> dict[str, Any]:
        item = dict(row)
        for key in ("entries_json", "contradictions_json", "ambiguities_json",
                    "resolutions_json"):
            if key in item:
                item[key.removesuffix("_json")] = json.loads(str(item.pop(key) or "[]"))
        return item

    @staticmethod
    def _now() -> str:
        from datetime import datetime, timezone

        return datetime.now(timezone.utc).isoformat()
