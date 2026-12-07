"""Propose plausible scope relationships; never decide authorization.

Two questions are deliberately kept apart.

*Recognition* asks whether two observed names plausibly describe the same
system, or whether a discovered host is likely part of the same estate. That is
intelligence work, and this module is where it lives.

*Authorization* asks whether a host may be tested. That decision remains
deterministic and human-approved. This module is a candidate proposer, never an
expander. It returns no ``allowed``/``in_scope`` value, no policy outcome, and
no execution grant. ``reasoning_contract.FORBIDDEN_AUTHORITY_FIELDS`` names the
fields model output may never carry; the same names are rejected in this
module's own output and are treated as untrusted if an optional knowledge
source attempts to supply them.

The split between confidence and approval is the whole safety design:

- ``HIGH`` is reserved for *provable canonical equivalence* between two
  absolute origins. Host case, one trailing DNS root dot, an explicitly written
  default port, and Unicode versus punycode spellings all canonicalise to the
  same origin through the existing ``domain.parse_target_url`` parser. Reporting
  them expands nothing: the deterministic scope matcher already sees the same
  host. Such candidates carry ``requires_human_approval=False``.
- every relationship that is merely *probable* (www prefix, child, sibling,
  resolved IP, recorded CNAME, redirect target, same application on another
  host) is a different origin and therefore a scope expansion. Those candidates
  always carry ``requires_human_approval=True`` and a confidence of ``MEDIUM``
  or ``LOW``.
- a *host-only* observation (``Example.com`` with no scheme or port) is never
  treated as provable origin equivalence. Its host spelling can be compared,
  but scheme and port are unproven, so those candidates are at most ``MEDIUM``
  and always require human approval.

``observed`` is the name actually seen. For a record-derived candidate it is
the observed input whose record produced the relationship; the newly surfaced
destination (alias target, resolved IP, or redirect target) is named explicitly
in ``reason``. That keeps ``observed`` honest as an observation rather than
letting a persisted record masquerade as one.

Additional boundaries, enforced by construction rather than documented only:

- no name resolution and no network access of any kind; persisted records are
  the only source of IP and alias observations;
- read-only: no store table is written and no event is recorded;
- origin-level reasoning only: paths and queries are not evaluated here,
  because that is the policy engine's job. A path-scoped rule is still used as
  an anchor, but only after being downgraded to ``MEDIUM`` with human approval
  required, because that rule may not cover the destination being considered;
- unparseable observations are skipped, never raised;
- output is deterministic: sorted by ``(kind, confidence rank, observed)`` and
  deduplicated by ``(observed, kind)``.

Accepted input forms, and what each may claim:

- an absolute ``http``/``https`` origin (a path, query, or fragment is dropped
  by projecting the origin) can yield ``HIGH`` equivalence, because scheme,
  host, and port are all known;
- a bare hostname such as ``Example.com`` is compared by host spelling only and
  can never claim ``HIGH`` equivalence, because scheme and port are unknown;
- anything else is skipped, including a host with an explicit non-default port,
  a scheme-relative ``//host`` value, and a bare IP literal without a record.

How this relates to ``domain.scope_ambiguities`` (no contradiction, but the
distinction matters): that helper is advisory guidance for a *human authoring a
new scope rule* — write ``https://example.com``, not ``https://Example.COM`` or
``https://example.com:443``. This module handles the different question of an
*already-observed* spelling that may refer to that rule. Both rely on the same
``domain.parse_target_url`` canonicalisation, so the matcher and this proposer
cannot disagree about what host they are looking at. Keeping an observed
trailing dot or uppercase letter approval-free therefore expands nothing; it
only stops an equivalent name from being silently dropped.

The service reports counts in ``last_diagnostics`` so a caller can tell "no
candidates were found" from "inputs were skipped".

Known limitations are reported in ``last_diagnostics["limitations"]``:

``REDIRECT_TARGET`` reads redirect destinations from persisted Evidence
*metadata* keys (for example ``redirect_location`` or ``final_url``). It does
not read raw evidence artifact bodies: this reader is not given an evidence
store, and parsing target bytes is a separate capability with its own safety
review.

``CNAME_ALIAS`` needs an alias destination. The current ``discovery_records``
schema has no alias-target column, so the destination is read from the existing
``indicator`` text when it uses the explicit ``CNAME_ALIAS:<target>`` form, or
from a ``cname_target``/``alias_target`` field if a future producer adds one.
The existing ``POTENTIAL_DANGLING_CNAME`` indicator is an indicator, not a
resolved destination, and is deliberately not treated as one.

Sibling detection has no Public Suffix List, so two names under a multi-label
public suffix are reported at ``LOW`` confidence and still need a human.

A non-default port or a different scheme on the same host has no candidate kind
in this vocabulary. It is not silently treated as equivalent; it simply
produces no candidate.

Optional knowledge hints use ``scope_candidate_hints(engagement_id)``. A hint
may only mention an observed input origin, may never use an equivalence kind,
is always downgraded to ``LOW`` confidence, and always requires human approval.
Hints carrying a forbidden authority field, at any depth, are discarded.
"""
from __future__ import annotations

import ipaddress
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from research_core.domain import ParsedTarget, parse_target_url
from research_core.reasoning_contract import FORBIDDEN_AUTHORITY_FIELDS


__all__ = ["CandidateKind", "ScopeCandidate", "ScopeCandidateService"]


class CandidateKind(StrEnum):
    CASE_VARIANT = "CASE_VARIANT"
    TRAILING_DOT = "TRAILING_DOT"
    DEFAULT_PORT = "DEFAULT_PORT"
    IDN_EQUIVALENT = "IDN_EQUIVALENT"
    WWW_PREFIX = "WWW_PREFIX"
    SUBDOMAIN_OF_SCOPE = "SUBDOMAIN_OF_SCOPE"
    SIBLING_SUBDOMAIN = "SIBLING_SUBDOMAIN"
    IP_LITERAL_OF_HOST = "IP_LITERAL_OF_HOST"
    CNAME_ALIAS = "CNAME_ALIAS"
    PUNYCODE_VARIANT = "PUNYCODE_VARIANT"
    REDIRECT_TARGET = "REDIRECT_TARGET"
    SAME_APP_DIFFERENT_HOST = "SAME_APP_DIFFERENT_HOST"


_EQUIVALENCE_KINDS = frozenset(
    {
        CandidateKind.CASE_VARIANT,
        CandidateKind.TRAILING_DOT,
        CandidateKind.DEFAULT_PORT,
        CandidateKind.IDN_EQUIVALENT,
        CandidateKind.PUNYCODE_VARIANT,
    }
)

_CONFIDENCE_RANK = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
_DEFAULT_PORTS = {"http": 80, "https": 443}

_REDIRECT_TARGET_KEYS = frozenset(
    {"redirect_location", "redirect_target", "redirect_url", "redirect_to", "final_url"}
)
_REDIRECT_SOURCE_KEYS = frozenset(
    {"request_url", "source_url", "source_origin", "origin"}
)

_LIMITATIONS = (
    "No name resolution or network access; IP and alias observations come only "
    "from persisted records.",
    "Candidate reasoning is origin-level; paths and queries are not evaluated.",
    "A path-prefixed scope rule is downgraded to MEDIUM and always requires "
    "human approval; a wildcard rule is not used as an anchor at all.",
    "Host-only observations are compared by host spelling only; scheme and "
    "port are never inferred, so they always require human approval.",
    "Sibling detection has no Public Suffix List, so multi-label public "
    "suffixes are reported at LOW confidence.",
    "A non-default port or different scheme on the same host is not treated as "
    "equivalent and has no candidate kind.",
    "REDIRECT_TARGET reads Evidence metadata only, never raw artifact bodies; "
    "scheme-relative redirect locations are skipped.",
    "Knowledge hints are advisory only, are capped at LOW confidence, and "
    "always require human approval.",
)


@dataclass(frozen=True)
class ScopeCandidate:
    """One recognition result. It is a proposal, not a permission."""

    observed: str
    scoped_rule: str
    kind: CandidateKind
    confidence: str
    reason: str
    requires_human_approval: bool

    def as_dict(self) -> dict[str, object]:
        # The keys are fixed literals, so no caller-supplied or
        # knowledge-supplied authority field can reach the serialized form.
        return {
            "observed": self.observed,
            "scoped_rule": self.scoped_rule,
            "kind": self.kind.value,
            "confidence": self.confidence,
            "reason": self.reason,
            "requires_human_approval": self.requires_human_approval,
        }


@dataclass(frozen=True)
class _Observation:
    """An absolute origin spelling, with the differences worth recognising."""

    display: str
    parsed: ParsedTarget
    raw_host: str
    host_has_upper: bool
    trailing_dot: bool
    explicit_default_port: bool
    non_ascii_host: bool
    punycode_host: bool


@dataclass(frozen=True)
class _HostObservation:
    """A bare host spelling: compared by name only, never by origin."""

    display: str
    host: str
    raw_host: str
    host_has_upper: bool
    trailing_dot: bool
    non_ascii_host: bool
    punycode_host: bool


@dataclass(frozen=True)
class _Anchor:
    origin: str
    scheme: str
    host: str
    port: int
    path_prefix: str


def _origin_key(parsed: ParsedTarget) -> tuple[str, str, int]:
    return (parsed.scheme, parsed.host, parsed.port)


def _render_origin(scheme: str, host: str, port: int) -> str:
    shown = f"[{host}]" if ":" in host else host
    default = _DEFAULT_PORTS.get(scheme)
    suffix = "" if default == port else f":{port}"
    return f"{scheme}://{shown}{suffix}"


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _canonical_host(value: object) -> str | None:
    """Canonical host from a bare host or bracketed literal; never resolves."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    if (
        not text
        or "*" in text
        or "%" in text
        or any(character in text for character in "/?#@")
        or any(character.isspace() for character in text)
    ):
        return None
    if ":" in text and not text.startswith("["):
        text = f"[{text}]"
    try:
        parsed = parse_target_url(f"https://{text}/")
    except (TypeError, ValueError):
        return None
    return parsed.host


def _split_origin(value: str) -> tuple[str, str] | None:
    """Return ``(scheme, authority)`` from an absolute URL without a parser.

    Only the origin is needed, and the authority text must survive verbatim so
    a trailing dot or uppercase letter can still be noticed. ``parse_target_url``
    is used afterwards for validation and canonicalisation, not here.
    """
    scheme, separator, remainder = value.partition("://")
    if not separator:
        return None
    scheme = scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        return None
    authority = remainder.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if not authority:
        return None
    return scheme, authority


def _parse_origin(value: object) -> ParsedTarget | None:
    """Parse an absolute URL and project its origin; paths are ignored."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    split = _split_origin(text)
    if split is None:
        return None
    scheme, authority = split
    try:
        return parse_target_url(f"{scheme}://{authority}/")
    except (TypeError, ValueError):
        return None


def _parse_observation(value: object) -> _Observation | None:
    """Parse one observed origin spelling; return None rather than raising."""
    if not isinstance(value, str) or not value or value != value.strip():
        return None
    split = _split_origin(value)
    if split is None:
        return None
    scheme, authority = split
    authority = authority.rsplit("@", 1)[-1]
    raw_host = _authority_host(authority)
    explicit_port = _authority_port(authority)
    try:
        parsed = parse_target_url(value)
    except (TypeError, ValueError):
        return None
    if not raw_host:
        return None
    base_host = raw_host[:-1] if raw_host.endswith(".") else raw_host
    if not base_host:
        return None
    return _Observation(
        display=f"{parsed.scheme}://{authority}",
        parsed=parsed,
        raw_host=raw_host,
        host_has_upper=any(character.isupper() for character in raw_host),
        trailing_dot=raw_host.endswith("."),
        explicit_default_port=(
            explicit_port is not None
            and explicit_port == _DEFAULT_PORTS.get(parsed.scheme)
        ),
        non_ascii_host=any(ord(character) > 0x7F for character in raw_host),
        punycode_host=(
            raw_host.isascii()
            and any(
                label.lower().startswith("xn--")
                for label in base_host.split(".")
            )
        ),
    )


def _parse_host_observation(value: object) -> _HostObservation | None:
    """Parse a bare hostname. A dot is required; paths and ports are refused."""
    if not isinstance(value, str) or not value or value != value.strip():
        return None
    text = value
    if "://" in text or any(character in text for character in "/?#@:"):
        return None
    if "." not in text or "*" in text or "%" in text:
        return None
    host = _canonical_host(text)
    if host is None or "." not in host or _is_ip_literal(host):
        return None
    base_host = text[:-1] if text.endswith(".") else text
    if not base_host:
        return None
    return _HostObservation(
        display=text,
        host=host,
        raw_host=text,
        host_has_upper=any(character.isupper() for character in text),
        trailing_dot=text.endswith("."),
        non_ascii_host=any(ord(character) > 0x7F for character in text),
        punycode_host=(
            text.isascii()
            and any(
                label.lower().startswith("xn--")
                for label in base_host.split(".")
            )
        ),
    )


def _authority_host(authority: str) -> str:
    if authority.startswith("["):
        closing = authority.find("]")
        if closing == -1:
            return ""
        return authority[1:closing]
    if ":" in authority:
        return authority.rsplit(":", 1)[0]
    return authority


def _authority_port(authority: str) -> int | None:
    """Parse an explicitly written numeric port; None when absent or invalid."""
    if authority.startswith("["):
        closing = authority.find("]")
        if closing == -1:
            return None
        remainder = authority[closing + 1 :]
        if not remainder.startswith(":"):
            return None
        raw = remainder[1:]
    elif ":" in authority:
        raw = authority.rsplit(":", 1)[1]
    else:
        return None
    if not raw.isdigit():
        return None
    return int(raw)


def _punycode_decoding(raw_host: str) -> str | None:
    base = raw_host[:-1] if raw_host.endswith(".") else raw_host
    try:
        decoded = base.encode("ascii").decode("idna")
    except UnicodeError:
        return None
    if not decoded or decoded.lower() == base.lower():
        return None
    return decoded


def _host_parent(host: str) -> str:
    """Immediate parent when it has at least two labels; otherwise empty."""
    if ":" in host or _is_ip_literal(host):
        return ""
    labels = host.split(".")
    if len(labels) < 3:
        return ""
    return ".".join(labels[1:])


def _is_strict_child(host: str, parent: str) -> bool:
    if host == parent or ":" in host or ":" in parent:
        return False
    if _is_ip_literal(host) or _is_ip_literal(parent):
        return False
    if "." not in parent:
        return False
    return host.endswith("." + parent)


def _anchor_from_rule(rule: object) -> _Anchor | None:
    stored_host = str(getattr(rule, "host", "") or "")
    if not stored_host.strip():
        return None
    if getattr(rule, "host_pattern", "") or getattr(rule, "cidr", ""):
        return None
    path_prefix = str(getattr(rule, "path_prefix", "/") or "/")
    scheme = str(getattr(rule, "scheme", "")).lower()
    if scheme not in _DEFAULT_PORTS:
        return None
    host = _canonical_host(stored_host)
    if host is None:
        return None
    try:
        port = int(getattr(rule, "port", 0))
    except (TypeError, ValueError):
        return None
    if not 1 <= port <= 65535:
        return None
    return _Anchor(
        origin=_render_origin(scheme, host, port),
        scheme=scheme,
        host=host,
        port=port,
        path_prefix=path_prefix,
    )


def _rule_matches(rule: object, parsed: ParsedTarget) -> bool:
    matcher = getattr(rule, "matches", None)
    if not callable(matcher):
        return False
    try:
        return bool(matcher(parsed))
    except Exception:
        return False


def _covered_by_scope(rules: Iterable[object], parsed: ParsedTarget) -> bool:
    for rule in rules:
        if getattr(rule, "excluded", False):
            continue
        if _rule_matches(rule, parsed):
            return True
    return False


def _excluded_by_scope(rules: Iterable[object], parsed: ParsedTarget) -> bool:
    for rule in rules:
        if not getattr(rule, "excluded", False):
            continue
        if _rule_matches(rule, parsed):
            return True
    return False


def _host_excluded(rules: Iterable[object], host: str) -> bool:
    """Apply an explicit exclusion to a host-only observation, conservatively."""
    for rule in rules:
        if not getattr(rule, "excluded", False):
            continue
        pattern = str(getattr(rule, "host_pattern", "") or "").lower()
        if pattern.startswith("*.") and (
            host.endswith("." + pattern[2:]) and host != pattern[2:]
        ):
            return True
        cidr = str(getattr(rule, "cidr", "") or "")
        if cidr:
            try:
                address = ipaddress.ip_address(host)
                if address in ipaddress.ip_network(cidr):
                    return True
            except ValueError:
                continue
            continue
        if _canonical_host(getattr(rule, "host", "")) == host:
            return True
    return False


def _best_anchor(
    host: str,
    scheme: str,
    port: int,
    anchors: Iterable[_Anchor],
) -> _Anchor | None:
    exact = [
        anchor
        for anchor in anchors
        if anchor.host == host and anchor.scheme == scheme and anchor.port == port
    ]
    if exact:
        return min(exact, key=lambda anchor: anchor.origin)
    ancestors = [
        anchor for anchor in anchors if _is_strict_child(host, anchor.host)
    ]
    if not ancestors:
        return None
    return sorted(
        ancestors,
        key=lambda anchor: (-len(anchor.host.split(".")), anchor.origin),
    )[0]


def _same_parent_left(host: str, anchor_host: str) -> str | None:
    parent = _host_parent(host)
    if not parent or parent != _host_parent(anchor_host) or host == anchor_host:
        return None
    return parent


def _equivalence_scope(anchor: _Anchor) -> tuple[str, bool, str]:
    """Confidence, approval flag, and the constraint phrase for an anchor.

    A path-scoped rule does not cover the whole origin. Canonicalising the host
    still proves the *host* is the same, but the rule may or may not cover the
    destination being considered, so the finding needs a human.
    """
    if anchor.path_prefix == "/":
        return "HIGH", False, ""
    return (
        "MEDIUM",
        True,
        (
            f"; the scoped rule `{anchor.origin}` is limited to path prefix "
            f"`{anchor.path_prefix}`, so the exact destination is not proven "
            "covered"
        ),
    )


def _candidate(
    *,
    observed: str,
    scoped_rule: str,
    kind: CandidateKind,
    confidence: str,
    reason: str,
    requires_human_approval: bool,
) -> ScopeCandidate:
    return ScopeCandidate(
        observed=observed,
        scoped_rule=scoped_rule,
        kind=kind,
        confidence=confidence,
        reason=reason,
        requires_human_approval=requires_human_approval,
    )


class ScopeCandidateService:
    """Read-only candidate proposer over one Engagement's persisted state.

    ``store`` may be ``None`` for pure canonicalisation work; without a store
    there are no scoped rules to compare against, so no candidates are returned.
    ``knowledge`` is an optional, untrusted hint source; see the module
    docstring for the narrow contract it must satisfy.
    """

    def __init__(self, store: object | None = None, *, knowledge: object | None = None):
        self.store = store
        self.knowledge = knowledge
        self.last_diagnostics: dict[str, object] = {}

    # ------------------------------------------------------------------ public

    def propose(
        self,
        engagement_id: str,
        observed_origins: list[str],
    ) -> list[ScopeCandidate]:
        self.last_diagnostics = {
            "observed_inputs": 0,
            "host_only_inputs": 0,
            "duplicate_inputs": 0,
            "skipped_unparseable": 0,
            "skipped_excluded": 0,
            "knowledge_hints_accepted": 0,
            "knowledge_hints_rejected": 0,
            "limitations": list(_LIMITATIONS),
        }
        if not isinstance(engagement_id, str) or not engagement_id.strip():
            return []
        if not isinstance(observed_origins, (list, tuple)):
            return []

        observations: list[_Observation] = []
        host_observations: list[_HostObservation] = []
        seen: set[tuple[str, str]] = set()
        for value in observed_origins:
            observation = _parse_observation(value)
            if observation is not None:
                key = ("origin", observation.display)
                if key in seen:
                    self._diagnostic("duplicate_inputs")
                    continue
                seen.add(key)
                observations.append(observation)
                self._diagnostic("observed_inputs")
                continue
            host_observation = _parse_host_observation(value)
            if host_observation is not None:
                key = ("host", host_observation.display)
                if key in seen:
                    self._diagnostic("duplicate_inputs")
                    continue
                seen.add(key)
                host_observations.append(host_observation)
                self._diagnostic("host_only_inputs")
                continue
            self._diagnostic("skipped_unparseable")

        if not observations and not host_observations:
            return []

        rules = self._load_rules(engagement_id)
        anchors = self._anchors(rules)
        ordered_observations = sorted(
            observations,
            key=lambda item: (
                item.parsed.host,
                item.parsed.scheme,
                item.parsed.port,
                item.display,
            ),
        )
        ordered_hosts = sorted(
            host_observations,
            key=lambda item: (item.host, item.display),
        )

        candidates: list[ScopeCandidate] = []
        for observation in ordered_observations:
            if _excluded_by_scope(rules, observation.parsed):
                self._diagnostic("skipped_excluded")
                continue
            exact = [
                anchor
                for anchor in anchors
                if anchor.host == observation.parsed.host
                and anchor.scheme == observation.parsed.scheme
                and anchor.port == observation.parsed.port
            ]
            if exact:
                anchor = min(exact, key=lambda item: item.origin)
                candidates.extend(self._equivalence_candidates(observation, anchor))
                continue
            candidates.extend(
                self._relationship_candidates(observation, anchors, rules)
            )

        for host_observation in ordered_hosts:
            candidates.extend(self._host_only_candidates(host_observation, anchors, rules))

        candidates.extend(
            self._store_candidates(engagement_id, ordered_observations, anchors, rules)
        )
        candidates.extend(
            self._knowledge_candidates(
                engagement_id, ordered_observations, anchors, rules
            )
        )
        return self._finalize(candidates)

    # --------------------------------------------------------------- internals

    def _diagnostic(self, key: str) -> None:
        current = self.last_diagnostics.get(key, 0)
        if isinstance(current, int):
            self.last_diagnostics[key] = current + 1

    def _load_rules(self, engagement_id: str) -> list[object]:
        """Prefer the active policy snapshot, then fall back to draft rules.

        A draft Engagement has rules but no snapshot; using them lets a
        researcher review candidates before activation. This is read-only and
        carries no authorization weight.
        """
        if self.store is None:
            return []
        for attribute in ("get_active_scope_rules", "get_scope_rules"):
            reader = getattr(self.store, attribute, None)
            if not callable(reader):
                continue
            try:
                rules = list(reader(engagement_id))
            except Exception:
                continue
            if rules:
                return rules
        return []

    def _anchors(self, rules: Iterable[object]) -> list[_Anchor]:
        anchors: dict[tuple[str, str, int], _Anchor] = {}
        for rule in rules:
            if getattr(rule, "excluded", False):
                continue
            anchor = _anchor_from_rule(rule)
            if anchor is None:
                continue
            key = (anchor.scheme, anchor.host, anchor.port)
            existing = anchors.get(key)
            if existing is None:
                anchors[key] = anchor
                continue
            # Prefer an unconstrained rule: it is the stronger true claim, and
            # keeping a path-scoped rule here would understate coverage.
            if existing.path_prefix != "/" and anchor.path_prefix == "/":
                anchors[key] = anchor
            elif (
                existing.path_prefix == anchor.path_prefix
                and anchor.origin < existing.origin
            ):
                anchors[key] = anchor
        return sorted(
            anchors.values(),
            key=lambda item: (item.origin, item.path_prefix),
        )

    def _equivalence_candidates(
        self,
        observation: _Observation,
        anchor: _Anchor,
    ) -> list[ScopeCandidate]:
        confidence, needs_approval, constraint = _equivalence_scope(anchor)
        results: list[ScopeCandidate] = []
        if observation.host_has_upper:
            results.append(
                _candidate(
                    observed=observation.display,
                    scoped_rule=anchor.origin,
                    kind=CandidateKind.CASE_VARIANT,
                    confidence=confidence,
                    reason=(
                        f"`{observation.raw_host}` canonicalises to "
                        f"`{observation.parsed.host}` (host case difference "
                        f"only), the same origin as scoped `{anchor.origin}`"
                        f"{constraint}."
                    ),
                    requires_human_approval=needs_approval,
                )
            )
        if observation.trailing_dot:
            results.append(
                _candidate(
                    observed=observation.display,
                    scoped_rule=anchor.origin,
                    kind=CandidateKind.TRAILING_DOT,
                    confidence=confidence,
                    reason=(
                        f"`{observation.raw_host}` ends with the DNS root dot "
                        f"and canonicalises to `{observation.parsed.host}`, "
                        f"the same origin as scoped `{anchor.origin}`"
                        f"{constraint}."
                    ),
                    requires_human_approval=needs_approval,
                )
            )
        if observation.explicit_default_port:
            results.append(
                _candidate(
                    observed=observation.display,
                    scoped_rule=anchor.origin,
                    kind=CandidateKind.DEFAULT_PORT,
                    confidence=confidence,
                    reason=(
                        f"`{observation.raw_host}` writes the default "
                        f"{observation.parsed.scheme} port "
                        f"{observation.parsed.port} explicitly; removing it "
                        f"gives the same origin as scoped `{anchor.origin}`"
                        f"{constraint}."
                    ),
                    requires_human_approval=needs_approval,
                )
            )
        if observation.non_ascii_host:
            results.append(
                _candidate(
                    observed=observation.display,
                    scoped_rule=anchor.origin,
                    kind=CandidateKind.IDN_EQUIVALENT,
                    confidence=confidence,
                    reason=(
                        f"the Unicode host `{observation.raw_host}` "
                        f"canonicalises to punycode "
                        f"`{observation.parsed.host}`, the same origin as "
                        f"scoped `{anchor.origin}`{constraint}."
                    ),
                    requires_human_approval=needs_approval,
                )
            )
        elif observation.punycode_host:
            decoded = _punycode_decoding(observation.raw_host)
            if decoded is not None:
                results.append(
                    _candidate(
                        observed=observation.display,
                        scoped_rule=anchor.origin,
                        kind=CandidateKind.PUNYCODE_VARIANT,
                        confidence=confidence,
                        reason=(
                            f"the punycode host `{observation.raw_host}` "
                            f"decodes to `{decoded}`, the same origin as "
                            f"scoped `{anchor.origin}`{constraint}."
                        ),
                        requires_human_approval=needs_approval,
                    )
                )
        return results

    def _relationship_candidates(
        self,
        observation: _Observation,
        anchors: Iterable[_Anchor],
        rules: Iterable[object],
    ) -> list[ScopeCandidate]:
        if _covered_by_scope(rules, observation.parsed):
            # A deterministic rule already matches this destination. There is no
            # expansion to propose, and this module does not restate policy.
            return []
        host = observation.parsed.host
        anchor_list = list(anchors)

        www = [
            anchor
            for anchor in anchor_list
            if host == f"www.{anchor.host}" or anchor.host == f"www.{host}"
        ]
        if www:
            anchor = min(www, key=lambda item: item.origin)
            return [
                _candidate(
                    observed=observation.display,
                    scoped_rule=anchor.origin,
                    kind=CandidateKind.WWW_PREFIX,
                    confidence="MEDIUM",
                    reason=(
                        f"`{host}` is the www-prefixed form of scoped "
                        f"`{anchor.origin}`; a www host is a different origin, "
                        "so testing it expands scope even when it serves the "
                        "same application."
                    ),
                    requires_human_approval=True,
                )
            ]

        children = [
            anchor for anchor in anchor_list if _is_strict_child(host, anchor.host)
        ]
        if children:
            anchor = sorted(
                children,
                key=lambda item: (-len(item.host.split(".")), item.origin),
            )[0]
            return [
                _candidate(
                    observed=observation.display,
                    scoped_rule=anchor.origin,
                    kind=CandidateKind.SUBDOMAIN_OF_SCOPE,
                    confidence="MEDIUM",
                    reason=(
                        f"`{host}` is a child of scoped apex `{anchor.host}`; "
                        "a child host is a different origin and is not implied "
                        "by an exact scope rule."
                    ),
                    requires_human_approval=True,
                )
            ]

        siblings: list[tuple[str, _Anchor]] = []
        for anchor in anchor_list:
            parent = _same_parent_left(host, anchor.host)
            if parent is not None:
                siblings.append((parent, anchor))
        if siblings:
            parent, anchor = sorted(
                siblings, key=lambda item: (item[1].origin, item[0])
            )[0]
            return [
                _candidate(
                    observed=observation.display,
                    scoped_rule=anchor.origin,
                    kind=CandidateKind.SIBLING_SUBDOMAIN,
                    confidence="LOW",
                    reason=(
                        f"`{host}` shares parent `{parent}` with scoped "
                        f"`{anchor.origin}`; sibling subdomains often front the "
                        "same estate, but the relationship is not proof of the "
                        "same system."
                    ),
                    requires_human_approval=True,
                )
            ]
        return []

    def _host_only_candidates(
        self,
        observation: _HostObservation,
        anchors: Iterable[_Anchor],
        rules: Iterable[object],
    ) -> list[ScopeCandidate]:
        """Surface a bare-host spelling without inferring scheme or port."""
        if _host_excluded(rules, observation.host):
            self._diagnostic("skipped_excluded")
            return []
        anchor_list = list(anchors)
        exact = [anchor for anchor in anchor_list if anchor.host == observation.host]
        prefix = (
            f"`{observation.raw_host}` is a host-only observation with no "
            "scheme or port, so only the host spelling was compared"
        )
        if exact:
            anchor = min(exact, key=lambda item: item.origin)
            results: list[ScopeCandidate] = []
            if observation.host_has_upper:
                results.append(
                    _candidate(
                        observed=observation.display,
                        scoped_rule=anchor.origin,
                        kind=CandidateKind.CASE_VARIANT,
                        confidence="MEDIUM",
                        reason=(
                            f"{prefix}: it canonicalises to "
                            f"`{observation.host}` (host case difference only), "
                            f"matching scoped `{anchor.origin}` on host; scheme "
                            "and port remain unproven."
                        ),
                        requires_human_approval=True,
                    )
                )
            if observation.trailing_dot:
                results.append(
                    _candidate(
                        observed=observation.display,
                        scoped_rule=anchor.origin,
                        kind=CandidateKind.TRAILING_DOT,
                        confidence="MEDIUM",
                        reason=(
                            f"{prefix}: it ends with the DNS root dot and "
                            f"canonicalises to `{observation.host}`, matching "
                            f"scoped `{anchor.origin}` on host; scheme and port "
                            "remain unproven."
                        ),
                        requires_human_approval=True,
                    )
                )
            if observation.non_ascii_host:
                results.append(
                    _candidate(
                        observed=observation.display,
                        scoped_rule=anchor.origin,
                        kind=CandidateKind.IDN_EQUIVALENT,
                        confidence="MEDIUM",
                        reason=(
                            f"{prefix}: the Unicode host canonicalises to "
                            f"punycode `{observation.host}`, matching scoped "
                            f"`{anchor.origin}` on host; scheme and port remain "
                            "unproven."
                        ),
                        requires_human_approval=True,
                    )
                )
            elif observation.punycode_host:
                decoded = _punycode_decoding(observation.raw_host)
                if decoded is not None:
                    results.append(
                        _candidate(
                            observed=observation.display,
                            scoped_rule=anchor.origin,
                            kind=CandidateKind.PUNYCODE_VARIANT,
                            confidence="MEDIUM",
                            reason=(
                                f"{prefix}: the punycode host decodes to "
                                f"`{decoded}`, matching scoped "
                                f"`{anchor.origin}` on host; scheme and port "
                                "remain unproven."
                            ),
                            requires_human_approval=True,
                        )
                    )
            return results

        host = observation.host
        www = [
            anchor
            for anchor in anchor_list
            if host == f"www.{anchor.host}" or anchor.host == f"www.{host}"
        ]
        if www:
            anchor = min(www, key=lambda item: item.origin)
            return [
                _candidate(
                    observed=observation.display,
                    scoped_rule=anchor.origin,
                    kind=CandidateKind.WWW_PREFIX,
                    confidence="MEDIUM",
                    reason=(
                        f"{prefix}: it is the www-prefixed form of scoped "
                        f"`{anchor.origin}`; a www host is a different name, so "
                        "testing it expands scope."
                    ),
                    requires_human_approval=True,
                )
            ]
        children = [
            anchor for anchor in anchor_list if _is_strict_child(host, anchor.host)
        ]
        if children:
            anchor = sorted(
                children,
                key=lambda item: (-len(item.host.split(".")), item.origin),
            )[0]
            return [
                _candidate(
                    observed=observation.display,
                    scoped_rule=anchor.origin,
                    kind=CandidateKind.SUBDOMAIN_OF_SCOPE,
                    confidence="MEDIUM",
                    reason=(
                        f"{prefix}: it is a child of scoped apex "
                        f"`{anchor.host}`; a child host is a different name and "
                        "is not implied by an exact scope rule."
                    ),
                    requires_human_approval=True,
                )
            ]
        siblings: list[tuple[str, _Anchor]] = []
        for anchor in anchor_list:
            parent = _same_parent_left(host, anchor.host)
            if parent is not None:
                siblings.append((parent, anchor))
        if siblings:
            parent, anchor = sorted(
                siblings, key=lambda item: (item[1].origin, item[0])
            )[0]
            return [
                _candidate(
                    observed=observation.display,
                    scoped_rule=anchor.origin,
                    kind=CandidateKind.SIBLING_SUBDOMAIN,
                    confidence="LOW",
                    reason=(
                        f"{prefix}: it shares parent `{parent}` with scoped "
                        f"`{anchor.origin}`; sibling names often front the same "
                        "estate, but the relationship is not proof of the same "
                        "system."
                    ),
                    requires_human_approval=True,
                )
            ]
        return []

    def _store_candidates(
        self,
        engagement_id: str,
        observations: list[_Observation],
        anchors: list[_Anchor],
        rules: Iterable[object],
    ) -> list[ScopeCandidate]:
        if self.store is None or not observations:
            return []
        results: list[ScopeCandidate] = []
        records = self._discovery_records(engagement_id)
        results.extend(self._cname_candidates(records, observations, anchors, rules))
        results.extend(self._ip_candidates(records, observations, anchors, rules))
        results.extend(
            self._same_app_candidates(engagement_id, observations, anchors, rules)
        )
        results.extend(
            self._redirect_candidates(engagement_id, observations, anchors, rules)
        )
        return results

    def _discovery_records(self, engagement_id: str) -> list[Mapping[str, Any]]:
        if self.store is None:
            return []
        reader = getattr(self.store, "list_discovery_records", None)
        if not callable(reader):
            return []
        try:
            records = reader(engagement_id)
        except Exception:
            return []
        return [
            record
            for record in records
            if isinstance(record, Mapping)
        ]

    def _cname_candidates(
        self,
        records: Iterable[Mapping[str, Any]],
        observations: list[_Observation],
        anchors: list[_Anchor],
        rules: Iterable[object],
    ) -> list[ScopeCandidate]:
        observations_by_host: dict[str, list[_Observation]] = {}
        for observation in observations:
            observations_by_host.setdefault(observation.parsed.host, []).append(
                observation
            )
        results: list[ScopeCandidate] = []
        for record in sorted(records, key=_record_id):
            record_host = _canonical_host(record.get("host"))
            if record_host is None:
                continue
            candidates_for_host = observations_by_host.get(record_host)
            if not candidates_for_host:
                continue
            observation = candidates_for_host[0]
            target_host = _alias_target(record)
            if target_host is None or target_host == record_host:
                continue
            target = ParsedTarget(
                observation.parsed.scheme,
                target_host,
                observation.parsed.port,
                "/",
            )
            if _covered_by_scope(rules, target):
                continue
            if _excluded_by_scope(rules, target):
                self._diagnostic("skipped_excluded")
                continue
            anchor = _best_anchor(
                record_host,
                observation.parsed.scheme,
                observation.parsed.port,
                anchors,
            )
            target_origin = _render_origin(
                target.scheme, target.host, target.port
            )
            results.append(
                _candidate(
                    observed=observation.display,
                    scoped_rule=anchor.origin if anchor is not None else "",
                    kind=CandidateKind.CNAME_ALIAS,
                    confidence="MEDIUM",
                    reason=(
                        f"`{record_host}` is recorded as a CNAME alias "
                        f"pointing at `{target_host}` in discovery record "
                        f"`{_record_id(record)}`, so `{target_origin}` is "
                        "surfaced at the alias host's scheme and port; a DNS "
                        "relationship does not transfer authorization (RW19)."
                    ),
                    requires_human_approval=True,
                )
            )
        return results

    def _ip_candidates(
        self,
        records: Iterable[Mapping[str, Any]],
        observations: list[_Observation],
        anchors: list[_Anchor],
        rules: Iterable[object],
    ) -> list[ScopeCandidate]:
        records_by_host: dict[str, Mapping[str, Any]] = {}
        for record in sorted(records, key=_record_id):
            host = _canonical_host(record.get("host"))
            if host is not None:
                records_by_host.setdefault(host, record)

        results: list[ScopeCandidate] = []
        for observation in observations:
            host = observation.parsed.host
            if _is_ip_literal(host):
                continue
            record = records_by_host.get(host)
            if record is None:
                continue
            resolved = _canonical_ip(record.get("resolution_ip"))
            if resolved is None:
                continue
            ip_target = ParsedTarget(
                observation.parsed.scheme, resolved, observation.parsed.port, "/"
            )
            if _covered_by_scope(rules, ip_target):
                continue
            if _excluded_by_scope(rules, ip_target):
                self._diagnostic("skipped_excluded")
                continue
            anchor = _best_anchor(
                host,
                observation.parsed.scheme,
                observation.parsed.port,
                anchors,
            )
            ip_origin = _render_origin(
                ip_target.scheme, ip_target.host, ip_target.port
            )
            results.append(
                _candidate(
                    observed=observation.display,
                    scoped_rule=anchor.origin if anchor is not None else "",
                    kind=CandidateKind.IP_LITERAL_OF_HOST,
                    confidence="LOW",
                    reason=(
                        f"discovery record `{_record_id(record)}` maps "
                        f"`{host}` to `{resolved}`, surfacing `{ip_origin}`; "
                        "an IP literal is a separate destination and resolution "
                        "does not transfer authorization (RW18)."
                    ),
                    requires_human_approval=True,
                )
            )

        observed_ips = {
            observation.parsed.host: observation
            for observation in observations
            if _is_ip_literal(observation.parsed.host)
        }
        for ip in sorted(observed_ips):
            observation = observed_ips[ip]
            hosts = sorted(
                host
                for host, record in records_by_host.items()
                if _canonical_ip(record.get("resolution_ip")) == ip
            )
            for host in hosts:
                host_target = ParsedTarget(
                    observation.parsed.scheme, host, observation.parsed.port, "/"
                )
                if _covered_by_scope(rules, host_target):
                    continue
                if _excluded_by_scope(rules, host_target):
                    self._diagnostic("skipped_excluded")
                    continue
                record = records_by_host[host]
                anchor = _best_anchor(
                    host,
                    observation.parsed.scheme,
                    observation.parsed.port,
                    anchors,
                )
                host_origin = _render_origin(
                    host_target.scheme, host_target.host, host_target.port
                )
                results.append(
                    _candidate(
                        observed=observation.display,
                        scoped_rule=anchor.origin if anchor is not None else "",
                        kind=CandidateKind.IP_LITERAL_OF_HOST,
                        confidence="LOW",
                        reason=(
                            f"observed IP `{ip}` is the recorded resolution of "
                            f"`{host}` in discovery record "
                            f"`{_record_id(record)}`, surfacing "
                            f"`{host_origin}`; the hostname and the IP are "
                            "separate destinations and resolution does not "
                            "transfer authorization (RW18)."
                        ),
                        requires_human_approval=True,
                    )
                )
        return results

    def _same_app_candidates(
        self,
        engagement_id: str,
        observations: list[_Observation],
        anchors: list[_Anchor],
        rules: Iterable[object],
    ) -> list[ScopeCandidate]:
        if self.store is None or not observations:
            return []
        asset_reader = getattr(self.store, "list_assets", None)
        app_reader = getattr(self.store, "list_applications", None)
        if not callable(asset_reader) or not callable(app_reader):
            return []
        try:
            assets = list(asset_reader(engagement_id))
            applications = list(app_reader(engagement_id))
        except Exception:
            return []

        asset_origins: dict[str, tuple[ParsedTarget, str]] = {}
        for asset in sorted(
            (item for item in assets if isinstance(item, Mapping)),
            key=lambda item: str(item.get("asset_id") or ""),
        ):
            asset_id = str(asset.get("asset_id") or "")
            parsed = _parse_origin(asset.get("origin"))
            if not asset_id or parsed is None:
                continue
            asset_origins[asset_id] = (
                parsed,
                _render_origin(parsed.scheme, parsed.host, parsed.port),
            )

        profiles: list[tuple[str, str, str]] = []
        for application in sorted(
            (item for item in applications if isinstance(item, Mapping)),
            key=lambda item: (
                str(item.get("asset_id") or ""),
                str(item.get("name") or ""),
            ),
        ):
            asset_id = str(application.get("asset_id") or "")
            name = " ".join(str(application.get("name") or "").split())
            technology = " ".join(
                str(application.get("technology") or "").split()
            )
            if asset_id not in asset_origins or not name or not technology:
                continue
            profiles.append((asset_id, name.casefold(), technology.casefold()))

        seeds = {
            _origin_key(observation.parsed): observation.display
            for observation in observations
            if not _is_ip_literal(observation.parsed.host)
        }

        results: list[ScopeCandidate] = []
        for key in sorted(seeds):
            seed_display = seeds[key]
            observed_assets = sorted(
                asset_id
                for asset_id, (parsed, _) in asset_origins.items()
                if _origin_key(parsed) == key
            )
            for asset_id in observed_assets:
                own_profiles = [
                    (name_key, technology_key)
                    for profile_asset, name_key, technology_key in profiles
                    if profile_asset == asset_id
                ]
                for name_key, technology_key in own_profiles:
                    for (
                        other_asset,
                        other_name_key,
                        other_technology_key,
                    ) in profiles:
                        if other_asset == asset_id:
                            continue
                        if (
                            other_name_key != name_key
                            or other_technology_key != technology_key
                        ):
                            continue
                        other_parsed, other_origin = asset_origins[other_asset]
                        if _origin_key(other_parsed) == key:
                            continue
                        if _covered_by_scope(rules, other_parsed):
                            continue
                        if _excluded_by_scope(rules, other_parsed):
                            self._diagnostic("skipped_excluded")
                            continue
                        anchor = _best_anchor(
                            other_parsed.host,
                            other_parsed.scheme,
                            other_parsed.port,
                            anchors,
                        )
                        results.append(
                            _candidate(
                                observed=seed_display,
                                scoped_rule=(
                                    anchor.origin if anchor is not None else ""
                                ),
                                kind=CandidateKind.SAME_APP_DIFFERENT_HOST,
                                confidence="MEDIUM",
                                reason=(
                                    f"`{seed_display}` and `{other_origin}` "
                                    "are recorded with the same application "
                                    "name and technology, so the second origin "
                                    "may serve the same application; it is "
                                    "still a different origin."
                                ),
                                requires_human_approval=True,
                            )
                        )
        return results

    def _redirect_candidates(
        self,
        engagement_id: str,
        observations: list[_Observation],
        anchors: list[_Anchor],
        rules: Iterable[object],
    ) -> list[ScopeCandidate]:
        if self.store is None:
            return []
        reader = getattr(self.store, "list_evidence", None)
        if not callable(reader):
            return []
        try:
            records = list(reader(engagement_id))
        except Exception:
            return []
        observed_by_key = {
            _origin_key(observation.parsed): observation
            for observation in observations
        }
        results: list[ScopeCandidate] = []
        for record in sorted(
            (item for item in records if isinstance(item, Mapping)),
            key=_evidence_id,
        ):
            metadata = _metadata_object(record.get("metadata_json"))
            if not metadata:
                continue
            sources, targets = _redirect_pairs(metadata)
            if len(sources) != 1:
                continue
            source = sources[0]
            source_observation = observed_by_key.get(_origin_key(source))
            if source_observation is None:
                continue
            for target in targets:
                if _origin_key(target) == _origin_key(source):
                    continue
                if _covered_by_scope(rules, target):
                    continue
                if _excluded_by_scope(rules, target):
                    self._diagnostic("skipped_excluded")
                    continue
                anchor = _best_anchor(
                    source.host, source.scheme, source.port, anchors
                )
                source_origin = _render_origin(
                    source.scheme, source.host, source.port
                )
                target_origin = _render_origin(
                    target.scheme, target.host, target.port
                )
                results.append(
                    _candidate(
                        observed=source_observation.display,
                        scoped_rule=anchor.origin if anchor is not None else "",
                        kind=CandidateKind.REDIRECT_TARGET,
                        confidence="LOW",
                        reason=(
                            f"Evidence `{_evidence_id(record)}` records a "
                            f"redirect from `{source_origin}` to "
                            f"`{target_origin}`; a redirect target is a "
                            "different origin, so following it expands scope."
                        ),
                        requires_human_approval=True,
                    )
                )
        return results

    def _knowledge_candidates(
        self,
        engagement_id: str,
        observations: list[_Observation],
        anchors: list[_Anchor],
        rules: Iterable[object],
    ) -> list[ScopeCandidate]:
        if self.knowledge is None:
            return []
        provider = getattr(self.knowledge, "scope_candidate_hints", None)
        if not callable(provider):
            return []
        observed_by_key = {
            _origin_key(observation.parsed): observation
            for observation in observations
        }
        try:
            raw_hints = list(provider(engagement_id))
        except Exception:
            self._diagnostic("knowledge_hints_rejected")
            return []

        results: list[ScopeCandidate] = []
        for hint in raw_hints:
            if not isinstance(hint, Mapping):
                self._diagnostic("knowledge_hints_rejected")
                continue
            if _collect_keys(hint) & FORBIDDEN_AUTHORITY_FIELDS:
                # A hint that tries to speak authority is untrusted in full,
                # even though no unknown field would ever be copied.
                self._diagnostic("knowledge_hints_rejected")
                continue
            observed = _parse_origin(hint.get("observed"))
            kind_raw = str(hint.get("kind") or "").strip().upper()
            try:
                kind = CandidateKind(kind_raw)
            except ValueError:
                self._diagnostic("knowledge_hints_rejected")
                continue
            if kind in _EQUIVALENCE_KINDS:
                # Equivalence is a canonicalisation fact, not a learned one.
                self._diagnostic("knowledge_hints_rejected")
                continue
            if observed is None or _origin_key(observed) not in observed_by_key:
                self._diagnostic("knowledge_hints_rejected")
                continue
            scoped_raw = str(hint.get("scoped_rule") or "").strip()
            scoped_rule = ""
            if scoped_raw:
                scoped = _parse_origin(scoped_raw)
                if scoped is None:
                    self._diagnostic("knowledge_hints_rejected")
                    continue
                if _covered_by_scope(rules, scoped) or _excluded_by_scope(
                    rules, scoped
                ):
                    # A hint about an already-decided origin proposes nothing.
                    self._diagnostic("knowledge_hints_rejected")
                    continue
                scoped_rule = _render_origin(
                    scoped.scheme, scoped.host, scoped.port
                )
            reason = " ".join(str(hint.get("reason") or "").split())
            if not reason:
                self._diagnostic("knowledge_hints_rejected")
                continue
            observation = observed_by_key[_origin_key(observed)]
            results.append(
                _candidate(
                    observed=observation.display,
                    scoped_rule=scoped_rule,
                    kind=kind,
                    confidence="LOW",
                    reason=f"knowledge hint: {reason[:1000]}",
                    requires_human_approval=True,
                )
            )
            self._diagnostic("knowledge_hints_accepted")
        return results

    def _finalize(self, candidates: Iterable[ScopeCandidate]) -> list[ScopeCandidate]:
        ordered = sorted(candidates, key=_candidate_sort_key)
        deduped: dict[tuple[str, CandidateKind], ScopeCandidate] = {}
        for candidate in ordered:
            deduped.setdefault((candidate.observed, candidate.kind), candidate)
        return sorted(
            deduped.values(),
            key=lambda candidate: (
                candidate.kind.value,
                _CONFIDENCE_RANK.get(candidate.confidence, 9),
                candidate.observed,
            ),
        )


def _candidate_sort_key(candidate: ScopeCandidate) -> tuple[object, ...]:
    return (
        candidate.kind.value,
        _CONFIDENCE_RANK.get(candidate.confidence, 9),
        candidate.observed,
        candidate.scoped_rule,
        candidate.reason,
        0 if candidate.requires_human_approval else 1,
    )


def _collect_keys(payload: object) -> set[str]:
    keys: set[str] = set()
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            keys.add(str(key).strip().lower())
            keys.update(_collect_keys(value))
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            keys.update(_collect_keys(item))
    return keys


def _alias_target(record: Mapping[str, Any]) -> str | None:
    for key in ("cname_target", "alias_target"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return _canonical_host(value)
    indicator = record.get("indicator")
    if isinstance(indicator, str):
        text = indicator.strip()
        prefix = "CNAME_ALIAS:"
        if text.upper().startswith(prefix):
            target = text[len(prefix) :].strip()
            if target:
                return _canonical_host(target)
    return None


def _canonical_ip(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text or "%" in text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _record_id(record: Mapping[str, Any]) -> str:
    value = record.get("record_id")
    return str(value) if value else "unknown"


def _evidence_id(record: Mapping[str, Any]) -> str:
    value = record.get("evidence_id")
    return str(value) if value else "unknown"


def _metadata_object(value: object) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    if not isinstance(value, str) or not value.strip():
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, Mapping) else {}


def _walk_strings(value: object, key: str = "") -> Iterable[tuple[str, str]]:
    if isinstance(value, Mapping):
        for nested_key, nested_value in value.items():
            yield from _walk_strings(nested_value, str(nested_key).lower())
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_strings(item, key)
    elif isinstance(value, str):
        yield key, value


def _redirect_pairs(
    metadata: Mapping[str, Any],
) -> tuple[list[ParsedTarget], list[ParsedTarget]]:
    sources: dict[tuple[str, str, int], ParsedTarget] = {}
    targets: dict[tuple[str, str, int], ParsedTarget] = {}
    for key, value in _walk_strings(metadata):
        parsed = _parse_origin(value)
        if parsed is None:
            continue
        if key in _REDIRECT_TARGET_KEYS:
            targets.setdefault(_origin_key(parsed), parsed)
        elif key in _REDIRECT_SOURCE_KEYS:
            sources.setdefault(_origin_key(parsed), parsed)
    return (
        [sources[key] for key in sorted(sources)],
        [targets[key] for key in sorted(targets)],
    )
