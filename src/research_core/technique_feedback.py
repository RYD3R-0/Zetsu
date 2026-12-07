"""Read-only usefulness feedback for learned techniques.

The technique pipeline is open at the end: ``technique_knowledge`` derives cards
from Playbooks, ``technique_discovery`` ranks them, ``technique_hypotheses``
turns one per class into a hypothesis, and ``hunting`` persists it. Nothing
records whether the suggested technique was subsequently planned, executed, or
useful. This module closes that loop as a deterministic projection over already
persisted state. It performs no model call, no network access, no table write,
and no hypothesis mutation. It grants no execution authority.

Attribution limitation (deliberate and prominent)
-------------------------------------------------
``Store.create_hypothesis`` persists only ``title``, ``claim``, ``mode``,
``confidence``, ``evidence_ids``, ``rationale``, ``claim_scope``, and
``initial_lifecycle``. ``TechniqueCandidate.as_candidate()`` also carries
``technique_ids``, ``playbook_ids``, ``source_review``, and ``evidence_basis``,
but those fields are **dropped** at the persistence boundary. Likewise
``TECHNIQUE_CANDIDATES_GENERATED`` stores only a count and the sorted
``class_ids``; it has no technique id, playbook id, or hypothesis id.

The only durable technique reference is therefore the rationale text that
``technique_hypotheses`` writes at creation::

    Derived from learned technique <technique_id> (<playbook_id>) with source
    review <source_review>; applicability came from observed feature facts.

Attribution here is a literal parse of that creation rationale, read from the
earliest stored ``hypothesis_versions`` row (version 1). Later versions append
on update or conclusion and never rewrite version 1, so provenance survives
revision. Consequences:

* A hypothesis whose version-1 rationale does not match that template is not a
  technique-derived hypothesis and is outside this projection. Matching any
  later version instead would let an unrelated rationale that merely quotes
  the template be mistaken for provenance.
* If the technique id is empty, or a generation event's class has no persisted
  hypothesis at all, the announcement is counted under ``technique_id`` ``""``
  and its class. No identifier is guessed.
* If a class has several conflicting technique ids, or a mix of attributed and
  unattributed hypotheses, the *event* is ambiguous and is not assigned. Each
  persisted hypothesis is then counted on its own real row, so the class total
  reflects the suggestions that actually exist and no id is chosen arbitrarily.
* The class id is read from the creation scope's ``dimensions.subclass_ids``
  when present, otherwise from the deterministic class prefix in the hypothesis
  title (``NEEDS_CONTEXT`` candidates carry no scope). A missing class stays
  ``""`` rather than being invented.

The durable fix, if exact attribution ever becomes a requirement, is a
persisted technique/playbook reference on the hypothesis (for example a
``technique_id``/``playbook_id`` column or a lineage record). This module does
not request or make that schema change; it implements the honest fallback.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass

_EVENT_TYPE = "TECHNIQUE_CANDIDATES_GENERATED"
_NEEDS_CONTEXT = "NEEDS_CONTEXT"
_CONFIRMED = "CONFIRMED"
_DISPROVEN = "DISPROVEN"
_UNKNOWN = "UNKNOWN"

# The known vocabulary produced by the attempt and conclusion layers. Results
# without a comparable security outcome (INVALID_TEST, EXECUTION_ERROR) are
# deliberately absent: they are not mapped onto supported/not_supported/
# inconclusive/blocked because that would invent an outcome the run never had.
_ATTEMPT_BUCKETS: dict[str, str] = {
    "SUPPORTED": "supported",
    "NOT_SUPPORTED": "not_supported",
    "INCONCLUSIVE": "inconclusive",
    "BLOCKED_BY_POLICY": "blocked",
}

# Creation rationale template from ``technique_hypotheses.technique_candidates``.
# The technique group is allowed to be empty because the candidate layer can
# honestly emit an empty id; the playbook group may also be empty. The trailing
# review token is not captured: it is generation-time provenance, not a current
# governance state, and matching it keeps the template anchored.
_RATIONALE_PATTERN = re.compile(
    r"Derived from learned technique\s+(?P<technique_id>\S*)\s+"
    r"\((?P<playbook_id>[^)]*)\)\s+with source review\s+"
    r"[A-Za-z_]+"
)

# Technique titles are generated from four fixed templates, so the class is
# anchored rather than searched: a Playbook id such as
# ``PB-WSTG-CONFIG-05-METHODS`` also contains a ``NAME-05`` token, and a loose
# regex would fabricate that as the class when the real class were absent.
_CLASS_TITLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^(?P<class>[A-Z]{2,5}-\d{2}) technique from "),
    re.compile(
        r"^(?:Applicable technique awaiting scope|Technique awaiting capability|"
        r"Unreviewed technique awaiting approval): (?P<class>[A-Z]{2,5}-\d{2}) in "
    ),
)

_FEEDBACK_NOTE = (
    "Technique feedback informs prioritisation only. It is a read-only "
    "projection over persisted state: it grants no execution authority, "
    "approves no Playbook, and changes no hypothesis, Test Plan, or Test "
    "Attempt. Techniques with no comparable execution outcome remain unproven."
)

# Exact public key sets. They are frozen contracts: no execution-authorizing
# field may be added to any projection without deliberately changing these.
OUTCOME_FIELDS: tuple[str, ...] = (
    "technique_id",
    "playbook_id",
    "class_id",
    "suggested",
    "planned",
    "executed",
    "supported",
    "not_supported",
    "inconclusive",
    "blocked",
    "needs_context",
    "approval_state",
    "source_review",
)
USEFULNESS_FIELDS: tuple[str, ...] = (
    "technique_id",
    "playbook_id",
    "class_id",
    "suggested",
    "planned",
    "executed",
    "executions",
    "supported",
    "not_supported",
    "inconclusive",
    "blocked",
    "needs_context",
    "score",
    "status",
    "approval_state",
    "source_review",
    "reason",
)
SUMMARY_FIELDS: tuple[str, ...] = (
    "engagement_id",
    "techniques_observed",
    "executions",
    "supported",
    "not_supported",
    "inconclusive",
    "unproven",
    "note",
)


def _text(value: object) -> str:
    """A stripped string, or ``""`` for any other type."""
    return value.strip() if isinstance(value, str) else ""


def _json_mapping(value: object) -> dict:
    """Decode a mapping that may be stored as a JSON string or a dict."""
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return {}
        return parsed if isinstance(parsed, dict) else {}
    return {}


def _class_ids(value: object) -> tuple[str, ...]:
    """Ordered, de-duplicated class ids from a stored event payload."""
    if isinstance(value, str):
        raw: object = (value,)
    else:
        raw = value
    if not isinstance(raw, (list, tuple)):
        return ()
    seen: set[str] = set()
    result: list[str] = []
    for item in raw:
        cleaned = _text(item)
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return tuple(result)


def _scope_class(scope: dict) -> str:
    """First subclass id recorded in a precise claim scope, if any."""
    dimensions = scope.get("dimensions")
    if not isinstance(dimensions, dict):
        return ""
    raw = dimensions.get("subclass_ids")
    if isinstance(raw, str):
        return _text(raw)
    if not isinstance(raw, (list, tuple)):
        return ""
    for item in raw:
        cleaned = _text(item)
        if cleaned:
            return cleaned
    return ""


def _title_class(title: str) -> str:
    """The class id from one of the four deterministic technique title forms."""
    for pattern in _CLASS_TITLE_PATTERNS:
        match = pattern.search(title)
        if match is not None:
            return match.group("class")
    return ""


@dataclass(frozen=True)
class _CreationOrigin:
    """Durable provenance parsed from a hypothesis's version-1 record."""

    technique_id: str
    playbook_id: str
    class_id: str


def _creation_origin(versions: object) -> _CreationOrigin | None:
    """Technique provenance from the earliest stored hypothesis version.

    Only version 1 is inspected: ``create_hypothesis`` writes it with the
    candidate rationale and scope, and later updates or conclusions append new
    versions without altering it. Matching any later version instead would let
    an unrelated rationale that merely quotes the template be mistaken for
    provenance. A non-matching version 1 means the hypothesis was not produced
    by the technique pipeline and is outside this projection.

    The class id comes from the *creation* scope when it has one. A later
    revision may legitimately retarget the claim; the technique is still
    credited for what it originally proposed, and the revised class is not
    silently attributed to it.

    ``source_review`` is deliberately not read here. It is a review label from
    generation time, not a current governance state; the injected knowledge
    service is the only source for the reported label.
    """
    if not isinstance(versions, (list, tuple)):
        return None
    first = next(
        (
            version
            for version in versions
            if isinstance(version, dict)
            and isinstance(version.get("rationale"), str)
        ),
        None,
    )
    if first is None:
        return None
    match = _RATIONALE_PATTERN.search(str(first["rationale"]))
    if match is None:
        return None
    return _CreationOrigin(
        technique_id=_text(match.group("technique_id")),
        playbook_id=_text(match.group("playbook_id")),
        class_id=_scope_class(_json_mapping(first.get("claim_scope_json"))),
    )


def _normalise_approval(value: object) -> str:
    """Only the two documented approval values survive; anything else is unknown."""
    cleaned = _text(value).upper()
    return cleaned if cleaned in {"APPROVED", "NOT_APPROVED"} else _UNKNOWN


def _normalise_review(value: object) -> str:
    return _text(value).upper() or _UNKNOWN


@dataclass(frozen=True)
class TechniqueOutcome:
    """Per-technique, per-class counts projected from persisted state.

    ``executed`` counts attributable hypotheses with at least one persisted Test
    Attempt. ``supported``/``not_supported``/``inconclusive``/``blocked`` count
    comparable outcomes: a concluded hypothesis contributes its conclusion
    (``CONFIRMED`` -> supported, ``DISPROVEN`` -> not_supported), otherwise each
    completed attempt contributes its own result. ``INVALID_TEST`` and
    ``EXECUTION_ERROR`` are not mapped to any outcome because the run produced
    no comparable security result.
    """

    technique_id: str
    playbook_id: str
    class_id: str
    suggested: int
    planned: int
    executed: int
    supported: int
    not_supported: int
    inconclusive: int
    blocked: int
    needs_context: int
    approval_state: str
    source_review: str

    def as_dict(self) -> dict:
        return {
            "technique_id": self.technique_id,
            "playbook_id": self.playbook_id,
            "class_id": self.class_id,
            "suggested": self.suggested,
            "planned": self.planned,
            "executed": self.executed,
            "supported": self.supported,
            "not_supported": self.not_supported,
            "inconclusive": self.inconclusive,
            "blocked": self.blocked,
            "needs_context": self.needs_context,
            "approval_state": self.approval_state,
            "source_review": self.source_review,
        }


@dataclass
class _Accumulator:
    """Mutable count bucket while the projection is assembled."""

    technique_id: str
    class_id: str
    playbook_id: str = ""
    suggested: int = 0
    planned: int = 0
    executed: int = 0
    supported: int = 0
    not_supported: int = 0
    inconclusive: int = 0
    blocked: int = 0
    needs_context: int = 0


@dataclass(frozen=True)
class _AttributedHypothesis:
    """One persisted technique hypothesis and its read-only outcome facts."""

    hypothesis_id: str
    feature_id: str
    class_id: str
    technique_id: str
    playbook_id: str
    planned: bool
    attempt_results: tuple[str, ...]
    conclusion: str
    lifecycle: str


class TechniqueFeedbackService:
    """Deterministic usefulness projection for technique-derived hypotheses.

    ``technique_knowledge`` is optional and mirrors how ``hunting`` wires the
    knowledge service: when supplied, its cards provide the *current* approval
    and source-review labels for each technique id. When it is absent, nothing
    is imported and every row reports ``"UNKNOWN"`` unless the caller supplies
    explicit fallback labels through ``approval_state``/``source_review``.
    When a service is supplied but does not vouch for an attributed technique
    id, that row is reported ``NOT_APPROVED`` rather than inheriting a fallback
    that would look like a current approval.

    The service deliberately does not infer approval from a hypothesis
    lifecycle: ``READY_FOR_TESTING`` proves that approval held at generation
    time, not that it still holds, and an old rationale review label is not a
    current governance state.
    """

    def __init__(
        self,
        store,
        *,
        technique_knowledge: object | None = None,
        approval_state: str | None = None,
        source_review: str | None = None,
    ) -> None:
        self.store = store
        self.technique_knowledge = technique_knowledge
        self._default_approval = _normalise_approval(approval_state)
        self._default_source_review = _normalise_review(source_review)

    # -- read-only collection -------------------------------------------------

    def _knowledge_labels(self) -> tuple[dict[str, tuple[str, str]], bool]:
        """Current technique labels from an injected knowledge service.

        Returns ``(labels, available)``. ``available`` is true only when the
        injected service produced a card sequence; a raising or malformed
        service is reported as unavailable so the caller can distinguish "no
        governance source was consulted" from "the source does not vouch for
        this technique".

        A malformed card or an unverified integrity flag fails closed: the
        label is ``UNKNOWN`` or ``NOT_APPROVED``, never a fabricated approval.
        No service is imported here.
        """
        if self.technique_knowledge is None:
            return {}, False
        try:
            cards = self.technique_knowledge.cards()
        except Exception:
            # Feedback is advisory; a knowledge projection failure must not
            # break the caller's reporting path. Missing provenance is reported
            # as UNKNOWN rather than guessed.
            return {}, False
        if not isinstance(cards, (list, tuple)):
            return {}, False
        labels: dict[str, tuple[str, str]] = {}
        for card in cards:
            technique_id = _text(getattr(card, "technique_id", ""))
            if not technique_id or technique_id in labels:
                continue
            status = _text(getattr(card, "status", "")).upper()
            integrity_ok = getattr(card, "integrity_ok", False) is True
            # Approval without verified integrity must not be presented as an
            # approved technique: that is the same fail-closed rule the
            # candidate generator applies before attaching a scope.
            approval = (
                "APPROVED"
                if status == "APPROVED" and integrity_ok
                else ("NOT_APPROVED" if status else _UNKNOWN)
            )
            labels[technique_id] = (
                approval,
                _normalise_review(getattr(card, "source_review", "")),
            )
        return labels, True

    def _event_suggestions(self, engagement_id: str) -> list[tuple[str, str]]:
        """(feature_id, class_id) for every announced class in every event.

        Only ``feature`` aggregates are read: ``_technique_candidates`` always
        publishes that aggregate type, so an event carrying another type cannot
        supply a trustworthy feature id and is skipped rather than guessed.
        """
        events = (
            self.store.list_system_events(
                engagement_id, event_type=_EVENT_TYPE
            )
            or []
        )
        suggestions: list[tuple[str, str]] = []
        for event in events:
            if not isinstance(event, dict):
                continue
            if _text(event.get("aggregate_type")) != "feature":
                continue
            feature_id = _text(event.get("aggregate_id"))
            payload = _json_mapping(event.get("payload_json"))
            for class_id in _class_ids(payload.get("class_ids")):
                suggestions.append((feature_id, class_id))
        return suggestions

    def _attributed_hypotheses(
        self, engagement_id: str
    ) -> list[_AttributedHypothesis]:
        """Technique-derived hypotheses with their persisted outcome facts.

        Every hypothesis is inspected. No cheaper prefilter is used (for
        example on ``mode``) because a persisted technique reference may exist
        on a row whose mode was set by a caller; the version-1 rationale is the
        sole authority for attribution.
        """
        hypotheses = self.store.list_hypotheses(engagement_id) or []
        planned_ids = {
            _text(plan.get("hypothesis_id"))
            for plan in (self.store.list_test_plans(engagement_id) or [])
            if isinstance(plan, dict)
        }
        attempts_by_hypothesis: dict[str, list[str]] = {}
        for attempt in self.store.list_test_attempts(engagement_id) or []:
            if not isinstance(attempt, dict):
                continue
            hypothesis_id = _text(attempt.get("hypothesis_id"))
            if hypothesis_id:
                attempts_by_hypothesis.setdefault(hypothesis_id, []).append(
                    _text(attempt.get("result"))
                )

        attributed: list[_AttributedHypothesis] = []
        for hypothesis in hypotheses:
            if not isinstance(hypothesis, dict):
                continue
            hypothesis_id = _text(hypothesis.get("hypothesis_id"))
            if not hypothesis_id:
                continue
            # The persisted columns are authoritative. The version-1 rationale
            # parser is only a fallback for rows created before attribution was
            # stored, so a technique hypothesis stays attributable even if its
            # rationale text is later rewritten. The class id always comes from
            # the creation scope or the title, because the columns carry no class.
            stored_technique = _text(hypothesis.get("technique_id"))
            stored_playbook = _text(hypothesis.get("playbook_id"))
            origin = None
            if not stored_technique or not stored_playbook:
                origin = _creation_origin(
                    self.store.list_hypothesis_versions(hypothesis_id)
                )
            if stored_technique:
                technique_id = stored_technique
                playbook_id = stored_playbook
            elif origin is not None:
                technique_id = origin.technique_id
                playbook_id = origin.playbook_id
            else:
                continue
            class_id = (
                origin.class_id if origin is not None else ""
            ) or _title_class(_text(hypothesis.get("title"))) or ""
            attributed.append(
                _AttributedHypothesis(
                    hypothesis_id=hypothesis_id,
                    feature_id=_text(hypothesis.get("feature_id")),
                    class_id=class_id,
                    technique_id=technique_id,
                    playbook_id=playbook_id,
                    planned=hypothesis_id in planned_ids,
                    attempt_results=tuple(
                        attempts_by_hypothesis.get(hypothesis_id, ())
                    ),
                    conclusion=_text(hypothesis.get("conclusion")).upper(),
                    lifecycle=_text(hypothesis.get("lifecycle")).upper(),
                )
            )
        return attributed

    # -- outcomes -------------------------------------------------------------

    def outcomes(self, engagement_id: str) -> list[TechniqueOutcome]:
        """Per-(technique, class) counts derived from persisted state only.

        ``suggested`` is the number of class announcements in this engagement's
        ``TECHNIQUE_CANDIDATES_GENERATED`` events (one per class per event)
        that could be attributed, plus one for each persisted technique
        hypothesis whose (feature, class) pair the events could not attribute
        (no match, conflicting ids, or no event at all). The remaining counts
        are per attributable hypothesis or per attempt, so a single suggestion
        may contribute at most one ``planned``, one ``executed``, and one
        ``needs_context``, but several outcome counts.
        """
        identifier = _text(engagement_id)
        if not identifier:
            return []
        attributed = self._attributed_hypotheses(identifier)
        labels, labels_available = self._knowledge_labels()

        by_feature_class: dict[tuple[str, str], list[_AttributedHypothesis]] = {}
        for item in attributed:
            by_feature_class.setdefault(
                (item.feature_id, item.class_id), []
            ).append(item)

        rows: dict[tuple[str, str], _Accumulator] = {}

        def bucket(technique_id: str, class_id: str) -> _Accumulator:
            key = (technique_id, class_id)
            if key not in rows:
                rows[key] = _Accumulator(
                    technique_id=technique_id,
                    class_id=class_id,
                )
            return rows[key]

        def merge_playbook(row: _Accumulator, candidate: str) -> None:
            if not candidate:
                return
            # One technique id is bound to exactly one Playbook by construction;
            # taking the sorted first non-empty value keeps anomalous duplicates
            # deterministic instead of order-dependent.
            row.playbook_id = (
                candidate
                if not row.playbook_id
                else min(row.playbook_id, candidate)
            )

        # Generation events are the record of what was suggested. Each entry is
        # one class announced for one feature. An entry is bound to the
        # persisted hypothesis for that feature/class, and only that hypothesis
        # supplies the technique id.
        #
        # Three outcomes are possible, and each is counted exactly once:
        # * every matching hypothesis carries the same non-empty technique id
        #   -> attribute the entry to it;
        # * no matching hypothesis at all -> count one suggestion under "" (the
        #   announcement cannot be attributed, and no id is invented);
        # * several conflicting ids, or a mix of attributed and unattributed
        #   hypotheses -> the *entry* is indistinguishable, so it is left for
        #   the defensive pass (deliberately NOT added to ``announced_keys``).
        #   That pass counts each persisted hypothesis on its own row, so the
        #   class total equals the number of persisted suggestions rather than
        #   gaining a phantom ambiguous row as well, and neither id is chosen
        #   arbitrarily.
        announced_keys: set[tuple[str, str]] = set()
        for feature_id, class_id in self._event_suggestions(identifier):
            matches = by_feature_class.get((feature_id, class_id), [])
            if not matches:
                bucket("", class_id).suggested += 1
                continue
            technique_ids = {item.technique_id for item in matches}
            if len(technique_ids) != 1:
                continue
            technique_id = next(iter(technique_ids))
            row = bucket(technique_id, class_id)
            for item in matches:
                merge_playbook(row, item.playbook_id)
            row.suggested += 1
            # An empty-id hypothesis is attributed to "" but still counts as
            # announced, so the defensive pass does not double-count it.
            announced_keys.add((feature_id, class_id))

        # Defensive: a persisted technique hypothesis whose feature/class the
        # events did not attribute is still a suggestion in fact. This pass is
        # also the path that resolves an ambiguous announcement, so it must keep
        # running even when events exist.
        for item in attributed:
            if (item.feature_id, item.class_id) in announced_keys:
                continue
            row = bucket(item.technique_id, item.class_id)
            merge_playbook(row, item.playbook_id)
            row.suggested += 1

        # Persisted outcomes are always counted against the hypothesis's real
        # row, even when the event announcement itself was unattributable.
        for item in attributed:
            row = bucket(item.technique_id, item.class_id)
            merge_playbook(row, item.playbook_id)
            if item.planned:
                row.planned += 1
            if item.attempt_results:
                row.executed += 1
            if item.lifecycle == _NEEDS_CONTEXT:
                row.needs_context += 1
            if item.conclusion == _CONFIRMED:
                # A recorded conclusion outranks per-attempt tallies: counting
                # both would double-count the same tested evidence.
                row.supported += 1
                continue
            if item.conclusion == _DISPROVEN:
                row.not_supported += 1
                continue
            for result in item.attempt_results:
                target = _ATTEMPT_BUCKETS.get(result)
                if target is not None:
                    setattr(row, target, getattr(row, target) + 1)

        outcomes: list[TechniqueOutcome] = []
        for row in sorted(
            rows.values(),
            key=lambda item: (item.class_id, item.technique_id, item.playbook_id),
        ):
            if row.technique_id:
                default = (
                    # When a knowledge service *is* available but does not know
                    # this id, an explicit fallback must not be presented as a
                    # current governance label; the technique is not approved.
                    ("NOT_APPROVED", _UNKNOWN)
                    if labels_available
                    else (self._default_approval, self._default_source_review)
                )
                approval, review = labels.get(row.technique_id, default)
            else:
                # An unattributed row has no technique to approve or review;
                # reporting a caller-supplied fallback label here would imply
                # provenance the store does not have.
                approval, review = _UNKNOWN, _UNKNOWN
            outcomes.append(
                TechniqueOutcome(
                    technique_id=row.technique_id,
                    playbook_id=row.playbook_id,
                    class_id=row.class_id,
                    suggested=row.suggested,
                    planned=row.planned,
                    executed=row.executed,
                    supported=row.supported,
                    not_supported=row.not_supported,
                    inconclusive=row.inconclusive,
                    blocked=row.blocked,
                    needs_context=row.needs_context,
                    approval_state=approval,
                    source_review=review,
                )
            )
        return outcomes

    # -- usefulness -----------------------------------------------------------

    @staticmethod
    def _usefulness_record(outcome: TechniqueOutcome) -> dict:
        """One deterministic usefulness row with its explicit scoring reason.

        Score: ``supported * 2 - not_supported * 1 - inconclusive * 0.5``,
        rounded to 4 decimals. ``executions`` counts comparable outcomes
        (supported + not_supported + inconclusive). A blocked attempt, an
        invalid test, or an execution error is not a comparable outcome, so a
        technique with no comparable result stays unproven and cannot receive a
        positive score.

        Status is the honest reading of those counts, never a verdict on the
        technique's methodology:

        * ``unproven`` — nothing comparable executed; score clamped to <= 0;
        * ``promising`` — score > 0, i.e. supported results dominate;
        * ``neutral`` — score exactly 0 with executions;
        * ``unfavourable`` — negative score that includes a not-supported result;
        * ``undetermined`` — negative score from inconclusive results alone, so
          the technique was exercised but neither supported nor refuted.
        """
        executions = (
            outcome.supported + outcome.not_supported + outcome.inconclusive
        )
        score = round(
            (outcome.supported * 2)
            - (outcome.not_supported * 1)
            - (outcome.inconclusive * 0.5),
            4,
        )
        # The score is a prioritisation hint, not evidence. Even a non-negative
        # count cannot make an unexecuted technique "promising", so the formula
        # is additionally clamped to a non-positive value when nothing
        # comparable was executed.
        if executions == 0:
            score = min(score, 0.0)
        counts = (
            f"supported={outcome.supported}, "
            f"not_supported={outcome.not_supported}, "
            f"inconclusive={outcome.inconclusive}, "
            f"blocked={outcome.blocked}; "
            f"suggested={outcome.suggested}, planned={outcome.planned}, "
            f"executed={outcome.executed}, needs_context={outcome.needs_context}"
        )
        if executions == 0:
            status = "unproven"
            reason = (
                f"Unproven: {counts}. No comparable execution outcome exists, "
                "so usefulness is unproven and no positive priority weight is "
                f"justified (score = supported*2 - not_supported*1 - "
                f"inconclusive*0.5 = {score}, clamped to <= 0 while unproven)."
            )
        else:
            formula = (
                "score = supported*2 - not_supported*1 - inconclusive*0.5 = "
                f"{score}"
            )
            if score > 0:
                status = "promising"
                reason = (
                    f"Promising: {counts}. {formula}. Positive weight reflects "
                    "supported execution, not approval or authority."
                )
            elif score == 0:
                status = "neutral"
                reason = f"Neutral: {counts}. {formula}."
            elif outcome.not_supported > 0:
                status = "unfavourable"
                reason = (
                    f"Unfavourable: {counts}. {formula}. The technique produced "
                    "a not-supported result, so it is deprioritised."
                )
            else:
                # Inconclusive-only. The technique was exercised but neither
                # supported nor refuted the claim; calling that "unhelpful"
                # would overstate a result the run never produced.
                status = "undetermined"
                reason = (
                    f"Undetermined: {counts}. {formula}. Only inconclusive "
                    "results exist, so the technique is neither supported nor "
                    "refuted; the small penalty reflects the cost of an "
                    "unresolved execution, not evidence against the technique."
                )
        return {
            "technique_id": outcome.technique_id,
            "playbook_id": outcome.playbook_id,
            "class_id": outcome.class_id,
            "suggested": outcome.suggested,
            "planned": outcome.planned,
            "executed": outcome.executed,
            "executions": executions,
            "supported": outcome.supported,
            "not_supported": outcome.not_supported,
            "inconclusive": outcome.inconclusive,
            "blocked": outcome.blocked,
            "needs_context": outcome.needs_context,
            "score": score,
            "status": status,
            "approval_state": outcome.approval_state,
            "source_review": outcome.source_review,
            "reason": reason,
        }

    def usefulness(self, engagement_id: str) -> list[dict]:
        """Rows sorted by ``(-score, technique_id, class_id, playbook_id)``."""
        records = [
            self._usefulness_record(outcome)
            for outcome in self.outcomes(engagement_id)
        ]
        records.sort(
            key=lambda item: (
                -item["score"],
                item["technique_id"],
                item["class_id"],
                item["playbook_id"],
            )
        )
        return records

    # -- summary --------------------------------------------------------------

    def summary(self, engagement_id: str) -> dict:
        """Aggregate projection with the standing no-authority note.

        ``techniques_observed`` counts distinct non-empty technique ids; rows
        with the honest ``""`` attribution are counted in the outcome and
        usefulness projections but are not misreported as a technique.
        ``executions`` sums comparable outcomes (supported + not_supported +
        inconclusive) across all rows; blocked attempts are excluded because
        they never produced a comparable security result. ``unproven`` counts
        *techniques* with no comparable execution outcome across all of their
        class rows, so a technique that has executed one class is not labelled
        unproven because another class has not.
        """
        identifier = _text(engagement_id)
        outcomes = self.outcomes(identifier) if identifier else []
        records = [self._usefulness_record(outcome) for outcome in outcomes]
        seen: set[str] = set()
        proven: set[str] = set()
        for item in records:
            if not item["technique_id"]:
                continue
            seen.add(item["technique_id"])
            if item["executions"] > 0:
                proven.add(item["technique_id"])
        return {
            "engagement_id": identifier,
            "techniques_observed": len(seen),
            "executions": sum(item["executions"] for item in records),
            "supported": sum(outcome.supported for outcome in outcomes),
            "not_supported": sum(outcome.not_supported for outcome in outcomes),
            "inconclusive": sum(outcome.inconclusive for outcome in outcomes),
            "unproven": len(seen - proven),
            "note": _FEEDBACK_NOTE,
        }


__all__ = [
    "TechniqueFeedbackService",
    "TechniqueOutcome",
]
