"""Draft-only report writing from qualified, verified local mock findings."""
from __future__ import annotations

import html
import json

from research_core.store import Store


# Critic outcomes that do not block a report. Anything else -- including a value
# this code has never heard of -- blocks, so the gate fails closed.
_NON_BLOCKING_CRITIC_OUTCOMES = frozenset({"NO_OBJECTION", "MINOR_CONCERN"})


def _safe_target_label(value: object) -> str:
    """A scheme://host[:port] label, never userinfo, path, or query."""
    from urllib.parse import urlsplit

    try:
        parsed = urlsplit(str(value or ""))
    except ValueError:
        return ""
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return ""
    try:
        port = parsed.port
    except ValueError:
        return ""
    default_port = 443 if parsed.scheme == "https" else 80
    if port and port != default_port:
        return f"{parsed.scheme}://{parsed.hostname}:{port}"
    return f"{parsed.scheme}://{parsed.hostname}"


class ReportWriter:
    def __init__(
        self,
        store: Store,
        evidence_store: object | None = None,
        library: object | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.library = library

    def readiness(self, finding_id: str) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        checks: dict[str, bool] = {}
        checks["finding_exists"] = True
        checks["qualified_reportable"] = finding["qualification"] == "REPORTABLE"
        verifications = self.store.list_verifications(finding_id)
        checks["verified"] = bool(
            verifications and verifications[-1]["outcome"] == "VERIFIED"
        )
        critic = self.store.list_critic_reviews(finding_id)
        # Fail closed: a finding that was never reviewed has NOT been cleared by
        # a critic. Treating "no reviews" as "no objection" let the critic half
        # of readiness be satisfied by never running the critic at all — the same
        # defect class as DEF-052, one layer down.
        checks["critic_reviewed"] = bool(critic)
        # Require a KNOWN, explicitly non-blocking outcome. Testing only
        # `!= MATERIAL_OBJECTION` meant an unrecognised outcome -- a typo, a
        # future enum value, or INSUFFICIENT_EVIDENCE -- silently cleared the
        # gate. Only these two outcomes mean "the critic did not object".
        checks["no_material_objection"] = bool(critic) and (
            str(critic[-1]["outcome"]) in _NON_BLOCKING_CRITIC_OUTCOMES
        )
        checks["no_open_objections"] = not self.store.has_open_critic_objections(
            finding_id
        )
        evidence_ok = False
        if verifications:
            evidence_ids = json.loads(str(verifications[-1]["evidence_ids_json"]))
            evidence_ok = bool(evidence_ids) and all(
                (
                    self.store.get_evidence(str(evidence_id)) or {}
                ).get("engagement_id")
                == finding["engagement_id"]
                for evidence_id in evidence_ids
            )
            if evidence_ok and self.evidence_store is not None:
                try:
                    for evidence_id in evidence_ids:
                        self.evidence_store.read_verified(
                            str(evidence_id),
                            accessor="report-readiness",
                            purpose="draft-report-readiness",
                        )
                except (KeyError, ValueError):
                    evidence_ok = False
        checks["evidence_available"] = evidence_ok
        # DDR/D11 panel: four role-separated checks, all required. Each is
        # deterministic and reads stored state only; none triggers a new target
        # operation. A missing panel review is a failure, not a pass -- an
        # unreviewed finding must not reach REPORTABLE by absence.
        # `current_pass` ignores a review whose snapshot digest no longer matches
        # the finding, so editing the finding after a panel run forces a fresh
        # review rather than inheriting the earlier verdict.
        from research_core.review_panel import ReviewPanel

        panel = ReviewPanel(self.store)
        panel_state = panel.current_pass(finding_id)
        for role in ("REPRODUCE", "NOVELTY", "CRITERION", "IMPACT"):
            record = panel_state["reviews"].get(role)
            checks[f"panel_{role.lower()}"] = bool(record) and str(
                record["outcome"]
            ) == "PASS"
        checks["all_passed"] = all(checks.values())
        explanations = {
            "finding_exists": "The finding record exists.",
            "qualified_reportable": (
                "The finding must be qualified REPORTABLE before drafting."
            ),
            "verified": "The latest verification outcome must be VERIFIED.",
            "critic_reviewed": (
                "The finding must have been reviewed by the Critic at least "
                "once; an unreviewed finding has not been cleared."
            ),
            "no_material_objection": (
                "The latest Critic review must not be a material objection."
            ),
            "no_open_objections": (
                "No structured Critic objection may remain open."
            ),
            "panel_reproduce": (
                "The REPRODUCE check must pass: the cited Evidence must be "
                "content-addressed and this engagement's own, so the effect can "
                "be reconstructed without a new target operation."
            ),
            "panel_novelty": (
                "The NOVELTY check must pass: no existing finding duplicates this "
                "one on the same class and endpoint."
            ),
            "panel_criterion": (
                "The CRITERION check must pass: the class's acceptance criteria "
                "must be defined and met. Missing criteria are not met criteria."
            ),
            "panel_impact": (
                "The IMPACT check must pass: the impact must be demonstrated by "
                "the Evidence, not merely asserted."
            ),
            "evidence_available": (
                "Every verification Evidence ID must still resolve and pass "
                "integrity verification."
            ),
        }
        return {
            "finding_id": finding_id,
            "ready": checks["all_passed"],
            "checks": checks,
            "failed_checks": [
                name
                for name, passed in checks.items()
                if not passed and name != "all_passed"
            ],
            "explanations": {
                name: explanations.get(name, name) for name in checks
            },
        }

    def status(self, report_id: str) -> dict[str, object]:
        report = self.store.get_report(report_id)
        if report is None:
            raise KeyError("Report does not exist")
        from research_core.report_profiles import validate_body

        readiness = self.readiness(str(report["finding_id"]))
        validation = validate_body(
            str(report["body_markdown"]), str(report.get("profile", "default"))
        )
        revisions = self.store.list_report_revisions(report_id)
        return {
            "report_id": report_id,
            "engagement_id": report["engagement_id"],
            "finding_id": report["finding_id"],
            "title": report["title"],
            "lifecycle": report["lifecycle"],
            "profile": report.get("profile", "default"),
            "readiness": readiness,
            "profile_validation": validation,
            "revisions": [
                {
                    "version": item["version"],
                    "reason": item["reason"],
                    "created_at": item["created_at"],
                    "byte_length": len(str(item["body_markdown"]).encode("utf-8")),
                }
                for item in revisions
            ],
            "immutable": report["lifecycle"] == "SUBMITTED",
        }

    def compare(
        self,
        report_id: str,
        *,
        from_version: int | None = None,
        to_version: int | None = None,
    ) -> dict[str, object]:
        report = self.store.get_report(report_id)
        if report is None:
            raise KeyError("Report does not exist")
        revisions = self.store.list_report_revisions(report_id)
        bodies = {int(item["version"]): str(item["body_markdown"]) for item in revisions}
        available = sorted(bodies)
        if not available:
            raise ValueError("Report has no revision history")
        left_version = from_version or (
            available[-2] if len(available) >= 2 else available[0]
        )
        right_version = to_version or available[-1]
        if left_version not in bodies or right_version not in bodies:
            raise ValueError("Requested report revision does not exist")
        return {
            "report_id": report_id,
            "from_version": left_version,
            "to_version": right_version,
            **self._compare_bodies(
                bodies[left_version],
                bodies[right_version],
                left_version=left_version,
                right_version=right_version,
            ),
        }

    def preflight(
        self,
        report_id: str,
        *,
        body_markdown: str,
        profile: str | None = None,
    ) -> dict[str, object]:
        """Validate a proposed revision without persisting it."""
        report = self.store.get_report(report_id)
        if report is None:
            raise KeyError("Report does not exist")
        selected_profile = profile or str(report.get("profile", "default"))
        from research_core.report_profiles import validate_body

        validation = validate_body(body_markdown, selected_profile)
        readiness = self.readiness(str(report["finding_id"]))
        revisions = self.store.list_report_revisions(report_id)
        if revisions:
            current_version = int(revisions[-1]["version"])
            comparison = self._compare_bodies(
                str(revisions[-1]["body_markdown"]),
                body_markdown,
                left_version=current_version,
                right_version="proposed",
            )
        else:
            comparison = self._compare_bodies(
                "", body_markdown, left_version="empty", right_version="proposed"
            )
        return {
            "report_id": report_id,
            "profile": selected_profile,
            "valid": bool(readiness["ready"] and validation["complete"]),
            "readiness": readiness,
            "profile_validation": validation,
            "comparison": comparison,
            "persisted": False,
            "note": "Preflight only; no report revision was written.",
        }

    @staticmethod
    def _compare_bodies(
        left: str,
        right: str,
        *,
        left_version: object,
        right_version: object,
    ) -> dict[str, object]:
        left_sections = ReportWriter._sections(left)
        right_sections = ReportWriter._sections(right)
        ordered = list(dict.fromkeys(list(left_sections) + list(right_sections)))
        sections = []
        for heading in ordered:
            before = left_sections.get(heading)
            after = right_sections.get(heading)
            if before == after:
                change = "UNCHANGED"
            elif before is None:
                change = "ADDED"
            elif after is None:
                change = "REMOVED"
            else:
                change = "CHANGED"
            sections.append(
                {
                    "heading": heading,
                    "change": change,
                    "from": before,
                    "to": after,
                    "word_delta": ReportWriter._word_count(after)
                    - ReportWriter._word_count(before),
                    "word_segments": ReportWriter._word_segments(
                        before or "", after or ""
                    ),
                }
            )
        import difflib
        import re

        diff = list(
            difflib.unified_diff(
                left.splitlines(),
                right.splitlines(),
                fromfile=f"version {left_version}",
                tofile=f"version {right_version}",
                lineterm="",
            )
        )
        added_lines = sum(
            1 for line in diff if line.startswith("+") and not line.startswith("+++")
        )
        removed_lines = sum(
            1 for line in diff if line.startswith("-") and not line.startswith("---")
        )
        left_words = re.findall(r"\S+", left)
        right_words = re.findall(r"\S+", right)
        matcher = difflib.SequenceMatcher(a=left_words, b=right_words, autojunk=False)
        added_words = 0
        removed_words = 0
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag in {"insert", "replace"}:
                added_words += j2 - j1
            if tag in {"delete", "replace"}:
                removed_words += i2 - i1
        changed = [item for item in sections if item["change"] != "UNCHANGED"]
        stats = {
            "lines_added": added_lines,
            "lines_removed": removed_lines,
            "words_added": added_words,
            "words_removed": removed_words,
            "sections_added": sum(
                1 for item in sections if item["change"] == "ADDED"
            ),
            "sections_removed": sum(
                1 for item in sections if item["change"] == "REMOVED"
            ),
            "sections_changed": sum(
                1 for item in sections if item["change"] == "CHANGED"
            ),
            "sections_unchanged": sum(
                1 for item in sections if item["change"] == "UNCHANGED"
            ),
            "similarity": round(matcher.ratio(), 4),
        }
        return {
            "sections": sections,
            "diff": diff,
            "stats": stats,
            "changed_sections": [item["heading"] for item in changed],
        }

    @staticmethod
    def _word_segments(before: str, after: str) -> list[dict[str, str]]:
        import difflib
        import re

        left = re.findall(r"\S+|\s+", before)
        right = re.findall(r"\S+|\s+", after)
        matcher = difflib.SequenceMatcher(a=left, b=right, autojunk=False)
        segments: list[dict[str, str]] = []
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag == "equal":
                segments.append({"op": "EQUAL", "text": "".join(left[i1:i2])})
            elif tag == "delete":
                segments.append({"op": "DELETE", "text": "".join(left[i1:i2])})
            elif tag == "insert":
                segments.append({"op": "INSERT", "text": "".join(right[j1:j2])})
            else:
                segments.append({"op": "DELETE", "text": "".join(left[i1:i2])})
                segments.append({"op": "INSERT", "text": "".join(right[j1:j2])})
        return [item for item in segments if item["text"]]

    @staticmethod
    def _word_count(body: str | None) -> int:
        if not body:
            return 0
        return len(body.split())

    @staticmethod
    def _sections(body: str) -> dict[str, str]:
        sections: dict[str, list[str]] = {}
        current = "(preamble)"
        for line in body.splitlines():
            if line.startswith("## "):
                current = line[3:].strip()
            sections.setdefault(current, []).append(line)
        return {heading: "\n".join(lines).strip() for heading, lines in sections.items()}

    def draft(
        self,
        finding_id: str,
        *,
        profile: str = "default",
        live: bool = False,
        target_label: str = "",
        reference_research: bool = False,
    ) -> dict[str, object]:
        target_label = _safe_target_label(target_label)
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        readiness = self.readiness(finding_id)
        if not readiness["ready"]:
            # The review panel is part of readiness, and it is *derived* from
            # stored state rather than from a caller's memory. Running it here
            # when it has not been recorded yet means a finding that satisfies
            # every substantive requirement can be drafted from any entry point,
            # while a finding that fails a panel check still cannot be. The
            # alternative -- requiring every caller to remember to review first --
            # is how the panel becomes a gate that honest paths forget and
            # dishonest ones skip.
            if not any(
                readiness["checks"][f"panel_{role}"]
                for role in ("reproduce", "novelty", "criterion", "impact")
            ):
                from research_core.review_panel import ReviewPanel

                ReviewPanel(self.store).record(finding_id)
                readiness = self.readiness(finding_id)
        if not readiness["ready"]:
            failed = [
                name for name, passed in readiness["checks"].items() if not passed
            ]
            # A live draft is promoted to REPORTABLE only after the report exists,
            # so the qualification check is the one check that may still be false.
            # Every substantive check (verification, critic, panel, evidence) must
            # pass; `all_passed` is false only because qualification is false here.
            tolerated = (
                {"qualified_reportable", "all_passed"} if live else set()
            )
            remaining = [name for name in failed if name not in tolerated]
            if remaining:
                raise PermissionError(
                    "Report readiness checks failed: " + ", ".join(remaining)
                )

        verifications = self.store.list_verifications(finding_id)
        evidence_ids = verifications[-1]["evidence_ids_json"]
        from research_core.report_profiles import validate_body

        body = self._render(
            finding,
            verifications[-1],
            evidence_ids,
            live=live,
            target_label=target_label,
        )
        profile_check = validate_body(body, profile)
        if not profile_check["complete"]:
            raise PermissionError(
                "Report profile is incomplete: "
                + ", ".join(profile_check["missing"])
            )
        reference_metadata: dict[str, object] | None = None
        public_references: list[dict[str, object]] = []
        local_brief: dict[str, object] | None = None
        if self.library is not None:
            local_brief = self.library.brief(
                vulnerability_class=str(finding["vulnerability_class"]),
                query=f"{finding['vulnerability_class']} {finding_id}",
            )
        if reference_research and self.library is not None:
            research = self.library.research_public(
                vulnerability_class=str(finding["vulnerability_class"]),
                query=f"{finding['vulnerability_class']} report structure impact PoC",
                limit=3,
                persist=True,
            )
            public_references = list(research.get("references") or [])
            reference_metadata = {
                key: value
                for key, value in research.items()
                if key != "references"
            }
            reference_metadata["reference_count"] = len(public_references)
        elif reference_research:
            reference_metadata = {
                "status": "UNAVAILABLE",
                "provider": "",
                "reference_count": 0,
                "external_access": True,
                "usable_as_evidence": False,
                "error": "Report Intelligence Library is not configured.",
            }
        local_used = bool(local_brief and local_brief.get("used"))
        if local_used or reference_research:
            lines = ["", "## Reference research", ""]
            if local_used and local_brief is not None:
                lines.extend(
                    [
                        "Local Report Intelligence Library references reviewed for this class:",
                        "",
                    ]
                )
                for reference in local_brief["references"]:
                    safe_title = html.escape(str(reference["title"]))
                    safe_source = html.escape(str(reference["source"]))
                    safe_lessons = html.escape(str(reference["lessons"]))
                    lines.append(
                        f"- **{safe_title}** "
                        f"(score {reference['score']}, source: {safe_source}). "
                        f"{safe_lessons}"
                    )
                lines.append("")
            if reference_research and reference_metadata is not None:
                if reference_metadata.get("status") == "ERROR":
                    lines.append(
                        "Public reference research failed: "
                        + html.escape(str(reference_metadata.get("error") or "unavailable"))
                        + ". No public reference facts were invented."
                    )
                elif public_references:
                    lines.extend(
                        [
                            "Public advisory references for report presentation only "
                            "(not Evidence for this finding; verify applicability before reuse):",
                            "",
                        ]
                    )
                    for reference in public_references:
                        safe_title = html.escape(str(reference.get("title") or ""))
                        safe_source = html.escape(str(reference.get("source") or ""))
                        safe_lessons = html.escape(str(reference.get("lessons") or ""))
                        safe_summary = html.escape(str(reference.get("summary") or ""))
                        lines.append(
                            f"- **{safe_title}** (source: {safe_source}; "
                            f"trust: {html.escape(str(reference.get('trust') or 'UNKNOWN'))}; "
                            f"quality: {html.escape(str(reference.get('quality') or 'UNVERIFIED'))}). "
                            f"{safe_summary} {safe_lessons}"
                        )
                else:
                    lines.append(
                        "No public report references were returned; no reference facts were invented."
                    )
                lines.append("")
            body += "\n".join(lines) + "\n"
        target = target_label.strip()
        if not target:
            target = "authorized target" if live else "mock target"
        report = self.store.create_report(
            str(finding["engagement_id"]),
            finding_id=finding_id,
            title=f"{finding['vulnerability_class']} in {target}",
            body_markdown=body,
            profile=profile,
        )
        if reference_research and reference_metadata is not None:
            return {**report, "reference_research": reference_metadata}
        return report

    def revise(
        self,
        report_id: str,
        *,
        body_markdown: str,
        reason: str,
        profile: str | None = None,
    ) -> dict[str, object]:
        from research_core.report_profiles import validate_body

        if profile is not None and not validate_body(body_markdown, profile)["complete"]:
            raise PermissionError("Report profile is incomplete")
        return self.store.revise_report(
            report_id,
            body_markdown=body_markdown,
            reason=reason,
            profile=profile,
        )

    def revisions(self, report_id: str) -> list[dict[str, object]]:
        return self.store.list_report_revisions(report_id)

    def traceability(self, finding_id: str) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        hypothesis = (
            self.store.get_hypothesis(str(finding["hypothesis_id"]))
            if finding.get("hypothesis_id")
            else None
        )
        attempt = (
            self.store.get_test_attempt(str(finding["test_attempt_id"]))
            if finding.get("test_attempt_id")
            else None
        )
        plan = (
            self.store.get_test_plan(str(attempt["test_plan_id"]))
            if attempt is not None
            else None
        )
        verification = self.store.list_verifications(finding_id)
        evidence_ids = (
            json.loads(str(verification[-1]["evidence_ids_json"]))
            if verification
            else []
        )
        evidence = []
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(str(evidence_id))
            if record is not None:
                evidence.append(
                    {
                        "evidence_id": record["evidence_id"],
                        "sha256": record["sha256"],
                        "evidence_type": record["evidence_type"],
                        "engagement_id": record["engagement_id"],
                    }
                )
        reports = [
            item
            for item in self.store.list_reports(str(finding["engagement_id"]))
            if str(item["finding_id"]) == finding_id
        ]
        return {
            "engagement_id": finding["engagement_id"],
            "finding": finding,
            "hypothesis": hypothesis,
            "test_attempt": attempt,
            "test_plan": plan,
            "verification": verification[-1] if verification else None,
            "evidence": evidence,
            "reports": reports,
            "submission_enabled": False,
        }

    def _render(
        self,
        finding: dict[str, object],
        verification: dict[str, object],
        evidence_ids: str,
        *,
        live: bool = False,
        target_label: str = "",
    ) -> str:
        hypothesis = (
            self.store.get_hypothesis(str(finding["hypothesis_id"]))
            if finding.get("hypothesis_id")
            else None
        )
        from research_core.risk import risk_band_for_finding

        risk_band = risk_band_for_finding(finding, hypothesis)
        triage = self.store.get_finding_triage(str(finding["finding_id"]))
        if triage is not None:
            severity_section = (
                f"- Risk band: {risk_band}\n"
                f"- CVSS {triage['cvss_version']} base score: "
                f"{float(triage['cvss_base_score']):.1f} "
                f"({triage['cvss_severity']})\n"
                f"- CVSS vector: `{triage['cvss_vector']}`\n"
                f"- Assessed by: {triage['assessed_by']}\n"
                + (
                    f"- Rationale: {triage['rationale']}\n"
                    if str(triage.get("rationale") or "").strip()
                    else ""
                )
            )
        else:
            severity_section = (
                f"- Risk band: {risk_band}\n"
                "- CVSS: not assigned (assign a researcher-supplied CVSS 3.1 "
                "base vector before submission)\n"
            )
        claim = str(hypothesis.get("claim") if hypothesis else finding.get("title", ""))
        scope = (
            json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
            if hypothesis
            else {}
        )
        dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
        subclasses = (
            [str(item).upper() for item in dimensions.get("subclass_ids", [])]
            if isinstance(dimensions, dict)
            else []
        )
        auth_bypass = "AUTH-01" in subclasses
        boundary_note = (
            "validate that the anonymous candidate and the baseline returned the "
            "same protected object and that the parent control refused anonymous "
            "access"
            if auth_bypass
            else "validate that the second session is a distinct server-side "
            "account and that the object is owned by the baseline identity"
        )
        session_note = (
            "The baseline session is researcher-supplied."
            if auth_bypass
            else "The sessions are researcher-supplied."
        )
        label = target_label.strip() or "the authorized target"
        summary = (
            f"I observed the security-relevant behavior on the authorized target "
            f"{label} and tied it to the claim and Evidence below."
            if live
            else "I observed the security-relevant behavior in the synthetic fixture and "
            "tied it\nto the claim and Evidence below."
        )
        baseline_context = (
            "the authorized owning account"
            if live
            else "the owning mock account context"
        )
        alternate_context = (
            "the second authorized identity or anonymous control"
            if live
            else "the second authorized mock context"
        )
        comparison = (
            "the recorded live responses"
            if live
            else "the deterministic responses"
        )
        limitation = (
            "This finding is limited to the authorized read-only test described by the "
            f"claim scope. {session_note} {boundary_note}. No state-changing operation "
            "was performed. The report requires researcher review before submission."
            if live
            else "This finding is limited to the deterministic local mock fixture described "
            "by the claim scope. No external target was contacted and no real user data "
            "was accessed. The report must not be submitted as a live finding."
        )
        evidence_label = "live Evidence" if live else "mock Evidence"
        return f"""# {finding['vulnerability_class']}

## Summary

{claim}

{summary}

## Severity

{severity_section}

## Business impact

{finding['impact']}

## Reproduction

1. Review the authorized Test Plan and Test Attempt associated with this finding.
2. Reproduce the baseline operation under {baseline_context}.
3. Reproduce the alternate comparison under {alternate_context}.
4. Compare {comparison} recorded as Evidence.
5. Review the independent Verification and Critic records attached to this finding.

## Proof of concept

Evidence references: {evidence_ids}

Verification rationale: {verification['rationale']}

## Impact and limitations

{limitation}

## Evidence and provenance

All material claims in this draft refer to the persisted {evidence_label} and
verification records listed above. Claim dimensions: {json.dumps(dimensions, sort_keys=True)}
"""
