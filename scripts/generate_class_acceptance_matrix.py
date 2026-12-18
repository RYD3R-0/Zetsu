#!/usr/bin/env python3
"""Generate the machine-readable class-by-class operational acceptance matrix."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from research_core.vulnerability_coverage import (
    OPERATIONAL_STATES,
    build_universe,
)

ROOT = Path(__file__).resolve().parents[1]

_BENCHMARK_BY_CLASS = {
    "INJ-03": "browser_dom_xss",
    "AUTH-05": "auth05_session_lifecycle",
    "SRF-02": "xxe_oast_body",
    "SRF-01": "ssrf_oast_read_only",
    "BL-01": "business_logic_and_race",
    "BL-02": "business_logic_and_race",
    "BL-03": "business_logic_and_race",
    "BL-04": "business_logic_and_race",
    "BL-05": "business_logic_and_race",
    "BL-06": "business_logic_and_race",
}


def _acceptance_status(entry: dict[str, object]) -> str:
    state = str(entry["support_state"])
    if state in OPERATIONAL_STATES:
        return "ACCEPTED_WITH_RESTRICTIONS"
    if state == "PARTIAL":
        return "NOT_ACCEPTED_PARTIAL"
    if state == "DISCOVERY_ONLY":
        return "NOT_ACCEPTED_DISCOVERY_ONLY"
    if state == "UNREPRESENTABLE":
        return "NOT_ACCEPTED_UNREPRESENTABLE"
    return f"NOT_ACCEPTED_{state}"


def build_acceptance_matrix() -> dict[str, object]:
    universe = build_universe()
    live_benchmark = {
        "business_logic_and_race",
        "ssrf_oast_read_only",
    }
    canonical = []
    for entry in universe["entries"]:
        if not entry["canonical"]:
            continue
        class_id = str(entry["canonical_class_id"])
        operational = entry["support_state"] in OPERATIONAL_STATES
        if class_id in _BENCHMARK_BY_CLASS:
            benchmark = _BENCHMARK_BY_CLASS[class_id]
        elif operational:
            benchmark = "live_readonly_precision_matrix"
        else:
            benchmark = ""
        stages = entry["stages"]
        canonical.append(
            {
                "class_id": class_id,
                "family": entry["family"],
                "name": entry["name"],
                "support_state": entry["support_state"],
                "acceptance_status": _acceptance_status(entry),
                "attack_surfaces": entry.get("attack_surfaces", []),
                "root_causes": entry.get("root_causes", []),
                "discovery": stages["discovery"],
                "investigation": stages["investigation"],
                "governed_execution": stages["governed_test_execution"],
                "evidence_integration": stages["evidence_collection"],
                "verification": stages["independent_verification"],
                "reporting_learning": stages["reportability"],
                "positive_controls": entry.get("positive_controls", ""),
                "negative_controls": entry.get("negative_controls", ""),
                "false_positive_risks": entry.get("false_positive_risks", ""),
                "safety_classification": entry.get("safety_classification", ""),
                "required_prerequisites": entry.get("required_context", ""),
                "implementation_paths": entry.get("implementation_paths", []),
                "test_evidence": entry.get("test_evidence", []),
                "practical_benchmark_scenario": benchmark,
                "known_limitations_or_gap": entry["gap"],
                "acceptance_criteria": entry["acceptance_criteria"],
                "runtime_readiness": entry["runtime_readiness"],
            }
        )
    candidates = []
    for entry in universe["entries"]:
        if entry["canonical"]:
            continue
        candidates.append(
            {
                "universe_id": entry["universe_id"],
                "name": entry["name"],
                "mapped_canonical_ids": entry.get("mapped_canonical_ids", []),
                "governance_status": entry.get("governance_status"),
                "disposition": entry.get("disposition"),
                "support_state": entry["support_state"],
                "acceptance_status": "CANDIDATE_DISPOSITION_RECORDED",
                "known_gap": entry["gap"],
                "acceptance_criteria": entry["acceptance_criteria"],
            }
        )
    accepted = [item for item in canonical if item["acceptance_status"].startswith("ACCEPTED")]
    not_accepted = [item for item in canonical if not item["acceptance_status"].startswith("ACCEPTED")]
    return {
        "schema_version": "1.0",
        "taxonomy_version": universe["taxonomy_version"],
        "source_coverage_schema": universe["schema_version"],
        "denominator": universe["denominator"],
        "canonical_class_count": len(canonical),
        "accepted_with_restrictions_count": len(accepted),
        "not_accepted_canonical_count": len(not_accepted),
        "candidate_count": len(candidates),
        "acceptance_status_counts": _counts(canonical),
        "canonical_classes": canonical,
        "candidates": candidates,
        "benchmark_results": _load_benchmark(),
        "notes": (
            "An entry is ACCEPTED_WITH_RESTRICTIONS only when it is OPERATIONAL_WITH_RESTRICTIONS "
            "or FULLY_OPERATIONAL in the coverage matrix and has traceable runtime/test evidence. "
            "No canonical class is fully unrestricted."
        ),
    }


def _counts(items: list[dict[str, object]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        key = str(item["acceptance_status"])
        counts[key] = counts.get(key, 0) + 1
    return counts


def _load_benchmark() -> dict[str, object]:
    path = ROOT / "reports" / "practical-benchmark-results.json"
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def render(document: dict[str, object]) -> str:
    return json.dumps(document, indent=2, sort_keys=False) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default=str(ROOT / "reports" / "zetsu-class-acceptance-matrix.json"),
    )
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    document = build_acceptance_matrix()
    rendered = render(document)
    target = Path(args.output)
    if args.check:
        if not target.is_file() or target.read_text(encoding="utf-8") != rendered:
            print("class acceptance matrix is missing or stale")
            return 1
        print(
            "class acceptance matrix OK: "
            f"{document['canonical_class_count']} canonical, "
            f"{document['accepted_with_restrictions_count']} accepted-with-restrictions, "
            f"{document['not_accepted_canonical_count']} not accepted, "
            f"{document['candidate_count']} candidates"
        )
        return 0
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(rendered, encoding="utf-8")
    print(f"wrote {target}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
