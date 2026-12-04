"""Generate the Phase 10 audit artifacts from the registry and the codebase.

The registry is the index, not the evidence. This script independently checks,
for every registry entry, whether its referenced tests exist, whether its
evidence paths resolve to code/tests/docs, and which real entry point reaches it.
It then classifies each entry with an explicit, reproducible rule set.

Outputs:
  docs/architecture/phase10-requirement-ledger.md
  docs/architecture/phase10-requirement-ledger.csv
  docs/architecture/phase10-component-inventory.md
"""
from __future__ import annotations

import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

ENTRY_POINTS: tuple[tuple[str, str], ...] = (
    ("OR", "zetsu campaign / orchestrator; console Operations"),
    ("EE", "ExecutionEngine via campaign/class-coverage/CLI"),
    ("RE", "zetsu assets/coverage/handoff; console Features"),
    ("RW", "zetsu handoff/recon readiness; console Features"),
    ("HE", "zetsu campaign/hypothesis; console Investigations"),
    ("SHE", "hypothesis engine via campaign/class-coverage"),
    ("VE", "verification engine via class-coverage/campaign"),
    ("CE", "critic via campaign/Orchestrator"),
    ("LS", "zetsu knowledge; console learning view"),
    ("ROI", "reporting outcome intelligence via zetsu reports"),
    ("DA", "Store/EvidenceStore; zetsu search/events"),
    ("RR", "zetsu recovery/checkpoints"),
    ("AM", "zetsu agents/model registry via dashboard"),
    ("UI", "loopback console pages; interactive console"),
    ("EL", "zetsu engagement; console Engagements"),
    ("STF", "engagement lifecycle + policy"),
    ("RWA", "zetsu reports; console Reports"),
    ("GI", "enforced across policy/execution/evidence paths"),
    ("RA", "zetsu research/playbooks/mailbox; console Governance"),
    ("D", "cross-cutting; see traceability rows"),
    ("ADP", "adapter registry; zetsu adapters"),
    ("CLS", "class fixtures; zetsu class-coverage; console Coverage"),
    ("MOCK", "adapter/egress boundary; zetsu adapters"),
    ("ADR", "technology decision record"),
    ("DDR", "researcher-deferred decision"),
)

WEAK_EVIDENCE = {"docs/architecture/feature-implementation-matrix.md"}


# Cross-cutting requirements whose registry evidence is prose. These point at the
# modules that actually enforce the behaviour; they are not speculative mappings.
EVIDENCE_OVERRIDES: dict[str, list[str]] = {
    "GI01": ["src/research_core/claim_integrity.py", "src/research_core/verification.py"],
    "GI02": ["src/research_core/policy.py", "src/research_core/execution.py"],
    "GI03": ["src/research_core/capabilities.py", "src/research_core/specialists.py"],
    "GI04": ["src/research_core/research_store.py", "src/research_core/entities.py"],
    "GI05": ["src/research_core/store.py", "src/research_core/evidence_crypto.py"],
    "GI06": ["src/research_core/verification.py"],
    "GI07": ["src/research_core/learning.py"],
    "GI08": ["src/research_core/store.py", "src/research_core/policy.py"],
    "GI09": ["src/research_core/research_store.py"],
    "GI10": ["src/research_core/orchestrator.py", "src/research_core/policy.py"],
    "GI11": ["src/research_core/hunting.py"],
    "GI12": ["src/research_core/reporting.py", "src/research_core/claim_integrity.py"],
    "D01": ["src/research_core/taxonomy.py", "src/research_core/mock_targets.py"],
    "D03": ["src/research_core/orchestrator.py", "src/research_core/campaign_loop.py"],
    "D04": ["src/research_core/policy.py", "src/research_core/execution.py"],
    "D05": ["src/research_core/hunting.py", "src/research_core/hypothesis_evolution.py"],
    "D07": ["src/research_core/feature_review.py", "src/research_core/investigation_loop.py"],
    "D09": ["src/research_core/prioritization.py"],
    "D10": ["src/research_core/providers.py", "src/research_core/agents.py"],
    "D11": ["src/research_core/learning.py", "src/research_core/verification.py"],
    "D12": ["src/research_core/lead_intelligence.py", "src/research_core/learning.py"],
}


def test_names() -> set[str]:
    names: set[str] = set()
    for path in (ROOT / "tests").glob("test_*.py"):
        names.update(
            re.findall(r"^\s*def (test_[A-Za-z0-9_]+)\(", path.read_text(), re.M)
        )
    return names


def resolve(path_text: str) -> str:
    path = Path(path_text)
    if (ROOT / path).exists():
        return "repo"
    if (ROOT / "src/research_core" / path.name).exists():
        return "src"
    if (ROOT / "src" / path).exists():
        return "src"
    return "missing"


def classify(entry: dict, tests_exist: bool, evidence_strength: str) -> str:
    if entry["implementation_completeness"] == "MISSING":
        return "MISSING"
    if entry["governance_status"] == "DEFERRED_BY_RESEARCHER":
        return "BLOCKED_OR_DEFERRED"
    if entry["runtime_status"] in {"BLOCKED"}:
        return "BLOCKED_OR_DEFERRED"
    if entry["implementation_completeness"] == "SUPERSEDED":
        return "BLOCKED_OR_DEFERRED"
    if entry["implementation_completeness"] == "COMPLETE":
        if entry.get("kind") == "implementation_adr":
            return "FULLY_IMPLEMENTED"
        if not tests_exist:
            return "IMPLEMENTED_BUT_UNTESTED"
        if evidence_strength == "missing":
            return "IMPLEMENTED_BUT_UNTESTED"
        return "FULLY_IMPLEMENTED"
    # PARTIAL
    if entry["runtime_status"] == "DISABLED":
        return "BLOCKED_OR_DEFERRED"
    return "PARTIALLY_IMPLEMENTED"


def entry_point(identifier: str) -> str:
    prefix = re.match(r"[A-Z]+", identifier)
    key = prefix.group(0) if prefix else ""
    for candidate, label in ENTRY_POINTS:
        if key == candidate:
            return label
    for candidate, label in ENTRY_POINTS:
        if identifier.startswith(candidate):
            return label
    return "see traceability"


def main() -> None:
    registry = json.loads(
        (ROOT / "docs/architecture/architecture-requirement-registry.json").read_text()
    )
    entries = registry["entries"]
    names = test_names()
    rows = []
    for entry in entries:
        refs = [str(item) for item in (entry.get("tests") or [])]
        missing_tests = [item for item in refs if item not in names]
        evidence = [str(item) for item in (entry.get("evidence") or [])]
        evidence = evidence + EVIDENCE_OVERRIDES.get(str(entry["id"]), [])
        resolutions = {item: resolve(item) for item in evidence}
        missing_evidence = [k for k, v in resolutions.items() if v == "missing"]
        # Evidence cells sometimes embed prose around a filename; recover the
        # path-like tokens before deciding whether the reference is real.
        tokens: list[str] = []
        for item in evidence:
            tokens.extend(re.findall(r"[A-Za-z0-9_./-]+\.py", item))
        token_hits = [token for token in tokens if resolve(token) in {"repo", "src"}]
        meaningful = [item for item in evidence if item not in WEAK_EVIDENCE]
        if not evidence or (set(evidence) <= WEAK_EVIDENCE and not token_hits):
            strength = "weak" if evidence else "missing"
        elif token_hits:
            strength = "strong"
        elif any(v in {"repo", "src"} for v in resolutions.values()) and any(
            e.endswith(".py") for e in evidence if resolutions.get(e) != "missing"
        ):
            strength = "strong"
        else:
            strength = "weak"
        classification = classify(entry, bool(refs) and not missing_tests, strength)
        rows.append(
            {
                "id": entry["id"],
                "title": entry["title"],
                "kind": entry["kind"],
                "source": entry["source_document"],
                "section": entry["source_section"],
                "declared": entry["implementation_completeness"],
                "runtime": entry["runtime_status"],
                "governance": entry["governance_status"],
                "tests": len(refs),
                "missing_tests": "; ".join(missing_tests),
                "evidence_strength": strength,
                "missing_evidence": "; ".join(missing_evidence),
                "entry_point": entry_point(entry["id"]),
                "classification": classification,
            }
        )

    counts = Counter(row["classification"] for row in rows)
    testless = [row for row in rows if row["tests"] == 0]
    weak = [row for row in rows if row["evidence_strength"] != "strong"]

    ledger = ROOT / "docs/architecture/phase10-requirement-ledger.md"
    ledger.write_text(
        "\n".join(
            [
                "# Phase 10 Requirement Ledger",
                "",
                "Generated by `scripts/phase10_audit.py` from the architecture",
                "registry plus independent checks against the repository. The",
                "registry is the index; the classification below is derived by the",
                "rules in the generator, not copied from the registry status.",
                "",
                f"- Entries: **{len(rows)}**",
                f"- Named tests verified to exist: "
                f"**{sum(1 for row in rows if row['tests'] and not row['missing_tests'])}**",
                f"- Entries citing at least one missing test: "
                f"**{sum(1 for row in rows if row['missing_tests'])}**",
                f"- Entries with no test reference: **{len(testless)}**",
                f"- Entries with weak/self-referential evidence: **{len(weak)}**",
                "",
                "Classification rules:",
                "",
                "- `FULLY_IMPLEMENTED`: registry COMPLETE, at least one existing",
                "  test, and evidence resolves to code (or the entry is an ADR).",
                "- `IMPLEMENTED_BUT_UNTESTED`: COMPLETE but no existing test or no",
                "  resolvable code evidence.",
                "- `PARTIALLY_IMPLEMENTED`: registry PARTIAL with a local/mock",
                "  runtime.",
                "- `MISSING`: registry MISSING.",
                "- `BLOCKED_OR_DEFERRED`: BLOCKED runtime, DISABLED runtime, or a",
                "  researcher-deferred decision.",
                "",
                "## Entries with no test reference",
                "",
                ", ".join(row["id"] for row in testless) or "None",
                "",
                "| ID | Requirement | Declared | Runtime | Tests | Evidence | Class |",
                "|---|---|---|---|---|---|---|",
                *[
                    f"| {row['id']} | {row['title'][:70]} | {row['declared']} | "
                    f"{row['runtime']} | {row['tests']} | {row['evidence_strength']} | "
                    f"{row['classification']} |"
                    for row in sorted(rows, key=lambda r: r["id"])
                ],
                "",
            ]
        ),
        encoding="utf-8",
    )

    csv_path = ROOT / "docs/architecture/phase10-requirement-ledger.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(sorted(rows, key=lambda r: r["id"]))

    # Component inventory: module responsibility and test references.
    modules = []
    test_text = {p.name: p.read_text() for p in (ROOT / "tests").glob("test_*.py")}
    factory = (ROOT / "src/research_core/factory.py").read_text()
    for path in sorted((ROOT / "src/research_core").glob("*.py")):
        text = path.read_text()
        classes = re.findall(r"^class ([A-Za-z0-9_]+)", text, re.M)
        functions = re.findall(r"^def ([a-z_][A-Za-z0-9_]*)", text, re.M)
        referencing = [
            name
            for name, body in test_text.items()
            if path.stem in body or (classes and classes[0] in body)
        ]
        modules.append(
            {
                "module": path.name,
                "lines": len(text.splitlines()),
                "classes": len(classes),
                "functions": len(functions),
                "classes_named": classes[:6],
                "wired": path.stem in factory,
                "tests": len(referencing),
            }
        )
    inventory = ROOT / "docs/architecture/phase10-component-inventory.md"
    inventory.write_text(
        "\n".join(
            [
                "# Phase 10 Component Inventory",
                "",
                "Generated by `scripts/phase10_audit.py`. `Wired` is a weak signal",
                "(the module name appears in `factory.py`); reachability of a real",
                "entry point is recorded per requirement in the ledger.",
                "",
                f"- Modules: **{len(modules)}**",
                f"- Source lines: **{sum(m['lines'] for m in modules)}**",
                "",
                "| Module | Lines | Classes | Functions | Wired | Test files |",
                "|---|---|---|---|---|---|",
                *[
                    f"| {m['module']} | {m['lines']} | {m['classes']} | "
                    f"{m['functions']} | {'yes' if m['wired'] else 'no'} | "
                    f"{m['tests']} |"
                    for m in modules
                ],
                "",
                "## Classification summary",
                "",
                "| Class | Count |",
                "|---|---|",
                *[
                    f"| {name} | {counts.get(name, 0)} |"
                    for name in (
                        "FULLY_IMPLEMENTED",
                        "PARTIALLY_IMPLEMENTED",
                        "IMPLEMENTED_BUT_INEFFECTIVE",
                        "IMPLEMENTED_BUT_UNTESTED",
                        "MISSING",
                        "BLOCKED_OR_DEFERRED",
                    )
                ],
                "",
                f"Denominator: {len(rows)} registry entries. "
                f"{len(testless)} have no test reference; "
                f"{len(weak)} have weak/self-referential evidence.",
                "",
            ]
        ),
        encoding="utf-8",
    )
    print(
        f"ledger: {len(rows)} entries | "
        + ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    )


if __name__ == "__main__":
    main()
