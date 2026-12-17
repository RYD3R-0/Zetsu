"""Documentation links must resolve.

Eighty-six documents accumulated across the build, and an index is only useful if its
links work. A broken link in a documentation index is invisible to every other test in
this suite: nothing imports a Markdown file, so nothing notices when a document is
renamed or removed.

These tests are deliberately cheap. They do not judge prose, they check the one property
a machine can: that a link in the index points at a file that exists.
"""
from __future__ import annotations

import re
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_DOCS = _ROOT / "docs"

# `[text](target)` or `[text](target#anchor)`. Images and external URLs are excluded:
# the first is not shipped, the second is not ours to verify offline.
# The whole target, including any `../` prefix. The first version of this pattern
# captured the prefix into a separate group and kept only group(2), so a link written
# `[x](../security/y.md)` resolved as `security/y.md` -- a path that does not exist.
# The checker then reported a correct document as broken, which is the failure mode a
# checker must not have.
_LINK = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(#[^)]*)?\)")


def _links(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    found: list[str] = []
    for match in _LINK.finditer(text):
        target = match.group(1)
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        found.append(target)
    return found


class IndexLinkTests(unittest.TestCase):
    def test_the_docs_index_exists(self) -> None:
        self.assertTrue(
            (_DOCS / "README.md").is_file(),
            "docs/README.md is the navigation for 86 documents",
        )

    def test_every_link_in_the_docs_index_resolves(self) -> None:
        index = _DOCS / "README.md"
        self.assertTrue(index.is_file())
        missing = []
        for target in _links(index):
            if not (_DOCS / target).exists():
                missing.append(target)
        self.assertEqual(missing, [], f"broken documentation links: {missing}")

    def test_every_link_in_the_readme_resolves(self) -> None:
        readme = _ROOT / "README.md"
        self.assertTrue(readme.is_file())
        missing = []
        for target in _links(readme):
            if not (_ROOT / target).exists():
                missing.append(target)
        self.assertEqual(missing, [], f"broken links in README: {missing}")

    def test_every_document_link_resolves(self) -> None:
        """Not only the indexes: a broken link in any document is the same defect."""
        broken: dict[str, list[str]] = {}
        documents = list((_ROOT / "docs").rglob("*.md")) + [_ROOT / "README.md"]
        for document in documents:
            missing = [
                target
                for target in _links(document)
                if not (document.parent / target).resolve().exists()
            ]
            if missing:
                broken[str(document.relative_to(_ROOT))] = missing
        self.assertEqual(broken, {}, f"broken documentation links: {broken}")

    def test_consolidated_v1_architecture_is_complete_and_linked(self) -> None:
        path = _DOCS / "ZETSU_v1.0_ARCHITECTURE.md"
        self.assertTrue(path.is_file(), "Zetsu v1.0 consolidated architecture missing")
        text = path.read_text(encoding="utf-8")
        for marker in (
            "# Zetsu v1.0 — Consolidated Architecture",
            "Part I — Implemented Zetsu v1.0 Architecture",
            "Part II — Original v0.7 Architecture Specification",
            "Part III — v0.8 Architecture Addendum",
            "Part IV — Technology Decisions and Implementation ADRs",
            "Part V — Researcher Decisions and Live-Capability Safety Review",
            "Part VI — Reference Ledgers and Analyses",
            "ADR-001",
            "ADR-014",
            "DDR-07",
            "Live Capability Design and Safety Review",
            "Phase 10 component inventory",
        ):
            self.assertIn(marker, text)
        readme = (_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("docs/ZETSU_v1.0_ARCHITECTURE.md", readme)
        self.assertIn("Zetsu v1.0", readme)
        pointer = (_DOCS / "ARCHITECTURE.md").read_text(encoding="utf-8")
        self.assertIn("ZETSU_v1.0_ARCHITECTURE.md", pointer)

    def test_the_readme_does_not_overstate_coverage(self) -> None:
        """The status section must agree with the registry, not with optimism."""
        import json

        registry = _ROOT / "docs/architecture/architecture-requirement-registry.json"
        if not registry.is_file():
            self.skipTest("registry has not been generated")
        data = json.loads(registry.read_text(encoding="utf-8"))
        counts = data["counts"]["implementation_completeness"]
        readme = (_ROOT / "README.md").read_text(encoding="utf-8")

        # The README quotes the implementation counts; a regenerated registry must not
        # leave the prose stale.
        self.assertIn(str(counts["COMPLETE"]), readme)
        self.assertIn(str(counts["PARTIAL"]), readme)
        self.assertIn(str(counts["MISSING"]), readme)

    def test_the_readme_states_the_verifier_gap(self) -> None:
        """The largest remaining gap must be visible in the README, not buried."""
        from research_core.class_readiness import ClassReadinessRegistry

        statuses = ClassReadinessRegistry().all_statuses()
        mock = [
            item
            for item in statuses
            if item.get("runtime") == "MOCK" and item.get("runtime_supported")
        ]
        if not mock:
            # Nothing is mock-backed any more, so there is no count to state. The
            # README must not claim otherwise -- that is the assertion that still
            # applies, and it is checked directly.
            readme = (_ROOT / "README.md").read_text(encoding="utf-8")
            self.assertNotIn("32 of 53", readme)
            self.assertNotIn("Mock-backed | 32", readme)
            self.skipTest("no mock-backed classes remain")
        readme = (_ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn(
            str(len(mock)),
            readme,
            f"the README does not mention the {len(mock)} mock-backed classes",
        )
