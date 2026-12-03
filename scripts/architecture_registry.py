#!/usr/bin/env python3
"""Generate and validate the canonical architecture requirement registry."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from research_core.architecture_registry import (  # noqa: E402
    REGISTRY_FILE,
    build_registry,
    validate_registry,
    write_registry,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate the committed registry without rewriting it.",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="Rebuild and write the committed registry.",
    )
    args = parser.parse_args()
    if args.check:
        path = ROOT / REGISTRY_FILE
        if not path.exists():
            print(f"Registry is missing: {REGISTRY_FILE}")
            return 1
        registry = json.loads(path.read_text(encoding="utf-8"))
        expected = build_registry(ROOT)
        if registry.get("entries") != expected.get("entries"):
            print("Committed registry is stale; run --write.")
            return 1
        issues = validate_registry(registry, ROOT)
        if issues:
            print("Registry validation failed:")
            for issue in issues:
                print(f"- {issue}")
            return 1
        counts = registry.get("counts", {})
        print(
            "Registry OK: "
            f"{len(registry.get('entries', []))} entries; "
            f"implementation={counts.get('implementation_completeness')}; "
            f"runtime={counts.get('runtime_status')}; "
            f"governance={counts.get('governance_status')}"
        )
        return 0
    if args.write:
        target = write_registry(ROOT)
        print(f"Wrote {target.relative_to(ROOT)}")
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
