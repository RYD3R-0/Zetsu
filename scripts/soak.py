#!/usr/bin/env python3
"""Bounded mock soak: repeat the complete local pipeline and report its cost.

This is the release-gate soak from the readiness plan, deliberately *mock-only*:
it runs the same deterministic pipeline as `zetsu full-demo`, in one process, on a
fresh data directory per cycle. It refuses to run if the live transport is
enabled, and it never contacts a target.

What it measures, and what it does not:

* wall time per cycle -- a sudden doubling is a performance regression;
* on-disk state per cycle -- with a deterministic fixture, cycles should be
  comparable; a large deviation is a retention or fixture change;
* live Python allocations after each cycle (``tracemalloc``), which is a real
  growth signal rather than a high-water mark;
* process high-water RSS, reported but not used as a threshold because it cannot
  decrease and a single cycle already sets the peak.

Growth thresholds are evaluated only with at least two cycles. The default is
three cycles (~2-3 minutes). An operator running the one-hour soak from the
readiness plan sets ``--cycles 60``; the script does not pretend to enforce an
hour by itself.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import resource
import shutil
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from research_core import live_transport  # noqa: E402
from research_core.cli import _run_full_demo  # noqa: E402

# A cycle may legitimately write somewhat more than the first (SQLite pages,
# evidence files), but not three times more. Live allocations have wider headroom
# because the first cycle already seeds every registry.
_MAX_DB_GROWTH = 3.0
_MAX_ALLOCATION_GROWTH = 2.0


def _require_mock_only() -> None:
    """Refuse to run while the live transport is enabled.

    The soak is a release smoke; running it with live egress enabled would mean
    running the real pipeline under the guise of a mock test. The flag is read
    before any cycle, not reported afterwards.
    """
    enabled = getattr(live_transport, "LIVE_TRANSPORT_ENABLED", True)
    if enabled is not False:
        raise RuntimeError(
            "live transport must be disabled before the mock soak can run"
        )


def _directory_bytes(path: Path) -> int:
    return sum(
        item.stat().st_size for item in path.rglob("*") if item.is_file()
    )


def _max_rss_kb() -> int:
    # ru_maxrss is kilobytes on Linux and bytes on macOS; the CI target is Linux.
    # It is reported only, never compared, because a high-water mark cannot fall.
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)


def _parse_summary(output: str) -> dict[str, object]:
    """The JSON document printed by the demo, tolerating a banner before it."""
    start = output.find("{")
    if start < 0:
        raise ValueError("the demo printed no JSON summary")
    summary, _end = json.JSONDecoder().raw_decode(output[start:])
    if not isinstance(summary, dict):
        raise ValueError("the demo summary is not a JSON object")
    return summary


def _findings(summary: dict[str, object]) -> int:
    orchestration = summary.get("orchestration")
    if not isinstance(orchestration, dict):
        return 0
    value = orchestration.get("findings")
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def run_soak(*, root: Path, cycles: int) -> dict[str, object]:
    """Run `cycles` complete mock pipelines and return their measurements."""
    if cycles < 1:
        raise ValueError("cycles must be at least 1")
    _require_mock_only()
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    rows: list[dict[str, object]] = []
    tracemalloc.start()
    try:
        for index in range(1, cycles + 1):
            cycle_dir = root / f"cycle-{index:03d}"
            started = time.monotonic()
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = _run_full_demo(cycle_dir)
            elapsed = time.monotonic() - started
            if code != 0:
                raise RuntimeError(f"cycle {index} exited with status {code}")
            try:
                summary = _parse_summary(output.getvalue())
            except (ValueError, json.JSONDecodeError) as exc:
                raise RuntimeError(
                    f"cycle {index} did not print a JSON summary: {exc}"
                ) from exc
            if summary.get("network_request_sent") is not False:
                raise RuntimeError(
                    f"cycle {index} did not confirm that no request was sent"
                )
            current, _peak = tracemalloc.get_traced_memory()
            rows.append(
                {
                    "cycle": index,
                    "seconds": round(elapsed, 3),
                    "db_bytes": _directory_bytes(cycle_dir),
                    "allocated_bytes": int(current),
                    "max_rss_kb": _max_rss_kb(),
                    "state": summary.get("state"),
                    "findings": _findings(summary),
                }
            )
    finally:
        tracemalloc.stop()

    failures: list[str] = []
    growth_checked = cycles >= 2
    if int(rows[0]["db_bytes"]) <= 0:
        failures.append("the first cycle wrote no state")
    if growth_checked:
        first = rows[0]
        last = rows[-1]
        if int(last["db_bytes"]) > int(first["db_bytes"]) * _MAX_DB_GROWTH:
            failures.append(
                "on-disk state grew more than "
                f"{_MAX_DB_GROWTH}x between the first and last cycle"
            )
        if (
            int(last["allocated_bytes"])
            > int(first["allocated_bytes"]) * _MAX_ALLOCATION_GROWTH
        ):
            failures.append(
                "live Python allocations grew more than "
                f"{_MAX_ALLOCATION_GROWTH}x between the first and last cycle"
            )
    return {
        "status": "OK" if not failures else "FAILED",
        "cycles": rows,
        "failures": failures,
        "growth_checked": growth_checked,
        "mode": "mock-only",
        "live_transport_enabled": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cycles", type=int, default=3, help="complete pipelines to run"
    )
    parser.add_argument(
        "--data-dir",
        default="",
        help="root for per-cycle data (default: a temporary directory)",
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="keep an automatically created data directory and print its path",
    )
    parser.add_argument(
        "--json", action="store_true", help="print the full report as JSON"
    )
    args = parser.parse_args(argv)

    temporary_root: Path | None = None
    if args.data_dir:
        root = Path(args.data_dir).expanduser()
    else:
        temporary_root = Path(tempfile.mkdtemp(prefix="zetsu-soak-"))
        root = temporary_root
    try:
        report = run_soak(root=root, cycles=args.cycles)
    finally:
        if temporary_root is not None and not args.keep:
            shutil.rmtree(temporary_root, ignore_errors=True)
            root_kept = False
        else:
            root_kept = True

    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for row in report["cycles"]:
            print(
                f"cycle {row['cycle']}: {row['seconds']}s, "
                f"{row['db_bytes']} bytes, "
                f"{row['allocated_bytes']} allocated, "
                f"RSS {row['max_rss_kb']} KB, findings {row['findings']}"
            )
        print(f"status: {report['status']}")
        print(
            "growth checks: "
            + ("evaluated" if report["growth_checked"] else "skipped (one cycle)")
        )
        for failure in report["failures"]:
            print(f"failure: {failure}")
        if root_kept:
            print(f"data: {root}")
    return 0 if report["status"] == "OK" else 1


if __name__ == "__main__":
    raise SystemExit(main())
