#!/usr/bin/env python3
"""Run the unittest suite in parallel worker processes.

The suite is large and many tests start loopback servers or exercise the full
mock research pipeline. Running every class in a separate process lets the
existing tests run on all available cores without changing their semantics, and
isolates any leaked thread/socket/global state between groups. Tests that
define ``setUpClass``/``tearDownClass`` stay together in one job so their shared
setup runs once, exactly as under sequential discovery.

Usage:
    python3 scripts/run_tests.py
    ZETSU_TEST_JOBS=8 python3 scripts/run_tests.py
    python3 scripts/run_tests.py --pattern test_cvss.py
"""
from __future__ import annotations

import argparse
import concurrent.futures
import os
import re
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = ROOT / "tests"

_TEST_COUNT = re.compile(r"Ran (\d+) tests? in ([0-9.]+)s")
_STATUS = re.compile(
    r"^(OK|FAILED)(?: \((.*)\))?$", re.MULTILINE
)
_DETAIL = re.compile(r"(failures|errors|skipped|expected failures|unexpected successes)=(\d+)")


def _discover(pattern: str) -> list[unittest.TestCase]:
    sys.path.insert(0, str(ROOT / "src"))
    sys.path.insert(0, str(TESTS_DIR))
    sys.path.insert(0, str(ROOT))
    loader = unittest.defaultTestLoader
    suite = loader.discover(str(TESTS_DIR), pattern=pattern)
    found: list[unittest.TestCase] = []

    def walk(item: unittest.TestSuite | unittest.TestCase) -> None:
        if isinstance(item, unittest.TestSuite):
            for child in item:
                walk(child)
        else:
            found.append(item)

    walk(suite)
    return found


def _build_jobs(
    tests: list[unittest.TestCase],
    *,
    max_tests_per_job: int = 10,
) -> list[list[str]]:
    by_class: dict[str, list[str]] = {}
    class_objects: dict[str, type[unittest.TestCase]] = {}
    for test in tests:
        cls = type(test)
        key = f"{cls.__module__}.{cls.__name__}"
        by_class.setdefault(key, []).append(test.id())
        class_objects[key] = cls

    chunks: list[list[str]] = []
    for key, ids in sorted(by_class.items()):
        cls = class_objects[key]
        shared_setup = (
            getattr(cls.setUpClass, "__func__", cls.setUpClass)
            is not getattr(unittest.TestCase.setUpClass, "__func__", unittest.TestCase.setUpClass)
            or getattr(cls.tearDownClass, "__func__", cls.tearDownClass)
            is not getattr(unittest.TestCase.tearDownClass, "__func__", unittest.TestCase.tearDownClass)
        )
        if shared_setup or len(ids) <= max_tests_per_job:
            chunks.append(ids)
        else:
            for index in range(0, len(ids), max_tests_per_job):
                chunks.append(ids[index : index + max_tests_per_job])

    # Pack small chunks into jobs by total test count; a shared-setup class is
    # always kept as a single chunk (it is already <= max when packed).
    jobs: list[list[str]] = []
    current: list[str] = []
    for chunk in sorted(chunks, key=len, reverse=True):
        if current and len(current) + len(chunk) > max_tests_per_job:
            jobs.append(current)
            current = []
        current.extend(chunk)
    if current:
        jobs.append(current)
    return jobs


def _parse_output(output: str) -> tuple[int, str, dict[str, int]]:
    match = _TEST_COUNT.search(output)
    count = int(match.group(1)) if match else 0
    status_match = _STATUS.search(output)
    status = status_match.group(1) if status_match else ""
    details: dict[str, int] = {}
    if status_match and status_match.group(2):
        for name, value in _DETAIL.findall(status_match.group(2)):
            details[name] = int(value)
    return count, status, details


def _run_job(job: list[str], verbose: bool) -> dict[str, object]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    parts = [str(ROOT / "src"), str(TESTS_DIR)]
    if existing:
        parts.append(existing)
    env["PYTHONPATH"] = os.pathsep.join(parts)
    command = [sys.executable, "-m", "unittest"]
    if verbose:
        command.append("-v")
    command.extend(job)
    started = time.perf_counter()
    completed = subprocess.run(
        command,
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
    )
    elapsed = time.perf_counter() - started
    output = completed.stdout + completed.stderr
    count, status, details = _parse_output(output)
    return {
        "job": job,
        "returncode": completed.returncode,
        "output": output,
        "elapsed": elapsed,
        "count": count,
        "status": status,
        "details": details,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pattern", default="test_*.py")
    parser.add_argument(
        "--jobs",
        type=int,
        default=int(os.environ.get("ZETSU_TEST_JOBS", "0") or 0) or None,
    )
    parser.add_argument("--max-tests", type=int, default=10)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    workers = args.jobs or max(1, min(8, os.cpu_count() or 1))
    discovered = _discover(args.pattern)
    if not discovered:
        print(f"no tests matched pattern {args.pattern!r}", file=sys.stderr)
        return 2
    jobs = _build_jobs(discovered, max_tests_per_job=args.max_tests)
    # Run larger jobs first so a worker is not left with one long tail after
    # the rest of the suite finishes.
    jobs.sort(key=len, reverse=True)
    started = time.perf_counter()
    print(
        f"Running {len(discovered)} tests in {len(jobs)} jobs with {workers} workers",
        flush=True,
    )
    failures: list[dict[str, object]] = []
    total_tests = 0
    total_skipped = 0
    total_failures = 0
    total_errors = 0
    completed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {pool.submit(_run_job, job, args.verbose): job for job in jobs}
        for future in concurrent.futures.as_completed(future_map):
            result = future.result()
            completed += 1
            total_tests += int(result["count"])
            details = result["details"]
            total_skipped += details.get("skipped", 0)
            total_failures += details.get("failures", 0)
            total_errors += details.get("errors", 0)
            ok = result["returncode"] == 0 and result["status"] == "OK"
            label = str(result["job"][0])
            if len(str(result["job"])) > 1:
                label += f" (+{len(result['job']) - 1})"
            state = "ok" if ok else "FAILED"
            print(
                f"[{completed}/{len(jobs)}] {state} {label} "
                f"({result['count']} tests, {float(result['elapsed']):.1f}s)",
                flush=True,
            )
            if not ok:
                failures.append(result)
    elapsed = time.perf_counter() - started
    print("-" * 70)
    if failures:
        for result in failures:
            print(f"\n=== FAILED JOB: {', '.join(str(item) for item in result['job'])} ===")
            print(result["output"])
        print("-" * 70)
        print(
            f"Ran {total_tests} tests in {elapsed:.3f}s "
            f"({len(jobs)} jobs, {workers} workers)"
        )
        print(
            f"FAILED (failures={total_failures}, errors={total_errors}, "
            f"skipped={total_skipped}, failed_jobs={len(failures)})"
        )
        return 1
    print(
        f"Ran {total_tests} tests in {elapsed:.3f}s "
        f"({len(jobs)} jobs, {workers} workers)"
    )
    print(f"OK (skipped={total_skipped})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
