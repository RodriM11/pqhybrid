#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runs a build's tests under Valgrind memcheck (docs/DESIGN.md, section 17).

Usage:
  python3 scripts/run_valgrind.py --build-dir <dir> [--jobs N] [--only-label <label>]

The tests are those CTest knows in the build (ctest --show-only=json-v1), run with their own
command, arguments, working directory and environment:
  - every test without the label `component`: the unit, symmetric, backend, hybrid and script
    tests;
  - the component tests labelled `representative`: one component per backend implementation
    file (tests/CMakeLists.txt), since the other components go through the same pqhybrid code.
With --only-label, only the tests carrying that label run.

A test passes if it exits 0, or with its SKIP_RETURN_CODE (77), and Valgrind reports no error.
Tests that are not programs of the build (the CMake and Python script tests) are not run under
Valgrind. PQH_TEST_QUICK is set, as for the other memcheck runs (tests/common/test.h).
"""

import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

VALGRIND = ["valgrind", "--quiet", "--error-exitcode=99", "--leak-check=full",
            "--errors-for-leak-kinds=definite"]


def properties(test):
    """Collects the properties of a test from CTest's JSON description.

    Args:
        test: one entry of the "tests" list.

    Returns:
        A dict from property name to value.
    """
    return {p["name"]: p["value"] for p in test.get("properties", [])}


def selected(tests, build_dir, only_label):
    """Chooses the tests to run under Valgrind.

    Args:
        tests: the "tests" list of ctest --show-only=json-v1.
        build_dir: the build directory; only programs inside it are run.
        only_label: a label every chosen test must carry, or None.

    Returns:
        A list of (name, command, working directory, environment, skip code).
    """
    out = []
    root = os.path.realpath(build_dir)
    for t in tests:
        props = properties(t)
        labels = props.get("LABELS", [])
        if only_label is not None and only_label not in labels:
            continue
        if "component" in labels and "representative" not in labels:
            continue
        command = t.get("command", [])
        if not command or not os.path.realpath(command[0]).startswith(root + os.sep):
            continue
        env = dict(os.environ)
        for item in props.get("ENVIRONMENT", []):
            key, _, value = item.partition("=")
            env[key] = value
        env["PQH_TEST_QUICK"] = "1"
        out.append((t["name"], command, props.get("WORKING_DIRECTORY", build_dir), env,
                    int(props.get("SKIP_RETURN_CODE", -1))))
    return out


def run(entry):
    """Runs one test under Valgrind.

    Args:
        entry: (name, command, working directory, environment, skip code).

    Returns:
        (name, "passed", "skipped" or "failed", output when failed).
    """
    name, command, cwd, env, skip = entry
    r = subprocess.run(VALGRIND + command, cwd=cwd, env=env, capture_output=True, text=True,
                       check=False)
    if r.returncode == 0:
        return name, "passed", ""
    if r.returncode == skip:
        return name, "skipped", ""
    return name, "failed", f"exit {r.returncode}\n{r.stdout[-4000:]}{r.stderr[-8000:]}"


def main(argv=None):
    """Command-line entry point.

    Args:
        argv: command-line arguments; None for sys.argv.

    Returns:
        0 if every test passed or was skipped, 1 otherwise.
    """
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--build-dir", required=True)
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--only-label")
    args = ap.parse_args(argv)
    listing = subprocess.run(["ctest", "--test-dir", args.build_dir, "--show-only=json-v1"],
                             check=True, capture_output=True, text=True).stdout
    entries = selected(json.loads(listing)["tests"], args.build_dir, args.only_label)
    failed = 0
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for name, status, output in pool.map(run, entries):
            print(f"{status:8} {name}", flush=True)
            if status == "failed":
                failed += 1
                print(output, file=sys.stderr, flush=True)
    print(f"{len(entries)} tests under Valgrind, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
