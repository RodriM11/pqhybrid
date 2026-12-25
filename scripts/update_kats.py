#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerates the committed regression known answers (docs/DESIGN.md, section 15.2).

Usage:
  python3 scripts/update_kats.py [--build-dir <dir>] [-- <CMake arguments>...]

The values depend only on the algorithms and the deterministic DRBG's stream, not on the
backend that implements a component, so there is one file for every build,
tests/kat_regression/values.txt. Each PQ backend enables different algorithms, so this script
configures and builds test_regression_kats once per PQ backend, under <dir> (default
build-kats/: default/ for the default backend, <backend>/ for each other one), as
scripts/update_docs.py does for pqh_info, runs each with --write, and merges their entries. An
entry that two builds give different values fails the update: that is a backend disagreeing.
Arguments after "--" go to every CMake configuration (e.g. -G Ninja, -DOPENSSL_ROOT_DIR=...).
"""

import argparse
import importlib.util
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SPEC = importlib.util.spec_from_file_location(
    "update_docs", os.path.join(ROOT, "scripts", "update_docs.py"))
update_docs = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(update_docs)


VALUES = os.path.join(ROOT, "tests", "kat_regression", "values.txt")
HEADER = """# SPDX-License-Identifier: Apache-2.0
# Regression known answers (docs/DESIGN.md, section 15.2), written by scripts/update_kats.py
# from one build per PQ backend: per entry the algorithm, the key combiner ("-" for none) and
# SHA-256 of the outputs (tests/hybrid/test_regression_kats.c). Every build compares the
# entries it enables.
"""


def read_entries(text):
    """Parses the entries of a values file.

    Args:
        text: the file's contents; lines starting with "#" and empty lines are skipped.

    Returns:
        A dict from (algorithm, combiner) to the value.

    Raises:
        ValueError: a line does not have three fields.
    """
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) != 3:
            raise ValueError(f"malformed line: {line}")
        entries[(fields[0], fields[1])] = fields[2]
    return entries


def merge(per_build):
    """Merges the entries of several builds.

    Args:
        per_build: a list of (build name, entries dict) pairs.

    Returns:
        The values file's text: the header, then every entry once, sorted.

    Raises:
        ValueError: two builds give one entry different values.
    """
    merged, source = {}, {}
    for name, entries in per_build:
        for key, value in entries.items():
            if key in merged and merged[key] != value:
                raise ValueError(f"{key[0]} {key[1]}: {source[key]} gives {merged[key]}, "
                                 f"{name} gives {value}")
            merged[key], source[key] = value, name
    return HEADER + "".join(f"{a} {c} {merged[(a, c)]}\n" for a, c in sorted(merged))


def build_test(build_dir, backend, cmake_args):
    """Configures a build for one PQ backend and builds its test_regression_kats.

    Args:
        build_dir: build directory.
        backend: PQH_PQ_BACKEND value; None for the default.
        cmake_args: further CMake configuration arguments.

    Returns:
        The path of the built test.

    Raises:
        subprocess.CalledProcessError: configuration or build fails.
    """
    configure = ["cmake", "-S", ROOT, "-B", build_dir, "-DPQH_BUILD_TESTS=ON", *cmake_args]
    if backend is not None:
        configure.append(f"-DPQH_PQ_BACKEND={backend}")
    subprocess.run(configure, check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["cmake", "--build", build_dir, "--target", "test_regression_kats"],
                   check=True, stdout=subprocess.DEVNULL)
    return os.path.join(build_dir, "tests", "test_regression_kats")


def main(argv=None):
    """Command-line entry point.

    Args:
        argv: command-line arguments; None for sys.argv.

    Returns:
        0 if the file was written, 1 otherwise.
    """
    argv = sys.argv[1:] if argv is None else argv
    cmake_args = []
    if "--" in argv:
        at = argv.index("--")
        argv, cmake_args = argv[:at], argv[at + 1:]
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--build-dir", default=os.path.join(ROOT, "build-kats"),
                    help="parent of the per-backend builds (default: build-kats/)")
    args = ap.parse_args(argv)

    first = os.path.join(args.build_dir, "default")
    tests = [build_test(first, None, cmake_args)]
    with open(os.path.join(first, "CMakeCache.txt"), encoding="utf-8") as f:
        backends = update_docs.pq_backends(f.read())
    for backend in backends[1:]:
        tests.append(build_test(os.path.join(args.build_dir, backend), backend, cmake_args))
    env = dict(os.environ)
    env.pop("PQH_TEST_QUICK", None)
    per_build = []
    for backend, test in zip(backends, tests):
        out = os.path.join(os.path.dirname(os.path.dirname(test)), "regression-values.txt")
        if subprocess.run([test, "--write", out], check=False, env=env).returncode != 0:
            print(f"{backend}: test_regression_kats failed", file=sys.stderr)
            return 1
        with open(out, encoding="utf-8") as f:
            per_build.append((backend, read_entries(f.read())))
    try:
        text = merge(per_build)
    except ValueError as e:
        print(f"update_kats.py: {e}", file=sys.stderr)
        return 1
    os.makedirs(os.path.dirname(VALUES), exist_ok=True)
    with open(VALUES, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"{VALUES}: {text.count(chr(10)) - HEADER.count(chr(10))} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
