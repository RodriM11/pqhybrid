#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerates (or checks) the documentation produced by pqh_info (docs/DESIGN.md, section 19).

Usage:
  python3 scripts/update_docs.py [--check] [--build-dir <dir>] [-- <CMake arguments>...]

No single build enables every algorithm: each PQ backend lacks some (docs/DESIGN.md, section
9.1). This script configures and builds pqh_info once per PQ backend, under <dir> (default
build-docs/: default/ for the default backend, <backend>/ for each other one), and runs scripts/check_constructions.py with all of them, which merges
what they print into docs/ALGORITHMS.md and the generated parts of the construction documents.

The backends are the values CMake offers for PQH_PQ_BACKEND (the STRINGS property of the cache
entry, in cmake/options.cmake), read from the first build, which uses the default backend; a new
backend is therefore picked up without changing this script. Arguments after "--" go to every
CMake configuration (e.g. -G Ninja, -DOPENSSL_ROOT_DIR=...).

Without --check the generated parts are rewritten; with --check they are compared, and the
script fails if any is out of date (as CI does).
"""

import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def cache_value(cache_text, key):
    """Reads an entry of a CMakeCache.txt.

    Args:
        cache_text: content of the CMakeCache.txt.
        key: entry name, e.g. "PQH_PQ_BACKEND" or "PQH_PQ_BACKEND-STRINGS".

    Returns:
        The entry's value, or None if absent.
    """
    for line in cache_text.splitlines():
        name, sep, value = line.partition("=")
        if sep and name.split(":")[0] == key:
            return value
    return None


def pq_backends(cache_text):
    """Lists the PQ backends a configured build offers.

    Args:
        cache_text: content of the build's CMakeCache.txt.

    Returns:
        The values of PQH_PQ_BACKEND's STRINGS property, the build's own backend first.

    Raises:
        SystemExit: the cache has no PQH_PQ_BACKEND entry.
    """
    current = cache_value(cache_text, "PQH_PQ_BACKEND")
    if current is None:
        sys.exit("update_docs: PQH_PQ_BACKEND not in the CMake cache")
    offered = (cache_value(cache_text, "PQH_PQ_BACKEND-STRINGS") or current).split(";")
    return [current] + [b for b in offered if b and b != current]


def build_pqh_info(build_dir, backend, cmake_args):
    """Configures a build for one PQ backend and builds its pqh_info.

    Args:
        build_dir: build directory.
        backend: PQH_PQ_BACKEND value; None for the default.
        cmake_args: further CMake configuration arguments.

    Returns:
        The path of the built pqh_info.

    Raises:
        subprocess.CalledProcessError: configuration or build fails.
    """
    configure = ["cmake", "-S", ROOT, "-B", build_dir, "-DPQH_BUILD_TESTS=OFF", *cmake_args]
    if backend is not None:
        configure.append(f"-DPQH_PQ_BACKEND={backend}")
    subprocess.run(configure, check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["cmake", "--build", build_dir, "--target", "pqh_info"], check=True,
                   stdout=subprocess.DEVNULL)
    return os.path.join(build_dir, "tools", "pqh_info")


def main(argv=None):
    """Command-line entry point.

    Args:
        argv: command-line arguments; None for sys.argv.

    Returns:
        0 if the documentation is up to date (or was rewritten), 1 otherwise.
    """
    argv = sys.argv[1:] if argv is None else argv
    cmake_args = []
    if "--" in argv:
        at = argv.index("--")
        argv, cmake_args = argv[:at], argv[at + 1:]
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail instead of rewriting")
    ap.add_argument("--build-dir", default=os.path.join(ROOT, "build-docs"),
                    help="parent of the per-backend builds (default: build-docs/)")
    args = ap.parse_args(argv)

    first = os.path.join(args.build_dir, "default")
    tools = [build_pqh_info(first, None, cmake_args)]
    with open(os.path.join(first, "CMakeCache.txt"), encoding="utf-8") as f:
        backends = pq_backends(f.read())
    for backend in backends[1:]:
        tools.append(build_pqh_info(os.path.join(args.build_dir, backend), backend, cmake_args))
    print("PQ backends:", ", ".join(backends))

    command = [sys.executable, os.path.join(ROOT, "scripts", "check_constructions.py")]
    for tool in tools:
        command += ["--pqh-info", tool]
    if not args.check:
        command.append("--fix")
    return subprocess.run(command, check=False).returncode


if __name__ == "__main__":
    sys.exit(main())
