#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerates the committed regression known answers (docs/DESIGN.md, section 15.2).

Usage:
  python3 scripts/update_kats.py [--build-dir <dir>] [-- <CMake arguments>...]

The values depend on the PQ backend (each implements the PQ components differently and enables
different algorithms), so there is one file per backend, tests/kat_regression/<backend>.txt.
This script configures and builds test_regression_kats once per PQ backend, under <dir>
(default build-kats/: default/ for the default backend, <backend>/ for each other one), as
scripts/update_docs.py does for pqh_info, and runs it with --write for its backend's file. The
file records the OpenSSL and liboqs versions loaded, and the test compares values only against
a file generated with the versions it loads. Arguments after "--" go to every CMake
configuration (e.g. -G Ninja, -DOPENSSL_ROOT_DIR=...).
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


def values_path(backend):
    """The committed values file of a PQ backend.

    Args:
        backend: PQH_PQ_BACKEND value, e.g. "liboqs".

    Returns:
        Its path, tests/kat_regression/<backend>.txt under the repository root.
    """
    return os.path.join(ROOT, "tests", "kat_regression", f"{backend}.txt")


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
        0 if every file was written, 1 otherwise.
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
    status = 0
    for backend, test in zip(backends, tests):
        result = subprocess.run([test, "--write", values_path(backend)], check=False, env=env)
        status = status or result.returncode
    return 1 if status else 0


if __name__ == "__main__":
    sys.exit(main())
