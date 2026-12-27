#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerates the committed regression known answers (docs/DESIGN.md, section 15.2).

Usage:
  python3 scripts/update_kats.py [--build-dir <dir>] [-- <CMake arguments>...]

The committed files, tests/kat_regression/kem/<construction>.rsp and sig/<construction>.rsp,
hold each entry's outputs (pk, sk, ct, ss; for signatures msg, ctx, pk, sk, sig) and the seed
they come from. The values depend only on the algorithms and the deterministic DRBG's stream,
not on the backend that implements a component, so one set of files serves every build. Each PQ
backend enables different algorithms, so this script configures and builds test_regression_kats
once per PQ backend, under <dir> (default build-kats/: default/ for the default backend,
<backend>/ for each other one), as scripts/update_docs.py does for pqh_info, runs each with
--write, and merges their entries. An entry that two builds give different values fails the
update: that is a backend disagreeing. The committed files are then rewritten in full, so a
construction or an entry that no build produces any more disappears.
Arguments after "--" go to every CMake configuration (e.g. -G Ninja, -DOPENSSL_ROOT_DIR=...).
"""

import argparse
import glob
import importlib.util
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SPEC = importlib.util.spec_from_file_location(
    "update_docs", os.path.join(ROOT, "scripts", "update_docs.py"))
update_docs = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(update_docs)


KATS = os.path.join(ROOT, "tests", "kat_regression")
KEY_ORDER = {"kem": ["alg", "combiner", "seed", "pk", "sk", "ct", "ss"],
             "sig": ["alg", "seed", "msg", "ctx", "pk", "sk", "sig"]}
HEADER = """# SPDX-License-Identifier: Apache-2.0
# Regression known answers of {construction} (docs/DESIGN.md, section 15.2), written by
# scripts/update_kats.py from one build per PQ backend; checked by
# tests/hybrid/test_regression_kats.c. {fields}
"""
FIELDS = {"kem": "Per algorithm: the DRBG seed, pk, sk, ct and ss; per\n"
                 "# algorithm and key combiner: the combined ss (pk, sk and ct are the algorithm's).",
          "sig": "Per algorithm: the DRBG seed, the message and\n"
                 "# context signed (ctx empty if the algorithm takes none), pk, sk and sig."}


def read_blocks(text):
    """Parses blocks of "key = value" lines separated by empty lines.

    Args:
        text: the text; lines starting with "#" are comments.

    Returns:
        A list of dicts, one per block, keys in the order read.

    Raises:
        ValueError: a line is not "key = value", or a block repeats a key or lacks alg.
    """
    blocks, block = [], None
    for line in text.splitlines():
        if not line.strip():
            block = None
            continue
        if line.startswith("#"):
            continue
        key, sep, value = line.partition(" =")
        if not sep or (value and not value.startswith(" ")):
            raise ValueError(f"malformed line: {line[:60]}")
        if block is None:
            block = {}
            blocks.append(block)
        if key in block:
            raise ValueError(f"repeated key {key}: {line[:60]}")
        block[key] = value[1:]
    for b in blocks:
        if "alg" not in b:
            raise ValueError(f"a block without alg: {sorted(b)}")
    return blocks


def entries_of_build(text):
    """The entries a build wrote with --write: each block names its file first.

    Args:
        text: the --write output.

    Returns:
        A dict from (file, algorithm, combiner or "") to the block without its file key.

    Raises:
        ValueError: malformed text, a block without file, or an entry given twice.
    """
    entries = {}
    for block in read_blocks(text):
        path = block.pop("file", None)
        if path is None:
            raise ValueError(f"{block['alg']}: no file")
        key = (path, block["alg"], block.get("combiner", ""))
        if key in entries:
            raise ValueError(f"{key[1]} {key[2]}".rstrip() + ": given twice")
        entries[key] = block
    return entries


def merge(per_build):
    """Merges the entries of several builds into the committed files' texts.

    Args:
        per_build: a list of (build name, entries dict) pairs, as from entries_of_build.

    Returns:
        A dict from file (e.g. "kem/rfc9954.rsp") to its text: the header, then each entry's
        block, algorithms sorted, an algorithm's own block before its combined ones.

    Raises:
        ValueError: two builds give one entry different values.
    """
    merged, source = {}, {}
    for name, entries in per_build:
        for key, block in entries.items():
            if key in merged and merged[key] != block:
                differ = sorted(k for k in set(block) | set(merged[key])
                                if block.get(k) != merged[key].get(k))
                entry = key[1] + (f" with {key[2]}" if key[2] else "")
                raise ValueError(f"{entry}: {source[key]} and {name} give different "
                                 f"{', '.join(differ)}")
            merged[key], source[key] = block, name
    texts = {}
    for path, alg, combiner in sorted(merged):
        kind, construction = path.split("/")[0], os.path.splitext(os.path.basename(path))[0]
        block = merged[(path, alg, combiner)]
        if path not in texts:
            texts[path] = HEADER.format(construction=construction, fields=FIELDS[kind])
        order = [k for k in KEY_ORDER[kind] if k in block] + sorted(
            k for k in block if k not in KEY_ORDER[kind])
        texts[path] += "\n" + "".join(f"{k} = {block[k]}\n".replace(" = \n", " =\n")
                                      for k in order)
    return texts


def write_files(texts, directory=KATS):
    """Replaces the committed files with the merged ones.

    Args:
        texts: a dict from file (relative to directory) to its text, as from merge.
        directory: the directory of committed files.

    Returns:
        The number of files written.
    """
    for old in glob.glob(os.path.join(directory, "*", "*.rsp")):
        os.remove(old)
    for path, text in texts.items():
        full = os.path.join(directory, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(text)
    return len(texts)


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
        0 if the files were written, 1 otherwise.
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
        out = os.path.join(os.path.dirname(os.path.dirname(test)), "regression-kats.txt")
        if subprocess.run([test, "--write", out], check=False, env=env).returncode != 0:
            print(f"{backend}: test_regression_kats failed", file=sys.stderr)
            return 1
        with open(out, encoding="utf-8") as f:
            per_build.append((backend, entries_of_build(f.read())))
    try:
        texts = merge(per_build)
    except ValueError as e:
        print(f"update_kats.py: {e}", file=sys.stderr)
        return 1
    n = write_files(texts)
    entries = sum(len(read_blocks(t)) for t in texts.values())
    print(f"{KATS}: {n} files, {entries} entries")
    return 0


if __name__ == "__main__":
    sys.exit(main())
