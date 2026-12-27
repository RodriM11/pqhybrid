#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerates the known answers pqhybrid builds itself (docs/DESIGN.md, section 15.2).

Usage:
  python3 scripts/update_kats.py [--build-dir <dir>] [-- <CMake arguments>...]

Every enabled algorithm needs a known answer with randomness: the bytes each operation draws, and
its outputs, which tests/hybrid/test_kem_vectors.c and test_sig_vectors.c replay. Where the
algorithm's specification gives the randomness (an imported file with keygen_rand), that is the
known answer. For every other algorithm, and for every raw-secret KEM algorithm with each key
combiner, this script writes pqhybrid's own, next to the imported files:
tests/vectors/<kem|sig>/<construction>/<name>-pqhybrid.rsp.

The values depend only on the algorithms and the bytes drawn, not on the backend that implements
a component, but each PQ backend enables different algorithms. So the script configures and
builds the two runners once per PQ backend, under <dir> (default build-kats/: default/ for the
default backend, <backend>/ for each other one), as scripts/update_docs.py does for pqh_info,
runs each with --write, and merges their records. A record that two builds write differently
fails the update: that is a backend disagreeing. Every -pqhybrid.rsp file is then rewritten, and
one that no build writes any more is removed.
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


VECTORS = os.path.join(ROOT, "tests", "vectors")
SUFFIX = "-pqhybrid.rsp"
RUNNERS = ("test_kem_vectors", "test_sig_vectors")
HEADER = """# SPDX-License-Identifier: Apache-2.0
# {name} known answers built by pqhybrid (docs/DESIGN.md, section 15.2), written by
# scripts/update_kats.py. Do not edit. The specification gives no known answer with randomness,
# so these are pqhybrid's own: each operation's randomness (drawn from the NIST DRBG seeded with
# SHA-384("pqhybrid kat:" || algorithm)) and its outputs.{combiners}

algorithm = {name}
"""
COMBINERS = ("\n# A record with a combiner holds the combined shared secret of the first "
             "record's\n# randomness, keys and ciphertext.")


def read_blocks(text):
    """Parses blocks of "key = value" lines separated by empty lines.

    Args:
        text: the text; lines starting with "#" are comments.

    Returns:
        A list of dicts, one per block, keys in the order read.

    Raises:
        ValueError: a line has no "=", or a block repeats a key.
    """
    blocks, block = [], None
    for line in text.splitlines():
        if not line.strip():
            block = None
            continue
        if line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise ValueError(f"malformed line: {line[:60]}")
        key, value = key.strip(), value.strip()
        if block is None:
            block = {}
            blocks.append(block)
        if key in block:
            raise ValueError(f"repeated key {key}: {line[:60]}")
        block[key] = value
    return blocks


def records_of_build(text):
    """The records a runner wrote with --write: each block names its file and algorithm.

    Args:
        text: the --write output.

    Returns:
        A dict from (file, tcId) to (algorithm, record), the record's fields without file and
        algorithm, in order.

    Raises:
        ValueError: malformed text, a block without file, algorithm or tcId, or a record given
            twice.
    """
    records = {}
    for block in read_blocks(text):
        path, name = block.pop("file", None), block.pop("algorithm", None)
        if path is None or name is None or "tcId" not in block:
            raise ValueError(f"a block without file, algorithm or tcId: {sorted(block)}")
        key = (path, block["tcId"])
        if key in records:
            raise ValueError(f"{path} {block['tcId']}: given twice")
        records[key] = (name, block)
    return records


def published(vectors=VECTORS):
    """The algorithms whose imported files have a known answer with randomness.

    Args:
        vectors: the tests/vectors directory.

    Returns:
        The set of their names.
    """
    names = set()
    for path in glob.glob(os.path.join(vectors, "*", "*", "*.rsp")):
        if path.endswith(SUFFIX):
            continue
        with open(path, encoding="utf-8") as f:
            blocks = read_blocks(f.read())
        if blocks and "algorithm" in blocks[0] and any("keygen_rand" in b for b in blocks[1:]):
            names.add(blocks[0]["algorithm"])
    return names


def merge(per_build, skip=frozenset()):
    """Merges the records of several builds into the files' texts.

    Args:
        per_build: a list of (build name, records dict) pairs, as from records_of_build.
        skip: algorithms whose specification gives a known answer with randomness.

    Returns:
        A dict from file (relative to tests/vectors) to its text: the header, the algorithm,
        then its records, the algorithm's own first.

    Raises:
        ValueError: two builds write one record differently.
    """
    merged, source = {}, {}
    for name, records in per_build:
        for key, record in records.items():
            if record[0] in skip:
                continue
            if key in merged and merged[key] != record:
                differ = sorted(k for k in set(record[1]) | set(merged[key][1])
                                if record[1].get(k) != merged[key][1].get(k))
                raise ValueError(f"{key[0]} {key[1]}: {source[key]} and {name} write different "
                                 f"{', '.join(differ) or 'algorithms'}")
            merged[key], source[key] = record, name
    files = {}
    for (path, _), (name, record) in merged.items():
        files.setdefault(path, (name, []))[1].append(record)
    texts = {}
    for path, (name, records) in sorted(files.items()):
        records.sort(key=lambda r: ("combiner" in r, r.get("combiner", ""), r["tcId"]))
        text = HEADER.format(name=name,
                             combiners=COMBINERS if any("combiner" in r for r in records) else "")
        for r in records:
            text += "\n" + "".join(f"{k} = {v}\n" if v else f"{k} =\n" for k, v in r.items())
        texts[path] = text
    return texts


def write_files(texts, vectors=VECTORS):
    """Replaces the -pqhybrid.rsp files with the merged ones.

    Args:
        texts: a dict from file (relative to vectors) to its text, as from merge.
        vectors: the tests/vectors directory.

    Returns:
        The number of files written.
    """
    for old in glob.glob(os.path.join(vectors, "*", "*", "*" + SUFFIX)):
        os.remove(old)
    for path, text in texts.items():
        full = os.path.join(vectors, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(text)
    return len(texts)


def build_runners(build_dir, backend, cmake_args):
    """Configures a build for one PQ backend and builds the two vector runners.

    Args:
        build_dir: build directory.
        backend: PQH_PQ_BACKEND value; None for the default.
        cmake_args: further CMake configuration arguments.

    Returns:
        The paths of the built runners.

    Raises:
        subprocess.CalledProcessError: configuration or build fails.
    """
    configure = ["cmake", "-S", ROOT, "-B", build_dir, "-DPQH_BUILD_TESTS=ON", *cmake_args]
    if backend is not None:
        configure.append(f"-DPQH_PQ_BACKEND={backend}")
    subprocess.run(configure, check=True, stdout=subprocess.DEVNULL)
    subprocess.run(["cmake", "--build", build_dir, "--target", *RUNNERS], check=True,
                   stdout=subprocess.DEVNULL)
    return [os.path.join(build_dir, "tests", r) for r in RUNNERS]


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
    builds = [(first, build_runners(first, None, cmake_args))]
    with open(os.path.join(first, "CMakeCache.txt"), encoding="utf-8") as f:
        backends = update_docs.pq_backends(f.read())
    for backend in backends[1:]:
        d = os.path.join(args.build_dir, backend)
        builds.append((d, build_runners(d, backend, cmake_args)))
    env = dict(os.environ)
    env.pop("PQH_TEST_QUICK", None)
    per_build = []
    for (d, runners), backend in zip(builds, backends):
        records = {}
        for runner in runners:
            out = os.path.join(d, os.path.basename(runner) + "-kats.txt")
            if subprocess.run([runner, "--write", out], check=False, env=env).returncode != 0:
                print(f"{backend}: {os.path.basename(runner)} --write failed", file=sys.stderr)
                return 1
            with open(out, encoding="utf-8") as f:
                records.update(records_of_build(f.read()))
        per_build.append((backend, records))
    try:
        texts = merge(per_build, published())
    except ValueError as e:
        print(f"update_kats.py: {e}", file=sys.stderr)
        return 1
    n = write_files(texts)
    print(f"{VECTORS}: {n} files of pqhybrid's known answers")
    return 0


if __name__ == "__main__":
    sys.exit(main())
