#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Imports the test vectors of the hybrid KEM specifications (docs/DESIGN.md, section 15.3).

Usage:
  python3 scripts/vectors/hybrid_kem.py --xwing <checkout> --lamps <checkout>
          [--out tests/vectors/kem]

  --xwing  checkout of https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem
           (spec/test-vectors.json, appendix C of the draft)
  --lamps  checkout of https://github.com/lamps-wg/draft-composite-kem
           (src/testvectors.json, appendix G of draft-ietf-lamps-pq-composite-kem)

Writes one .rsp file per algorithm into <out>/<source>/, read by tests/hybrid/test_kem_vectors.c.
Each file starts with a header recording the source URL, the upstream commit and the SHA-256 of
the upstream file. The first record names the algorithm (algorithm = <pqhybrid name>); every
other record is one vector:

  tcId, [keygen_rand,] pk, sk, [encaps_rand,] ct, ss

the randomness of key generation and of encapsulation, where the specification gives it, then
public key, secret key, ciphertext and shared secret (hex). X-Wing gives it (seed and eseed), so
tests/hybrid/test_kem_vectors.c replays its operations on it and compares every output (docs/
DESIGN.md, section 15.2); the LAMPS vectors do not, so their values are checked by decapsulation,
and pqhybrid builds their known answers with randomness (scripts/update_kats.py).
"""

import argparse
import base64
import hashlib
import json
import os
import subprocess
import sys


def commit_of(checkout):
    """Returns the checked-out commit of a git repository.

    Args:
        checkout: path of the repository.

    Returns:
        The commit hash.
    """
    return subprocess.run(["git", "-C", checkout, "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True).stdout.strip()


def write(path, header, name, records):
    """Writes one .rsp file.

    Args:
        path: output file.
        header: comment lines (without "# ").
        name: pqhybrid algorithm name.
        records: list of records, each a list of (key, hex value).
    """
    lines = ["# SPDX-License-Identifier: Apache-2.0"] + [f"# {h}" for h in header]
    lines += ["", f"algorithm = {name}", ""]
    for r in records:
        lines += [f"{k} = {v}" for k, v in r] + [""]
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def xwing(checkout, out):
    """Converts the X-Wing vectors.

    Args:
        checkout: path of the X-Wing draft repository.
        out: output directory for the X-Wing files.

    Returns:
        The number of files written.
    """
    src = os.path.join(checkout, "spec", "test-vectors.json")
    with open(src, "rb") as f:
        data = f.read()
    vectors = json.loads(data)
    commit = commit_of(checkout)
    records = [[("tcId", str(i)), ("keygen_rand", v["seed"]), ("pk", v["pk"]), ("sk", v["sk"]),
                ("encaps_rand", v["eseed"]), ("ct", v["ct"]), ("ss", v["ss"])]
               for i, v in enumerate(vectors)]
    header = ["X-Wing test vectors (draft-connolly-cfrg-xwing-kem-11, appendix C), converted by",
              "scripts/vectors/hybrid_kem.py. Do not edit.",
              "source: https://github.com/dconnolly/draft-connolly-cfrg-xwing-kem/blob/"
              f"{commit}/spec/test-vectors.json",
              f"commit: {commit}", f"sha256: {hashlib.sha256(data).hexdigest()}",
              f"{len(records)} vectors; keygen_rand is the draft's seed, encaps_rand its eseed"]
    os.makedirs(out, exist_ok=True)
    write(os.path.join(out, "x_wing.rsp"), header, "X-Wing", records)
    return 1


def lamps(checkout, out):
    """Converts the composite ML-KEM vectors (the pure ML-KEM ones are left out).

    Args:
        checkout: path of the LAMPS composite KEM draft repository.
        out: output directory for the LAMPS files.

    Returns:
        The number of files written.
    """
    src = os.path.join(checkout, "src", "testvectors.json")
    with open(src, "rb") as f:
        data = f.read()
    tests = json.loads(data)["tests"]
    commit = commit_of(checkout)
    os.makedirs(out, exist_ok=True)
    n = 0
    for t in tests:
        if not t["tcId"].startswith("id-MLKEM"):
            continue
        name = t["tcId"][len("id-"):]
        record = [("tcId", t["tcId"])] + [
            (k, base64.b64decode(t[j]).hex()) for k, j in
            (("pk", "ek"), ("sk", "dk"), ("ct", "c"), ("ss", "k"))]
        header = ["Composite ML-KEM test vectors (draft-ietf-lamps-pq-composite-kem-24, "
                  "appendix G),",
                  "converted by scripts/vectors/hybrid_kem.py. Do not edit.",
                  "source: https://github.com/lamps-wg/draft-composite-kem/blob/"
                  f"{commit}/src/testvectors.json",
                  f"commit: {commit}", f"sha256: {hashlib.sha256(data).hexdigest()}"]
        fname = name.lower().replace("-", "_") + ".rsp"
        write(os.path.join(out, fname), header, name, [record])
        n += 1
    return n


def main(argv=None):
    """Command-line entry point.

    Args:
        argv: command-line arguments; None for sys.argv.

    Returns:
        The exit code, 0.
    """
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--xwing", required=True)
    ap.add_argument("--lamps", required=True)
    ap.add_argument("--out", default=os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "tests/vectors/kem"))
    args = ap.parse_args(argv)
    print("xwing:", xwing(args.xwing, os.path.join(args.out, "xwing")), "file(s)")
    print("lamps_composite_kem:", lamps(args.lamps, os.path.join(args.out, "lamps_composite_kem")),
          "file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
