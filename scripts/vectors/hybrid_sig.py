#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Imports the test vectors of the hybrid signature specifications (docs/DESIGN.md, section 15.3).

Usage:
  python3 scripts/vectors/hybrid_sig.py --lamps <checkout> [--out tests/vectors/sig]

  --lamps  checkout of https://github.com/lamps-wg/draft-composite-sigs at the commit RFC 10073,
           appendix E, cites (f0627ab); src/testvectors.json

Writes one .rsp file per composite algorithm into <out>/rfc10073/, read by
tests/hybrid/test_sig_vectors.c. Each file starts with a header recording the source URL, the
upstream commit and the SHA-256 of the upstream file. The first record names the algorithm
(algorithm = <pqhybrid name>, the specification's name without "id-"); every other record is one
signature:

  tcId, pk, sk, msg, ctx, sig    public key, private key, message, context (possibly empty),
                                 signature (hex)

Each vector gives two records, its signature with an empty context (s) and with the vectors'
context (sWithContext). The pure ML-DSA vectors, the certificates (x5c) and the PKCS #8 private
keys are not imported. Signing is randomised, so the signatures are checked by verification.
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


def lamps(checkout, out):
    """Converts the composite ML-DSA vectors (the pure ML-DSA ones are left out).

    Args:
        checkout: path of the LAMPS composite signatures repository.
        out: output directory for the RFC 10073 files.

    Returns:
        The number of files written.
    """
    src = os.path.join(checkout, "src", "testvectors.json")
    with open(src, "rb") as f:
        data = f.read()
    vectors = json.loads(data)
    msg = base64.b64decode(vectors["m"]).hex()
    ctx = base64.b64decode(vectors["ctx"]).hex()
    commit = commit_of(checkout)
    os.makedirs(out, exist_ok=True)
    n = 0
    for t in vectors["tests"]:
        if not t["tcId"].startswith("id-MLDSA"):
            continue
        name = t["tcId"][len("id-"):]
        pk, sk = base64.b64decode(t["pk"]).hex(), base64.b64decode(t["sk"]).hex()
        records = [[("tcId", f"{t['tcId']}/{label}"), ("pk", pk), ("sk", sk), ("msg", msg),
                    ("ctx", c), ("sig", base64.b64decode(t[field]).hex())]
                   for label, field, c in (("s", "s", ""), ("sWithContext", "sWithContext", ctx))]
        header = ["Composite ML-DSA test vectors (RFC 10073, appendix E), converted by",
                  "scripts/vectors/hybrid_sig.py. Do not edit.",
                  "source: https://github.com/lamps-wg/draft-composite-sigs/blob/"
                  f"{commit}/src/testvectors.json",
                  f"commit: {commit}", f"sha256: {hashlib.sha256(data).hexdigest()}",
                  "the signature with an empty context and with the vectors' context; x5c and "
                  "sk_pkcs8 are not imported"]
        write(os.path.join(out, name.lower().replace("-", "_") + ".rsp"), header, name, records)
        n += 1
    return n


def main(argv=None):
    """Command-line entry point.

    Args:
        argv: arguments (default: sys.argv[1:]).

    Returns:
        Process exit status.
    """
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lamps", required=True)
    ap.add_argument("--out", default="tests/vectors/sig")
    args = ap.parse_args(argv)
    print("rfc10073:", lamps(args.lamps, os.path.join(args.out, "rfc10073")), "files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
