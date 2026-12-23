#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Imports NIST-format KATs of the round 3 additional signatures (docs/DESIGN.md, section 15.3).

Usage:
  python3 scripts/vectors/nist_kat_sig.py (--kat-sig <kat_sig> | --outputs <dir>) \\
      --liboqs <liboqs checkout> [--out tests/vectors/components]

The known answers are produced by liboqs's KAT generator, tests/kat_sig.c (the NIST
PQCgenKAT_sign procedure, with the NIST DRBG seeded as the submissions' generators are), built
from the liboqs checkout with the algorithms enabled:
    cmake -S <liboqs checkout> -B <build> -DOQS_MINIMAL_BUILD="SIG_mayo_3;..."
    cmake --build <build> --target kat_sig
and run as `kat_sig <algorithm> --all` (100 records); with --outputs, the outputs are read from
<dir>/<algorithm>.rsp instead (saved from kat_sig). Each output is checked against the
SHA-256 that liboqs records for the algorithm's full KAT (tests/KATs/sig/kats.json, key "all"),
which its own KAT test compares with the same output.

Signing is randomised for several of these schemes, so the records are imported as verification
vectors: the first VECTORS records of each (one for UOV, whose public keys are 189 and 447 KB),
with the signature cut out of the record's signed message `sm` (signature || message or
message || signature, as kat_sig lays it out for the scheme), written to
nist_kat/<component>_verify.rsp under the output directory in the format read by
tests/conformance/test_component_vectors.c. Each file keeps the licence of the scheme's
implementation in liboqs (docs/algorithms/sig/<scheme>.yml).
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

VECTORS = 3

# (component name, file name in the output, liboqs documentation file, signature first in sm,
# records to import).
KATS = [
    ("MAYO-3", "mayo_3", "mayo", True, VECTORS),
    ("MAYO-5", "mayo_5", "mayo", True, VECTORS),
    ("SNOVA_III_K", "snova_iii_k", "snova", True, VECTORS),
    ("SNOVA_V_K", "snova_v_k", "snova", True, VECTORS),
    ("OV-III-pkc-skc", "ov_iii_pkc_skc", "uov", False, 1),
    ("OV-V-pkc-skc", "ov_v_pkc_skc", "uov", False, 1),
    ("QRUOV-3q31L10-shake", "qruov_3q31l10_shake", "qruov", True, VECTORS),
    ("QRUOV-5q31L10-shake", "qruov_5q31l10_shake", "qruov", True, VECTORS),
    ("SQIsign-p500-27", "sqisign_p500_27", "sqisign", True, VECTORS),
    ("SQIsign-p664-17", "sqisign_p664_17", "sqisign", True, VECTORS),
    ("FAEST-EM-192S", "faest_em_192s", "faest", False, VECTORS),
    ("FAEST-EM-256S", "faest_em_256s", "faest", False, VECTORS),
    ("mqom3_cat3_gf2_shorter_ct", "mqom3_cat3_gf2_shorter_ct", "mqom", False, VECTORS),
    ("mqom3_cat5_gf2_shorter_ct", "mqom3_cat5_gf2_shorter_ct", "mqom", False, VECTORS),
    ("SDitH3-L3-gf2-short", "sdith_l3_gf2_short", "sdith", False, VECTORS),
    ("SDitH3-L5-gf2-short", "sdith_l5_gf2_short", "sdith", False, VECTORS),
]

# liboqs's licence names that are not SPDX identifiers.
SPDX = {"CC0 OR Apache-2.0": "CC0-1.0 OR Apache-2.0"}

LIBOQS_URL = "https://github.com/open-quantum-safe/liboqs"


def commit(checkout):
    """Returns the commit a git checkout is at.

    Args:
        checkout: path of the checkout.

    Returns:
        The full commit hash.
    """
    return subprocess.run(["git", "-C", checkout, "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True).stdout.strip()


def upstream(liboqs, scheme):
    """Reads the primary upstream of a scheme from liboqs's documentation.

    Args:
        liboqs: path of the liboqs checkout.
        scheme: documentation file name, e.g. "mayo".

    Returns:
        (source URL, SPDX licence expression) of the implementation liboqs imports.
    """
    path = os.path.join(liboqs, "docs", "algorithms", "sig", f"{scheme}.yml")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    block = text[text.index("primary-upstream:"):]
    source = re.search(r"source:\s*(\S+)", block).group(1)
    licence = re.search(r"spdx-license-identifier:\s*(.+)", block).group(1).strip()
    return source, SPDX.get(licence, licence)


def records(text):
    """Parses a NIST-format .rsp file.

    Args:
        text: contents of the file.

    Returns:
        List of records, each a dict of its "key = value" lines.
    """
    out, cur = [], {}
    for line in text.split("\n"):
        line = line.strip()
        if not line or line.startswith("#"):
            if cur:
                out.append(cur)
                cur = {}
            continue
        key, value = line.split(" = ", 1)
        cur[key] = value
    if cur:
        out.append(cur)
    return out


def signature(record, sig_first):
    """Cuts the signature out of a record's signed message.

    Args:
        record: a KAT record (mlen, msg, smlen, sm).
        sig_first: True if sm is signature || message, False if message || signature.

    Returns:
        The signature, in hexadecimal.

    Raises:
        ValueError: the signed message does not contain the record's message where expected.
    """
    mlen, smlen, sm, msg = int(record["mlen"]), int(record["smlen"]), record["sm"], record["msg"]
    siglen = smlen - mlen
    sig, rest = (sm[:2 * siglen], sm[2 * siglen:]) if sig_first else (sm[2 * mlen:], sm[:2 * mlen])
    if rest.lower() != msg.lower():
        raise ValueError(f"count {record['count']}: the message is not where expected in sm")
    return sig


def main():
    """Generates, checks and converts the KATs.

    Returns:
        Process exit status: 0, or 1 if an output does not match liboqs's hash.
    """
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    source_arg = ap.add_mutually_exclusive_group(required=True)
    source_arg.add_argument("--kat-sig", help="liboqs's kat_sig, built from --liboqs")
    source_arg.add_argument("--outputs", help="directory of saved kat_sig outputs")
    ap.add_argument("--liboqs", required=True, help="liboqs checkout")
    ap.add_argument("--out", default="tests/vectors/components")
    args = ap.parse_args()

    with open(os.path.join(args.liboqs, "tests", "KATs", "sig", "kats.json"),
              encoding="ascii") as f:
        expected = json.load(f)
    liboqs_commit = commit(args.liboqs)
    os.makedirs(os.path.join(args.out, "nist_kat"), exist_ok=True)

    for name, file_name, scheme, sig_first, count in KATS:
        if args.kat_sig:
            out = subprocess.run([args.kat_sig, name, "--all"], check=True,
                                 capture_output=True).stdout
        else:
            with open(os.path.join(args.outputs, f"{name}.rsp"), "rb") as f:
                out = f.read()
        digest = hashlib.sha256(out).hexdigest()
        if digest != expected[name]["all"]:
            print(f"{name}: kat_sig output does not match liboqs's KAT hash", file=sys.stderr)
            return 1
        source, licence = upstream(args.liboqs, scheme)
        recs = records(out.decode("ascii"))
        lines = [f"# SPDX-License-Identifier: {licence}",
                 f"# {name} known-answer tests (NIST PQCgenKAT_sign procedure), generated by",
                 "# tests/kat_sig.c of liboqs and converted by scripts/vectors/nist_kat_sig.py.",
                 "# Do not edit.",
                 f"# liboqs: {LIBOQS_URL}/tree/{liboqs_commit}",
                 f"# implementation: {source} ({licence})",
                 f"# liboqs check: the output's SHA-256 {digest} equals \"all\" for {name}",
                 "# in tests/KATs/sig/kats.json",
                 f"# {name} verify: the first {count} of {len(recs)} vectors",
                 "", f"component = {name}", "operation = verify", ""]
        for r in recs[:count]:
            lines += [f"tcId = {r['count']}", f"pk = {r['pk']}", f"msg = {r['msg']}",
                      f"sig = {signature(r, sig_first)}", "result = valid", ""]
        with open(os.path.join(args.out, "nist_kat", f"{file_name}_verify.rsp"), "w",
                  encoding="ascii") as f:
            f.write("\n".join(lines))
        print(f"{name}: {count} vectors, matches liboqs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
