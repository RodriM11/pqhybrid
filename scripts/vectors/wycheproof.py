#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Imports Wycheproof test vectors for pqhybrid's classical components (docs/DESIGN.md,
section 15.3).

Usage:
  python3 scripts/vectors/wycheproof.py <wycheproof checkout> [--out tests/vectors/components]

Reads JSON files from testvectors_v1/ of a checkout of https://github.com/C2SP/wycheproof and
writes one .rsp file per JSON file into wycheproof/ under the output directory. Each .rsp file
starts with a header recording the source URL, the upstream commit and the SHA-256 of the
upstream file. Records are `key = value` lines separated by blank lines; the first record names
the component and the operation:

  component = X25519            component name, as in components.def
  operation = decaps | verify

  decaps records:  tcId, sk, ct, ss, result      (ct is the peer's public key)
  verify records:  tcId, pk, msg, sig, result

result is valid, invalid or acceptable (either outcome allowed, but a success must give the
expected shared secret). Vectors that pqhybrid's fixed-size encodings cannot express (such as
compressed points or private keys longer than the curve order) are skipped; the header counts
them by reason.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys

SOURCES = [
    # JSON file, component, operation, private key length (ECDH), public key length
    ("x25519_test.json", "X25519", "decaps", 32, 32),
    ("x448_test.json", "X448", "decaps", 56, 56),
    ("ecdh_secp256r1_ecpoint_test.json", "ECDH-P256", "decaps", 32, 65),
    ("ecdh_secp384r1_ecpoint_test.json", "ECDH-P384", "decaps", 48, 97),
    ("ecdsa_secp256r1_sha256_test.json", "ECDSA-P256-SHA256", "verify", 0, 65),
    ("ecdsa_secp384r1_sha384_test.json", "ECDSA-P384-SHA384", "verify", 0, 97),
    ("ed25519_test.json", "Ed25519", "verify", 0, 32),
]


def fixed_scalar(hex_value, length):
    """A big-endian scalar re-encoded with a fixed length.

    Args:
        hex_value: the scalar in hexadecimal, possibly with leading zeros.
        length: the length wanted, in bytes.

    Returns:
        The scalar as hexadecimal of exactly `length` bytes, or None if it does not fit.
    """
    raw = bytes.fromhex(hex_value).lstrip(b"\0")
    if len(raw) > length:
        return None
    return (b"\0" * (length - len(raw)) + raw).hex()


def convert(path, component, operation, sk_len, pk_len):
    """Converts one Wycheproof JSON file into .rsp records.

    Args:
        path: the JSON file.
        component: pqhybrid component name, written in the first record.
        operation: "decaps" or "verify".
        sk_len: private-key length (decaps); for ECDH, the scalar length.
        pk_len: public-key length; vectors with another length are skipped.

    Returns:
        (the file's bytes, the parsed document, the records, {reason: number skipped}).
    """
    with open(path, "rb") as f:
        data = f.read()
    doc = json.loads(data)
    records, skipped = [], {}

    def skip(reason):
        """Counts a skipped vector.

        Args:
            reason: why the vector cannot be expressed.
        """
        skipped[reason] = skipped.get(reason, 0) + 1

    for group in doc["testGroups"]:
        for t in group["tests"]:
            if operation == "decaps":
                if len(t["public"]) // 2 != pk_len:
                    skip("public key not in the fixed-size encoding (e.g. compressed point)")
                    continue
                if pk_len != sk_len:  # ECDH: private key as a fixed-length scalar
                    sk = fixed_scalar(t["private"], sk_len)
                    if sk is None:
                        skip("private key longer than the scalar length")
                        continue
                else:
                    sk = t["private"]
                    if len(sk) // 2 != sk_len:
                        skip("private key of the wrong length")
                        continue
                records.append([("tcId", t["tcId"]), ("sk", sk), ("ct", t["public"]),
                                ("ss", t["shared"]), ("result", t["result"])])
            else:
                key = group["publicKey"]
                pk = key.get("uncompressed", key.get("pk"))
                if pk is None or len(pk) // 2 != pk_len:
                    skip("public key not in the fixed-size encoding")
                    continue
                records.append([("tcId", t["tcId"]), ("pk", pk), ("msg", t["msg"]),
                                ("sig", t["sig"]), ("result", t["result"])])
    return data, doc, records, skipped


def main(argv=None):
    """Command-line entry point: converts every file of SOURCES.

    Args:
        argv: command-line arguments; None for sys.argv.

    Returns:
        The exit code, 0.
    """
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("checkout", help="path to a checkout of C2SP/wycheproof")
    ap.add_argument("--out", default=os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "tests/vectors/components"))
    args = ap.parse_args(argv)
    commit = subprocess.run(["git", "-C", args.checkout, "rev-parse", "HEAD"], check=True,
                            capture_output=True, text=True).stdout.strip()
    out_dir = os.path.join(args.out, "wycheproof")
    os.makedirs(out_dir, exist_ok=True)
    for name, component, operation, sk_len, pk_len in SOURCES:
        src = os.path.join(args.checkout, "testvectors_v1", name)
        data, doc, records, skipped = convert(src, component, operation, sk_len, pk_len)
        lines = [
            "# SPDX-License-Identifier: Apache-2.0",
            "# Wycheproof test vectors (Project Wycheproof, C2SP; Apache-2.0),",
            "# converted by scripts/vectors/wycheproof.py. Do not edit.",
            f"# source: https://github.com/C2SP/wycheproof/blob/{commit}/testvectors_v1/{name}",
            f"# commit: {commit}",
            f"# sha256: {hashlib.sha256(data).hexdigest()}",
            f"# algorithm: {doc['algorithm']}, {doc['numberOfTests']} tests upstream, "
            f"{len(records)} converted",
        ]
        for reason, n in sorted(skipped.items()):
            lines.append(f"# skipped: {n}: {reason}")
        lines += ["", f"component = {component}", f"operation = {operation}", ""]
        for r in records:
            lines += [f"{k} = {v}" for k, v in r] + [""]
        dst = os.path.join(out_dir, name.replace(".json", ".rsp"))
        with open(dst, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        print(f"{dst}: {len(records)} records, {sum(skipped.values())} skipped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
