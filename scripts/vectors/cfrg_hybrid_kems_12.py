#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Computes the RandomScalar known answers of cfrg_hybrid_kems_12 (docs/DESIGN.md, section 15.3).

Usage:
  python3 scripts/vectors/cfrg_hybrid_kems_12.py [--out tests/vectors]

RandomScalar, the derivation of a classical private key from a seed that pqhybrid defines for
this construction (docs/constructions/kem/cfrg_hybrid_kems_12.md), is computed here from its
definition with hashlib (SHAKE256) and pyca/cryptography (the public keys). It writes
<out>/random_scalar/random_scalar.rsp, for X25519, X448, ECDH-P256 and ECDH-P384: component,
tcId, seed (seed_T), sk, pk; read by tests/hybrid/test_cfrg_hybrid_kems_12.c. Every seed is
SHAKE256("pqhybrid:test-vectors:" || component || ":" || tcId || ":seed_T"), so the output does
not change between runs. The algorithms' known answers are pqhybrid's (scripts/update_kats.py):
the draft publishes none.
"""

import argparse
import hashlib
import os
import sys
from importlib import metadata

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519

VECTORS = 3

# Component identifier -> (name used in the RandomScalar domain separator, kind, Nsk, curve).
GROUPS = {
    "X25519": ("X25519", "XDH", 32, None),
    "X448": ("X448", "XDH", 56, None),
    "ECDH_P256": ("ECDH-P256", "ECDH", 32, ec.SECP256R1()),
    "ECDH_P384": ("ECDH-P384", "ECDH", 48, ec.SECP384R1()),
}

ORDERS = {
    "ECDH_P256": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    "ECDH_P384": int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
                     "581A0DB248B0A77AECEC196ACCC52973", 16),
}

def det(name, tc_id, what, length):
    """Returns deterministic test input bytes.

    Args:
        name: component name.
        tc_id: vector number.
        what: which input (e.g. "seed").
        length: number of bytes.

    Returns:
        SHAKE256("pqhybrid:test-vectors:" || name || ":" || tc_id || ":" || what), length bytes.
    """
    data = f"pqhybrid:test-vectors:{name}:{tc_id}:{what}".encode()
    return hashlib.shake_256(data).digest(length)


def public_key(comp, sk):
    """Computes the public key of a classical private key.

    Args:
        comp: component identifier (a key of GROUPS).
        sk: private key bytes (XDH: the raw key; ECDH: the big-endian scalar).

    Returns:
        The public key: the XDH u-coordinate, or the uncompressed ECDH point.
    """
    if comp == "X25519":
        key = x25519.X25519PrivateKey.from_private_bytes(sk)
    elif comp == "X448":
        key = x448.X448PrivateKey.from_private_bytes(sk)
    else:
        key = ec.derive_private_key(int.from_bytes(sk, "big"), GROUPS[comp][3])
        return key.public_key().public_bytes(serialization.Encoding.X962,
                                             serialization.PublicFormat.UncompressedPoint)
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def random_scalar(comp, seed):
    """RandomScalar as pqhybrid defines it (docs/constructions/kem/cfrg_hybrid_kems_12.md).

    Args:
        comp: component identifier (a key of GROUPS).
        seed: seed_T, 32 bytes.

    Returns:
        (sk, pk). XDH: the first Nsk bytes of the stream; ECDH: the first Nsk-byte block c of
        the stream with 1 <= c < n, out of at most 256 blocks.

    Raises:
        ValueError: if no block out of 256 is in range.
    """
    assert len(seed) == 32
    name, kind, nsk, _ = GROUPS[comp]
    stream = hashlib.shake_256(b"pqhybrid:RandomScalar:" + name.encode() + seed).digest(256 * nsk)
    for block in range(256 if kind == "ECDH" else 1):
        sk = stream[block * nsk:(block + 1) * nsk]
        if kind == "XDH" or 1 <= int.from_bytes(sk, "big") < ORDERS[comp]:
            return sk, public_key(comp, sk)
    raise ValueError("no scalar in range")


def header(what):
    """Returns the comment lines common to every output file.

    Args:
        what: first line, saying what the file holds.

    Returns:
        List of comment lines (without "# ").
    """
    return [what, "Computed by scripts/vectors/cfrg_hybrid_kems_12.py. Do not edit.",
            f"cryptography {metadata.version('cryptography')}"]


def write(path, header_lines, first, records):
    """Writes one .rsp file.

    Args:
        path: output file.
        header_lines: comment lines (without "# ").
        first: first record, list of (key, value), or None.
        records: list of records, each a list of (key, value).
    """
    lines = ["# SPDX-License-Identifier: Apache-2.0"] + [f"# {h}" for h in header_lines] + [""]
    for r in ([first] if first else []) + records:
        lines += [f"{k} = {v}" for k, v in r] + [""]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="ascii") as f:
        f.write("\n".join(lines))


def main():
    """Writes the vector files.

    Returns:
        Process exit status.
    """
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default="tests/vectors")
    args = ap.parse_args()

    records = []
    for comp in GROUPS:
        for tc_id in range(1, VECTORS + 2):
            seed = det(comp, tc_id, "seed_T", 32)
            sk, pk = random_scalar(comp, seed)
            records.append([("component", GROUPS[comp][0]), ("tcId", str(tc_id)),
                            ("seed", seed.hex()), ("sk", sk.hex()), ("pk", pk.hex())])
    write(os.path.join(args.out, "random_scalar", "random_scalar.rsp"),
          header("RandomScalar known answers (cfrg_hybrid_kems_12)."), None, records)
    return 0


if __name__ == "__main__":
    sys.exit(main())
