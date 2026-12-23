#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Computes known answers for the cfrg_hybrid_kems_12 construction (docs/DESIGN.md, section 15.3).

Usage:
  python3 scripts/vectors/cfrg_hybrid_kems_12.py [--out tests/vectors]

The draft (draft-irtf-cfrg-hybrid-kems-12) has no test vectors for these instances, so this script
computes them from its definitions, independently of the C code: ML-KEM with kyber-py (checked
against the NIST ACVP vectors), the elliptic curves with pyca/cryptography, SHAKE256 and SHA3-256
with hashlib. It writes:

  <out>/random_scalar/random_scalar.rsp
      RandomScalar for X25519, X448, ECDH-P256 and ECDH-P384: component, tcId, seed (seed_T),
      sk, pk; read by tests/hybrid/test_cfrg_hybrid_kems_12.c.
  <out>/kem/cfrg_hybrid_kems_12/<algorithm>.rsp
      one file per ML-KEM algorithm (seed key format): tcId, pk, sk (the seed), ct, ss; read by
      tests/hybrid/test_kem_vectors.c.

The HQC algorithms have no independent HQC implementation in Python; their combiner and key
format are checked by tests/hybrid/test_cfrg_hybrid_kems_12.c from the component outputs. Every
input (seeds, the ML-KEM encapsulation message, the ephemeral elliptic-curve keys) is
SHAKE256("pqhybrid:test-vectors:" || name || ":" || tcId || ":" || what), so the output does not
change between runs.
"""

import argparse
import hashlib
import os
import sys
from importlib import metadata

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, x448, x25519
from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024

VECTORS = 3

ML_KEM = {"ML_KEM_768": ML_KEM_768, "ML_KEM_1024": ML_KEM_1024}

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

# (name, PQ component, classical component, combiner), as in algorithms.yml.
ALGORITHMS = [
    (f"{pq_name}-{t_name}-{fw}", pq, t, fw)
    for pq_name, pq, pairs in (("MLKEM768", "ML_KEM_768", (("X25519", "X25519"),
                                                           ("P256", "ECDH_P256"))),
                               ("MLKEM1024", "ML_KEM_1024", (("X448", "X448"),
                                                             ("P384", "ECDH_P384"))))
    for t_name, t in pairs
    for fw in ("UG", "CG")
]

LABEL_PREFIX = b"pqhybrid:cfrg-hybrid-kems-12:"


def det(name, tc_id, what, length):
    """Returns deterministic test input bytes.

    Args:
        name: algorithm or component name.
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


def shared_secret(comp, sk, pk):
    """Computes a classical Diffie-Hellman shared secret.

    Args:
        comp: component identifier (a key of GROUPS).
        sk: private key bytes.
        pk: peer public key bytes.

    Returns:
        The XDH output, or the x-coordinate of the ECDH point.
    """
    if comp == "X25519":
        return x25519.X25519PrivateKey.from_private_bytes(sk).exchange(
            x25519.X25519PublicKey.from_public_bytes(pk))
    if comp == "X448":
        return x448.X448PrivateKey.from_private_bytes(sk).exchange(
            x448.X448PublicKey.from_public_bytes(pk))
    curve = GROUPS[comp][3]
    peer = ec.EllipticCurvePublicKey.from_encoded_point(curve, pk)
    return ec.derive_private_key(int.from_bytes(sk, "big"), curve).exchange(ec.ECDH(), peer)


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


def ephemeral(comp, data):
    """Turns test bytes into a valid classical private key.

    Args:
        comp: component identifier (a key of GROUPS).
        data: Nsk bytes.

    Returns:
        data for XDH; for ECDH, data reduced into [1, n - 1].
    """
    if GROUPS[comp][1] == "XDH":
        return data
    n = ORDERS[comp]
    return (int.from_bytes(data, "big") % (n - 1) + 1).to_bytes(GROUPS[comp][2], "big")


def hybrid_vector(name, pq, comp, framework, tc_id):
    """Computes one known answer of a seed-format ML-KEM algorithm.

    Args:
        name: algorithm name.
        pq: PQ component identifier (a key of ML_KEM).
        comp: classical component identifier (a key of GROUPS).
        framework: "UG" (universal combiner) or "CG" (C2PRI combiner).
        tc_id: vector number.

    Returns:
        A record: list of (key, hex value) for tcId, pk, sk, ct, ss.
    """
    kem = ML_KEM[pq]
    seed = det(name, tc_id, "seed", 64)
    prg = hashlib.shake_256(seed).digest(96)
    ek_pq, _dk_pq = kem.key_derive(prg[:64])
    dk_t, ek_t = random_scalar(comp, prg[64:])

    ss_pq, ct_pq = kem._encaps_internal(ek_pq, det(name, tc_id, "m", 32))
    eph = ephemeral(comp, det(name, tc_id, "ephemeral", GROUPS[comp][2]))
    ct_t = public_key(comp, eph)
    ss_t = shared_secret(comp, eph, ek_t)
    assert ss_t == shared_secret(comp, dk_t, ct_t)

    label = LABEL_PREFIX + name.encode()
    if framework == "UG":
        kdf_in = ss_pq + ss_t + ct_pq + ct_t + ek_pq + ek_t + label
    else:
        kdf_in = ss_pq + ss_t + ct_t + ek_t + label
    ss = hashlib.sha3_256(kdf_in).digest()
    return [("tcId", str(tc_id)), ("pk", (ek_pq + ek_t).hex()), ("sk", seed.hex()),
            ("ct", (ct_pq + ct_t).hex()), ("ss", ss.hex())]


def header(what):
    """Returns the comment lines common to every output file.

    Args:
        what: first line, saying what the file holds.

    Returns:
        List of comment lines (without "# ").
    """
    return [what, "Computed by scripts/vectors/cfrg_hybrid_kems_12.py. Do not edit.",
            f"kyber-py {metadata.version('kyber-py')}, "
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

    for name, pq, comp, framework in ALGORITHMS:
        records = [hybrid_vector(name, pq, comp, framework, i) for i in range(1, VECTORS + 1)]
        file_name = name.lower().replace("-", "_") + ".rsp"
        write(os.path.join(args.out, "kem", "cfrg_hybrid_kems_12", file_name),
              header(f"{name} known answers (draft-irtf-cfrg-hybrid-kems-12)."),
              [("algorithm", name)], records)
    return 0


if __name__ == "__main__":
    sys.exit(main())
