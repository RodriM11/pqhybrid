#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Imports NIST-format KAT files of pqhybrid's experimental PQ KEMs (docs/DESIGN.md, section 15.3).

Usage:
  python3 scripts/vectors/nist_kat.py --frodo <PQCrypto-LWEKE checkout> \\
      --ntru <NTRU checkout> --ntru-kats <dir> --liboqs <liboqs checkout> \\
      [--out tests/vectors/components]

Sources:
  FrodoKEM-976-AES, FrodoKEM-1344-AES: FrodoKEM/KAT/PQCkemKAT_{31296,43088}.rsp of
      https://github.com/microsoft/PQCrypto-LWEKE (the FrodoKEM team's implementation).
  NTRU-HPS-2048-677, NTRU-HPS-4096-821: the NTRU repository publishes its KAT generator but not
      its KAT files, so they are generated with the reference implementation of
      https://github.com/jschanck/ntru (the NTRU team's implementation):
          make -C <NTRU checkout>/ref-hps2048677 -f Makefile-NIST
          (cd <dir>/hps2048677 && <NTRU checkout>/ref-hps2048677/PQCgenKAT_kem)
      and the same for hps4096821; --ntru-kats is the <dir> holding hps2048677/ and hps4096821/.

Each file is checked against the SHA-256 that liboqs publishes for the algorithm's full KAT
(tests/KATs/kem/kats.json, key "all", computed over the KAT records without the file's header
comment), so the vectors are those of the submissions, which liboqs also reproduces. The first
VECTORS records of each file are written as decapsulation vectors (sk, ct, ss) to
nist_kat/<component>_decaps.rsp under the output directory, in the format read by
tests/conformance/test_component_vectors.c, with a header naming the source, its commit and the
SHA-256 values. The converted files keep their source's licence (MIT for FrodoKEM, CC0-1.0 for
NTRU).
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys

VECTORS = 5

# (component name, file name in the output, source, path within the source).
KATS = [
    ("FrodoKEM-976-AES", "frodokem_976_aes", "frodo", "FrodoKEM/KAT/PQCkemKAT_31296.rsp"),
    ("FrodoKEM-1344-AES", "frodokem_1344_aes", "frodo", "FrodoKEM/KAT/PQCkemKAT_43088.rsp"),
    ("NTRU-HPS-2048-677", "ntru_hps2048677", "ntru", "hps2048677/PQCkemKAT_1234.rsp"),
    ("NTRU-HPS-4096-821", "ntru_hps4096821", "ntru", "hps4096821/PQCkemKAT_1590.rsp"),
]

# SPDX identifier and owner of each source's licence, which the converted files keep.
LICENSES = {"frodo": ("MIT", "Microsoft Corporation, MIT"),
            "ntru": ("CC0-1.0", "the NTRU team, CC0-1.0")}

URLS = {"frodo": "https://github.com/microsoft/PQCrypto-LWEKE",
        "ntru": "https://github.com/jschanck/ntru",
        "liboqs": "https://github.com/open-quantum-safe/liboqs"}


def commit(checkout):
    """Returns the commit a git checkout is at.

    Args:
        checkout: path of the checkout.

    Returns:
        The full commit hash.
    """
    return subprocess.run(["git", "-C", checkout, "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True).stdout.strip()


def liboqs_hash(text):
    """Hashes a KAT file as liboqs's kats.json does.

    Args:
        text: contents of a NIST-format .rsp file.

    Returns:
        SHA-256 (hex) of the records without the leading comment and blank lines, ending in
        one newline.
    """
    lines = text.split("\n")
    while lines and (lines[0].startswith("#") or lines[0] == ""):
        lines.pop(0)
    while lines and lines[-1] == "":
        lines.pop()
    return hashlib.sha256(("\n".join(lines) + "\n").encode()).hexdigest()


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


def main():
    """Checks and converts the KAT files.

    Returns:
        Process exit status: 0, or 1 if a file does not match liboqs's hash.
    """
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--frodo", required=True)
    ap.add_argument("--ntru", required=True)
    ap.add_argument("--ntru-kats", required=True)
    ap.add_argument("--liboqs", required=True)
    ap.add_argument("--out", default="tests/vectors/components")
    args = ap.parse_args()

    with open(os.path.join(args.liboqs, "tests", "KATs", "kem", "kats.json"),
              encoding="ascii") as f:
        expected = json.load(f)
    roots = {"frodo": args.frodo, "ntru": args.ntru_kats}
    commits = {"frodo": commit(args.frodo), "ntru": commit(args.ntru),
               "liboqs": commit(args.liboqs)}
    os.makedirs(os.path.join(args.out, "nist_kat"), exist_ok=True)

    for name, file_name, source, path in KATS:
        with open(os.path.join(roots[source], path), encoding="ascii") as f:
            text = f.read()
        got = liboqs_hash(text)
        if got != expected[name]["all"]:
            print(f"{name}: {path} does not match liboqs's KAT hash", file=sys.stderr)
            return 1
        how = (f"{URLS['frodo']}/blob/{commits['frodo']}/{path}" if source == "frodo" else
               f"generated by PQCgenKAT_kem of {URLS['ntru']}/tree/{commits['ntru']}/ref-"
               f"{path.split('/')[0]}")
        spdx, owner = LICENSES[source]
        lines = [f"# SPDX-License-Identifier: {spdx}",
                 f"# {name} known-answer tests of its NIST submission ({owner}),",
                 "# converted by scripts/vectors/nist_kat.py. Do not edit.",
                 f"# source: {how}",
                 f"# commit: {commits[source]}",
                 f"# sha256: {os.path.basename(path)} {hashlib.sha256(text.encode()).hexdigest()}",
                 f"# liboqs check: equals \"all\" for {name} in tests/KATs/kem/kats.json of "
                 f"{URLS['liboqs']} at {commits['liboqs']}",
                 f"# {name} decaps: the first {VECTORS} of {len(records(text))} vectors",
                 "", f"component = {name}", "operation = decaps", ""]
        for r in records(text)[:VECTORS]:
            lines += [f"tcId = {r['count']}", f"sk = {r['sk']}", f"ct = {r['ct']}",
                      f"ss = {r['ss']}", "result = valid", ""]
        with open(os.path.join(args.out, "nist_kat", f"{file_name}_decaps.rsp"), "w",
                  encoding="ascii") as f:
            f.write("\n".join(lines))
        print(f"{name}: {VECTORS} vectors, matches liboqs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
