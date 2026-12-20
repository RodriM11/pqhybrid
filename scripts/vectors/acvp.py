#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Imports NIST ACVP test vectors for pqhybrid's PQ components (docs/DESIGN.md, section 15.3).

Usage:
  python3 scripts/vectors/acvp.py <ACVP-Server checkout> [--out tests/vectors/components]

Reads gen-val/json-files/ of a checkout of https://github.com/usnistgov/ACVP-Server and
writes one .rsp file per (operation, parameter set) into acvp/ under the output directory, in
the format read by tests/conformance/test_component_vectors.c. Each file starts with a header
recording the source URL, the upstream commit and the SHA-256 of the upstream files. The first
record names the component and the operation:

  keygen_from_seed   seed, pk, sk                 ML-KEM keyGen (seed = d || z), ML-DSA keyGen,
                                                  SLH-DSA keyGen (seed = SK.seed || SK.prf || PK.seed)
  decaps             sk, ct, ss, result           ML-KEM decapsulation (incl. implicit rejection)
  decaps_key_check   sk, result                   ML-KEM decapsulation-key check
  encaps_key_check   pk, result                   ML-KEM encapsulation-key check
  verify             pk, msg, ctx, sig, result    ML-DSA and SLH-DSA sigVer, pure, external interface

result is valid or invalid. Vectors that pqhybrid's component API cannot express are not
imported, and the header says which: ML-KEM encapsulation with a given m, ML-DSA signature
generation (pqhybrid signs hedged), and ML-DSA and SLH-DSA groups for the pre-hash variants or
the internal interface.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys

NOT_IMPORTED = [
    "ML-KEM-encapDecap-FIPS203 encapsulation groups: need encapsulation with a given m",
    "ML-DSA-sigGen-FIPS204: pqhybrid signs hedged, so signatures cannot be compared",
    "ML-DSA-sigVer-FIPS204 preHash and internal-interface groups: not pure ML-DSA",
    "SLH-DSA-sigGen-FIPS205: pqhybrid signs hedged, so signatures cannot be compared",
    "SLH-DSA-sigVer-FIPS205 preHash and internal-interface groups: not pure SLH-DSA",
]
SETS = ("ML-KEM-keyGen-FIPS203", "ML-KEM-encapDecap-FIPS203", "ML-DSA-keyGen-FIPS204",
        "ML-DSA-sigVer-FIPS204", "SLH-DSA-keyGen-FIPS205", "SLH-DSA-sigVer-FIPS205")


def load(base, name):
    """Loads one ACVP vector set.

    Args:
        base: path of gen-val/json-files.
        name: folder of the vector set, e.g. "ML-KEM-keyGen-FIPS203".

    Returns:
        (prompt, expected results, SHA-256 of prompt.json, SHA-256 of expectedResults.json),
        with the groups and tests of the expected results indexed by tgId and tcId.
    """
    out = []
    for f in ("prompt.json", "expectedResults.json"):
        with open(os.path.join(base, name, f), "rb") as fh:
            data = fh.read()
        out.append((json.loads(data), hashlib.sha256(data).hexdigest()))
    (prompt, h1), (expected, h2) = out
    exp = {g["tgId"]: {t["tcId"]: t for t in g["tests"]} for g in expected["testGroups"]}
    return prompt, exp, h1, h2


def records(prompt, exp):
    """Converts the groups of one vector set into records per (operation, parameter set).

    Args:
        prompt: the prompt document.
        exp: expected results indexed by tgId and tcId.

    Returns:
        {(operation, parameter set): [record]}, a record being a list of (key, value).
    """
    out = {}
    for g in prompt["testGroups"]:
        ps = g["parameterSet"]
        fn = g.get("function")
        algo = prompt["algorithm"]
        mode = prompt["mode"]
        for t in g["tests"]:
            e = exp[g["tgId"]][t["tcId"]]
            tc = ("tcId", f"{g['tgId']}.{t['tcId']}")
            if mode == "keyGen" and algo == "ML-KEM":
                rec = ("keygen_from_seed", [tc, ("seed", t["d"] + t["z"]), ("pk", e["ek"]),
                                            ("sk", e["dk"])])
            elif mode == "keyGen" and algo == "ML-DSA":
                rec = ("keygen_from_seed", [tc, ("seed", t["seed"]), ("pk", e["pk"]),
                                            ("sk", e["sk"])])
            elif mode == "keyGen" and algo == "SLH-DSA":
                rec = ("keygen_from_seed", [tc, ("seed", t["skSeed"] + t["skPrf"] + t["pkSeed"]),
                                            ("pk", e["pk"]), ("sk", e["sk"])])
            elif fn == "decapsulation":
                rec = ("decaps", [tc, ("sk", t["dk"]), ("ct", t["c"]), ("ss", e["k"]),
                                  ("result", "valid")])
            elif fn == "decapsulationKeyCheck":
                rec = ("decaps_key_check", [tc, ("sk", t["dk"]),
                                            ("result", "valid" if e["testPassed"] else "invalid")])
            elif fn == "encapsulationKeyCheck":
                rec = ("encaps_key_check", [tc, ("pk", t["ek"]),
                                            ("result", "valid" if e["testPassed"] else "invalid")])
            elif mode == "sigVer" and g.get("signatureInterface") == "external" and \
                    g.get("preHash") == "pure":
                rec = ("verify", [tc, ("pk", t["pk"]), ("msg", t["message"]),
                                  ("ctx", t["context"]), ("sig", t["signature"]),
                                  ("result", "valid" if e["testPassed"] else "invalid")])
            else:
                continue
            out.setdefault((rec[0], ps), []).append(rec[1])
    return out


def main(argv=None):
    """Command-line entry point: converts the ML-KEM and ML-DSA vector sets.

    Args:
        argv: command-line arguments; None for sys.argv.

    Returns:
        The exit code, 0.
    """
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("checkout", help="path to a checkout of usnistgov/ACVP-Server")
    ap.add_argument("--out", default=os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "tests/vectors/components"))
    args = ap.parse_args(argv)
    commit = subprocess.run(["git", "-C", args.checkout, "rev-parse", "HEAD"], check=True,
                            capture_output=True, text=True).stdout.strip()
    base = os.path.join(args.checkout, "gen-val", "json-files")
    out_dir = os.path.join(args.out, "acvp")
    os.makedirs(out_dir, exist_ok=True)
    for name in SETS:
        prompt, exp, h1, h2 = load(base, name)
        for (operation, ps), recs in sorted(records(prompt, exp).items()):
            lines = [
                "# SPDX-License-Identifier: Apache-2.0",
                "# NIST ACVP test vectors (NIST; not subject to copyright in the United States),",
                "# converted by scripts/vectors/acvp.py. Do not edit.",
                f"# source: https://github.com/usnistgov/ACVP-Server/tree/{commit}/gen-val/json-files/{name}",
                f"# commit: {commit}",
                f"# sha256: prompt.json {h1}",
                f"# sha256: expectedResults.json {h2}",
                f"# {ps} {operation}: {len(recs)} vectors",
            ]
            lines += [f"# not imported: {n}" for n in NOT_IMPORTED if n.startswith(name)]
            lines += ["", f"component = {ps}", f"operation = {operation}", ""]
            for r in recs:
                lines += [f"{k} = {v}" for k, v in r] + [""]
            fname = f"{ps.lower().replace('-', '_')}_{operation}.rsp"
            with open(os.path.join(out_dir, fname), "w", encoding="utf-8") as f:
                f.write("\n".join(lines))
            print(f"{fname}: {len(recs)} records")
    return 0


if __name__ == "__main__":
    sys.exit(main())
