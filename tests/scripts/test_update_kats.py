# SPDX-License-Identifier: Apache-2.0
"""Tests of scripts/update_kats.py."""

import glob
import importlib.util
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SPEC = importlib.util.spec_from_file_location(
    "update_kats", os.path.join(ROOT, "scripts", "update_kats.py"))
uk = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(uk)

BUILD = """file = kem/c.rsp
alg = B
seed = 00
pk = 01
sk = 02
ct = 03
ss = 04

file = kem/c.rsp
alg = B
combiner = X
ss = 05

file = sig/s.rsp
alg = A
seed = 00
msg = 6d
ctx =
pk = 01
sk = 02
sig = 03
"""


class UpdateKatsTest(unittest.TestCase):
    """Merging the builds' entries into the committed files."""

    def test_committed_files(self):
        """The committed files are tests/kat_regression/{kem,sig}/*.rsp, and each parses, with
        an SPDX header and every block naming its algorithm."""
        self.assertEqual(uk.KATS, os.path.join(ROOT, "tests", "kat_regression"))
        paths = glob.glob(os.path.join(uk.KATS, "*", "*.rsp"))
        self.assertTrue(paths)
        for path in paths:
            self.assertIn(os.path.basename(os.path.dirname(path)), ("kem", "sig"))
            with open(path, encoding="utf-8") as f:
                text = f.read()
            self.assertTrue(text.startswith("# SPDX-License-Identifier: Apache-2.0\n"), path)
            self.assertTrue(uk.read_blocks(text), path)

    def test_build_entries(self):
        """A build's output is split by file and entry; the file key is removed."""
        entries = uk.entries_of_build(BUILD)
        self.assertEqual(sorted(entries), [("kem/c.rsp", "B", ""), ("kem/c.rsp", "B", "X"),
                                           ("sig/s.rsp", "A", "")])
        self.assertEqual(entries[("kem/c.rsp", "B", "X")], {"alg": "B", "combiner": "X",
                                                            "ss": "05"})
        self.assertEqual(entries[("sig/s.rsp", "A", "")]["ctx"], "")

    def test_merge_union(self):
        """Entries of every build appear once per file, the algorithm's own block before its
        combined ones, keys in a fixed order, an empty value without a trailing space."""
        one = uk.entries_of_build(BUILD)
        other = {("kem/c.rsp", "A", ""): {"ss": "09", "alg": "A"}}
        texts = uk.merge([("liboqs", one), ("openssl", {**other, **one})])
        self.assertEqual(sorted(texts), ["kem/c.rsp", "sig/s.rsp"])
        kem = texts["kem/c.rsp"]
        self.assertTrue(kem.startswith("# SPDX-License-Identifier: Apache-2.0\n"))
        self.assertEqual([b["alg"] + b.get("combiner", "") for b in uk.read_blocks(kem)],
                         ["A", "B", "BX"])
        self.assertIn("\nalg = B\nseed = 00\npk = 01\nsk = 02\nct = 03\nss = 04\n", kem)
        self.assertIn("\nctx =\npk = 01\n", texts["sig/s.rsp"])

    def test_merge_disagreement(self):
        """Two builds giving one entry different values fail, naming the builds and the
        values."""
        one = uk.entries_of_build(BUILD)
        changed = {k: dict(v) for k, v in one.items()}
        changed[("kem/c.rsp", "B", "")]["ct"] = "ff"
        with self.assertRaisesRegex(ValueError, "^B: liboqs and openssl give different ct$"):
            uk.merge([("liboqs", one), ("openssl", changed)])

    def test_malformed(self):
        """A line that is not "key = value", a repeated key, a block without alg, a block
        without its file and an entry given twice are refused."""
        for text in ("alg B\n", "alg = B\nalg = C\n", "pk = 01\n", "alg = B\n",
                     "file = kem/c.rsp\nalg = B\n\nfile = kem/c.rsp\nalg = B\n"):
            with self.assertRaises(ValueError, msg=text):
                uk.entries_of_build(text)

    def test_write_replaces(self):
        """Writing removes committed files no build produced any more."""
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "kem"))
            with open(os.path.join(d, "kem", "old.rsp"), "w", encoding="utf-8") as f:
                f.write("# old\n")
            texts = uk.merge([("liboqs", uk.entries_of_build(BUILD))])
            self.assertEqual(uk.write_files(texts, d), 2)
            self.assertEqual(sorted(os.path.relpath(p, d) for p in
                                    glob.glob(os.path.join(d, "*", "*.rsp"))),
                             ["kem/c.rsp", "sig/s.rsp"])

    def test_shares_the_backend_list(self):
        """The backends come from update_docs.py's reading of the CMake cache."""
        cache = "PQH_PQ_BACKEND:STRING=openssl\nPQH_PQ_BACKEND-STRINGS:INTERNAL=liboqs;openssl\n"
        self.assertEqual(uk.update_docs.pq_backends(cache), ["openssl", "liboqs"])


if __name__ == "__main__":
    unittest.main()
