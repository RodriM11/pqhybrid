# SPDX-License-Identifier: Apache-2.0
"""Tests of scripts/update_kats.py."""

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

KEM_A = """file = kem/c/alg_a.rsp
algorithm = ALG-A
tcId = pqhybrid-0
pk = 01
sk = 02
ct = 03
ss = 04
"""
KEM_A_OTHER = KEM_A.replace("pk = 01", "pk = ff")
SIG_B = """file = sig/d/alg_b.rsp
algorithm = ALG-B
tcId = pqhybrid-0
pk = 01
sk = 02
msg = 61
ctx =
sig = 05
"""


class UpdateKatsTest(unittest.TestCase):
    """Selecting and rendering the missing known-answer files."""

    def test_read_blocks(self):
        """Blocks are split at empty lines; comments are skipped; empty values are kept;
        a line without "=" is rejected."""
        blocks = uk.read_blocks("# c\nalgorithm = X\n\ntcId = 1\nctx =\n")
        self.assertEqual(blocks, [[("algorithm", "X")], [("tcId", "1"), ("ctx", "")]])
        with self.assertRaises(ValueError):
            uk.read_blocks("no equals sign\n")

    def test_existing(self):
        """An algorithm is known by the first block of its file, per kind."""
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "kem", "c"))
            with open(os.path.join(d, "kem", "c", "x.rsp"), "w", encoding="utf-8") as f:
                f.write("# header\nalgorithm = ALG-A\n\ntcId = 1\npk = 00\n")
            self.assertEqual(uk.existing(d), {("kem", "ALG-A")})

    def test_missing_files(self):
        """Only algorithms without a file are written, each once, from the first build that
        has it; the record keeps its fields in order, without file and algorithm."""
        files = uk.missing_files([KEM_A + "\n" + SIG_B, KEM_A_OTHER], set())
        self.assertEqual(sorted(files), ["kem/c/alg_a.rsp", "sig/d/alg_b.rsp"])
        a = files["kem/c/alg_a.rsp"]
        self.assertIn("algorithm = ALG-A\n\ntcId = pqhybrid-0\npk = 01\nsk = 02\n", a)
        self.assertNotIn("file =", a)
        self.assertIn("ctx = \n", files["sig/d/alg_b.rsp"])
        self.assertEqual(uk.missing_files([KEM_A], {("kem", "ALG-A")}), {})
        self.assertEqual(sorted(uk.missing_files([KEM_A], {("sig", "ALG-A")})),
                         ["kem/c/alg_a.rsp"])

    def test_missing_files_malformed(self):
        """A block without its file or algorithm is rejected."""
        with self.assertRaises(ValueError):
            uk.missing_files(["algorithm = X\npk = 01\n"], set())

    def test_rendered_file_reads_back(self):
        """A written file names its algorithm in its first block, so a later run skips it."""
        text = uk.missing_files([KEM_A], set())["kem/c/alg_a.rsp"]
        blocks = uk.read_blocks(text)
        self.assertEqual(blocks[0], [("algorithm", "ALG-A")])
        self.assertEqual(blocks[1][0], ("tcId", "pqhybrid-0"))


if __name__ == "__main__":
    unittest.main()
