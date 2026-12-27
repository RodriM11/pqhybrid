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

BUILD = """file = kem/c/b-pqhybrid.rsp
algorithm = B
tcId = pqhybrid-0
keygen_rand = 00
pk = 01
sk = 02
encaps_rand = 03
ct = 04
ss = 05

file = kem/c/b-pqhybrid.rsp
algorithm = B
tcId = pqhybrid-X
combiner = X
ss = 06

file = sig/s/a-pqhybrid.rsp
algorithm = A
tcId = pqhybrid-0
keygen_rand = 00
pk = 01
sk = 02
msg = 6d
ctx =
sign_rand = 03
sig = 04
"""


class UpdateKatsTest(unittest.TestCase):
    """Merging the builds' records into the -pqhybrid.rsp files."""

    def test_committed_files(self):
        """The written files are tests/vectors/{kem,sig}/<construction>/<name>-pqhybrid.rsp; each
        parses, starts with an SPDX header, names its algorithm, and has a record with
        randomness first."""
        self.assertEqual(uk.VECTORS, os.path.join(ROOT, "tests", "vectors"))
        paths = glob.glob(os.path.join(uk.VECTORS, "*", "*", "*" + uk.SUFFIX))
        self.assertTrue(paths)
        for path in paths:
            self.assertIn(os.path.basename(os.path.dirname(os.path.dirname(path))), ("kem", "sig"))
            with open(path, encoding="utf-8") as f:
                text = f.read()
            self.assertTrue(text.startswith("# SPDX-License-Identifier: Apache-2.0\n"), path)
            blocks = uk.read_blocks(text)
            self.assertIn("algorithm", blocks[0], path)
            self.assertIn("keygen_rand", blocks[1], path)

    def test_build_records(self):
        """A build's output is split by file and tcId; file and algorithm leave the record."""
        records = uk.records_of_build(BUILD)
        self.assertEqual(sorted(records), [("kem/c/b-pqhybrid.rsp", "pqhybrid-0"),
                                           ("kem/c/b-pqhybrid.rsp", "pqhybrid-X"),
                                           ("sig/s/a-pqhybrid.rsp", "pqhybrid-0")])
        self.assertEqual(records[("kem/c/b-pqhybrid.rsp", "pqhybrid-X")],
                         ("B", {"tcId": "pqhybrid-X", "combiner": "X", "ss": "06"}))
        self.assertEqual(records[("sig/s/a-pqhybrid.rsp", "pqhybrid-0")][1]["ctx"], "")

    def test_merge(self):
        """Records of every build appear once per file, after the header and the algorithm, the
        algorithm's own record first; an empty value has no trailing space; algorithms whose
        specification gives the randomness are left out."""
        one = uk.records_of_build(BUILD)
        texts = uk.merge([("liboqs", one), ("openssl", one)])
        self.assertEqual(sorted(texts), ["kem/c/b-pqhybrid.rsp", "sig/s/a-pqhybrid.rsp"])
        kem = texts["kem/c/b-pqhybrid.rsp"]
        self.assertTrue(kem.startswith("# SPDX-License-Identifier: Apache-2.0\n"))
        blocks = uk.read_blocks(kem)
        self.assertEqual(blocks[0], {"algorithm": "B"})
        self.assertEqual([b["tcId"] for b in blocks[1:]], ["pqhybrid-0", "pqhybrid-X"])
        self.assertIn("\nctx =\nsign_rand = 03\n", texts["sig/s/a-pqhybrid.rsp"])
        self.assertEqual(sorted(uk.merge([("liboqs", one)], skip={"B"})), ["sig/s/a-pqhybrid.rsp"])

    def test_merge_disagreement(self):
        """Two builds writing one record differently fail, naming the builds and the fields."""
        one = uk.records_of_build(BUILD)
        other = {k: (n, dict(r)) for k, (n, r) in one.items()}
        other[("kem/c/b-pqhybrid.rsp", "pqhybrid-0")][1]["ct"] = "ff"
        with self.assertRaisesRegex(ValueError, "liboqs and openssl write different ct$"):
            uk.merge([("liboqs", one), ("openssl", other)])

    def test_malformed(self):
        """A line without "=", a repeated key, a block without file, algorithm or tcId, and a
        record given twice are refused."""
        for text in ("pk 01\n", "tcId = 0\ntcId = 1\n", "algorithm = B\ntcId = 0\n",
                     "file = f\nalgorithm = B\ntcId = 0\n\nfile = f\nalgorithm = B\ntcId = 0\n"):
            with self.assertRaises(ValueError, msg=text):
                uk.records_of_build(text)

    def test_published(self):
        """An imported file with a record with randomness covers its algorithm; one without, or
        a -pqhybrid.rsp file, does not."""
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "kem", "c"))
            files = {"with.rsp": "algorithm = W\n\ntcId = 0\nkeygen_rand = 00\npk = 01\n",
                     "without.rsp": "algorithm = V\n\ntcId = 0\npk = 01\n",
                     "p" + uk.SUFFIX: "algorithm = P\n\ntcId = 0\nkeygen_rand = 00\n"}
            for name, text in files.items():
                with open(os.path.join(d, "kem", "c", name), "w", encoding="utf-8") as f:
                    f.write(text)
            self.assertEqual(uk.published(d), {"W"})

    def test_write_replaces(self):
        """Writing removes the -pqhybrid.rsp files no build writes any more, and keeps the
        imported ones."""
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "kem", "old"))
            for name in ("gone" + uk.SUFFIX, "imported.rsp"):
                with open(os.path.join(d, "kem", "old", name), "w", encoding="utf-8") as f:
                    f.write("# x\n")
            texts = uk.merge([("liboqs", uk.records_of_build(BUILD))])
            self.assertEqual(uk.write_files(texts, d), 2)
            self.assertEqual(sorted(os.path.relpath(p, d) for p in
                                    glob.glob(os.path.join(d, "*", "*", "*.rsp"))),
                             ["kem/c/b-pqhybrid.rsp", "kem/old/imported.rsp",
                              "sig/s/a-pqhybrid.rsp"])

    def test_shares_the_backend_list(self):
        """The backends come from update_docs.py's reading of the CMake cache."""
        cache = "PQH_PQ_BACKEND:STRING=openssl\nPQH_PQ_BACKEND-STRINGS:INTERNAL=liboqs;openssl\n"
        self.assertEqual(uk.update_docs.pq_backends(cache), ["openssl", "liboqs"])


if __name__ == "__main__":
    unittest.main()
