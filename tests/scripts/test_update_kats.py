# SPDX-License-Identifier: Apache-2.0
"""Tests of scripts/update_kats.py."""

import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SPEC = importlib.util.spec_from_file_location(
    "update_kats", os.path.join(ROOT, "scripts", "update_kats.py"))
uk = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(uk)


class UpdateKatsTest(unittest.TestCase):
    """Merging the builds' entries into the one values file."""

    def test_values_file(self):
        """The committed file is tests/kat_regression/values.txt, and it parses."""
        self.assertEqual(uk.VALUES, os.path.join(ROOT, "tests", "kat_regression", "values.txt"))
        with open(uk.VALUES, encoding="utf-8") as f:
            self.assertTrue(uk.read_entries(f.read()))

    def test_merge_union(self):
        """Entries of every build appear once, sorted, after the header; an entry two builds
        share with the same value is kept."""
        text = uk.merge([("liboqs", {("B", "-"): "02", ("A", "X"): "01"}),
                         ("openssl", {("A", "X"): "01", ("C", "-"): "03"})])
        self.assertTrue(text.startswith(uk.HEADER))
        self.assertEqual(text[len(uk.HEADER):], "A X 01\nB - 02\nC - 03\n")
        self.assertEqual(uk.read_entries(text), {("A", "X"): "01", ("B", "-"): "02",
                                                 ("C", "-"): "03"})

    def test_merge_disagreement(self):
        """Two builds giving one entry different values fail, naming both."""
        with self.assertRaisesRegex(ValueError, "liboqs gives 01, openssl gives 02"):
            uk.merge([("liboqs", {("A", "-"): "01"}), ("openssl", {("A", "-"): "02"})])

    def test_malformed(self):
        """A line without three fields is refused."""
        with self.assertRaises(ValueError):
            uk.read_entries("A -\n")

    def test_shares_the_backend_list(self):
        """The backends come from update_docs.py's reading of the CMake cache."""
        cache = "PQH_PQ_BACKEND:STRING=openssl\nPQH_PQ_BACKEND-STRINGS:INTERNAL=liboqs;openssl\n"
        self.assertEqual(uk.update_docs.pq_backends(cache), ["openssl", "liboqs"])


if __name__ == "__main__":
    unittest.main()
