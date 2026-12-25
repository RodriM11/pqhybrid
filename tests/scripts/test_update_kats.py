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
    """Where the values of each PQ backend go."""

    def test_values_path(self):
        """One file per backend, under tests/kat_regression/, named after the backend; the
        files of the backends CMake offers exist."""
        self.assertEqual(uk.values_path("liboqs"),
                         os.path.join(ROOT, "tests", "kat_regression", "liboqs.txt"))
        for backend in ("liboqs", "openssl"):
            self.assertTrue(os.path.isfile(uk.values_path(backend)), backend)

    def test_shares_the_backend_list(self):
        """The backends come from update_docs.py's reading of the CMake cache."""
        cache = "PQH_PQ_BACKEND:STRING=openssl\nPQH_PQ_BACKEND-STRINGS:INTERNAL=liboqs;openssl\n"
        self.assertEqual(uk.update_docs.pq_backends(cache), ["openssl", "liboqs"])


if __name__ == "__main__":
    unittest.main()
