# SPDX-License-Identifier: Apache-2.0
"""Tests of scripts/update_docs.py."""

import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SPEC = importlib.util.spec_from_file_location(
    "update_docs", os.path.join(ROOT, "scripts", "update_docs.py"))
ud = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ud)

CACHE = """# This is the CMakeCache file.
//Backend of PQ components: liboqs or openssl
PQH_PQ_BACKEND:STRING=liboqs
//STRINGS property for variable: PQH_PQ_BACKEND
PQH_PQ_BACKEND-STRINGS:INTERNAL=liboqs;openssl
"""


class UpdateDocsTest(unittest.TestCase):
    """Reading the PQ backends from a CMake cache."""

    def test_cache_value(self):
        """Entries are found by name, whatever their type; comments and absent names give
        None."""
        self.assertEqual(ud.cache_value(CACHE, "PQH_PQ_BACKEND"), "liboqs")
        self.assertEqual(ud.cache_value(CACHE, "PQH_PQ_BACKEND-STRINGS"), "liboqs;openssl")
        self.assertIsNone(ud.cache_value(CACHE, "PQH_NONE"))

    def test_backends_current_first(self):
        """The build's own backend comes first, then the others offered, each once."""
        self.assertEqual(ud.pq_backends(CACHE), ["liboqs", "openssl"])
        other = CACHE.replace("BACKEND:STRING=liboqs", "BACKEND:STRING=openssl")
        self.assertEqual(ud.pq_backends(other), ["openssl", "liboqs"])
        three = CACHE.replace("liboqs;openssl", "liboqs;openssl;newbackend")
        self.assertEqual(ud.pq_backends(three), ["liboqs", "openssl", "newbackend"])

    def test_no_strings_property(self):
        """Without the STRINGS property, only the build's own backend is used; without the
        option, the script stops."""
        self.assertEqual(ud.pq_backends("PQH_PQ_BACKEND:STRING=liboqs\n"), ["liboqs"])
        with self.assertRaises(SystemExit):
            ud.pq_backends("")


if __name__ == "__main__":
    unittest.main()
