# SPDX-License-Identifier: Apache-2.0
"""Tests of scripts/check_docs.py, the check that every function has a description.

Each test writes small C or Python sources into a temporary directory and runs the checker's
entry point on them, comparing the reported functions.
"""

import contextlib
import io
import os
import shutil
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "scripts"))
import check_docs  # noqa: E402


class CheckDocsTest(unittest.TestCase):
    """Reports of check_docs.main() on fixture files."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="pqh-docs-")

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def check(self, files):
        """Writes {name: content} and returns (exit code, names reported)."""
        paths = []
        for name, content in files.items():
            path = os.path.join(self.dir, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(textwrap.dedent(content))
            paths.append(path)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            ret = check_docs.main(paths)
        names = [line.split(": ")[1] for line in out.getvalue().splitlines() if ": no desc" in line]
        return ret, sorted(names)

    def test_c_definitions(self):
        """A definition needs a comment directly above it; main is exempt."""
        ret, names = self.check({"a.c": """
            /* Documented. */
            static int good(int x) {
                return x;
            }

            static int bad(int x,
                           int y) {
                return x + y;
            }

            int main(void) {
                return 0;
            }
            """})
        self.assertEqual((ret, names), (1, ["bad"]))

    def test_c_header_declarations(self):
        """Header declarations need a comment, which may cover a group; a definition is covered
        by its documented declaration."""
        ret, names = self.check({
            "a.h": """
                #include <stddef.h>

                /* Group of three. */
                int f1(void);
                int f2(void);
                int f3(void);

                int lonely(size_t n);
                """,
            "a.c": """
                int f1(void) {
                    return 1;
                }

                int lonely(size_t n) {
                    return (int)n;
                }

                static const int table[] = {
                    1, 2,
                };
                """})
        self.assertEqual((ret, names), (1, ["lonely", "lonely"]))

    def test_python(self):
        """Functions, methods and classes need docstrings, except setUp/tearDown."""
        ret, names = self.check({"a.py": '''
            """Module."""


            def good():
                """Documented."""


            def bad():
                return 1


            class C:
                def setUp(self):
                    pass
            '''})
        self.assertEqual((ret, names), (1, ["C", "bad"]))

    def test_clean(self):
        """Nothing to report: exit code 0."""
        ret, names = self.check({"a.c": "/* Documented. */\nvoid f(void) {\n}\n"})
        self.assertEqual((ret, names), (0, []))


if __name__ == "__main__":
    unittest.main()
