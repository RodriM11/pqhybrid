# SPDX-License-Identifier: Apache-2.0
"""Tests of scripts/check_docs.py, the check that every function is documented.

Each test writes small C or Python sources into a temporary directory and runs the checker's
entry point on them, comparing the problems reported.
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
        """Writes fixture files and runs the checker on them.

        Args:
            files: {file name: content}; the content is dedented.

        Returns:
            (exit code, sorted "function: problem" strings reported).
        """
        paths = []
        for name, content in files.items():
            path = os.path.join(self.dir, name)
            with open(path, "w", encoding="utf-8") as f:
                f.write(textwrap.dedent(content))
            paths.append(path)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            ret = check_docs.main(paths)
        problems = [line.split(": ", 1)[1] for line in out.getvalue().splitlines()
                    if os.path.basename(line.split(":", 1)[0]) in files]
        return ret, sorted(problems)

    def test_c_definitions(self):
        """A definition needs a comment with each parameter and its result; main is exempt."""
        ret, problems = self.check({"a.c": """
            /**
             * Documented.
             *
             * @param x input
             * @param[out] y output
             * @return the sum
             */
            static int good(int x, int *y) {
                return x + *y;
            }

            /* No parameter documented. */
            static int partial(int x,
                               const char *name) {
                return x;
            }

            static void bare(void) {
            }

            int main(void) {
                return 0;
            }
            """})
        self.assertEqual(ret, 1)
        self.assertEqual(problems, ["bare: no description", "partial: @param name missing",
                                    "partial: @param x missing", "partial: @return missing"])

    def test_c_parameter_forms(self):
        """Array and function-pointer parameters are recognised; void functions need no
        @return."""
        ret, problems = self.check({"a.c": """
            /**
             * Fills out.
             *
             * @param[out] out digest
             * @param source callback
             */
            void fill(uint8_t out[32], PQH_STATUS (*source)(uint8_t *, size_t)) {
            }
            """})
        self.assertEqual((ret, problems), (0, []))

    def test_c_header_declarations(self):
        """Header declarations need full documentation, which a comment may give for a group;
        a definition is covered by its documented declaration."""
        ret, problems = self.check({
            "a.h": """
                #include <stddef.h>

                /**
                 * Group of three.
                 *
                 * @param n a number
                 * @return a value
                 */
                int f1(size_t n);
                int f2(size_t n);
                int f3(size_t m);

                int lonely(size_t n);
                """,
            "a.c": """
                int f1(size_t n) {
                    return (int)n;
                }

                int lonely(size_t n) {
                    return (int)n;
                }

                static const int table[] = {
                    1, 2,
                };
                """})
        self.assertEqual(ret, 1)
        self.assertEqual(problems, ["f3: @param m missing", "lonely: no description",
                                    "lonely: no description"])

    def test_c_result_type_on_its_own_line(self):
        """A declaration whose result type clang-format put on the line before its name is
        documented by the comment above the result type; an undocumented one is reported."""
        ret, problems = self.check({
            "b.h": """
                /**
                 * Documented.
                 *
                 * @param n a number
                 */
                PQH_INTERNAL void
                documented(size_t n);

                PQH_INTERNAL int
                bare(size_t n);
                """})
        self.assertEqual(ret, 1)
        self.assertEqual(problems, ["bare: no description"])

    def test_python(self):
        """Functions need Args: entries and Returns: when they return a value; classes a
        docstring; setUp/tearDown are exempt."""
        ret, problems = self.check({"a.py": '''
            """Module."""


            def good(a, *rest, **kw):
                """Documented.

                Args:
                    a: first.
                    *rest: others.
                    **kw: options.

                Returns:
                    A value.
                """
                return a


            def no_returns(a):
                """Missing parts."""
                return a


            def bare():
                return 1


            class C:
                def setUp(self):
                    pass

                def method(self):
                    """Nothing to document beyond this."""
            '''})
        self.assertEqual(ret, 1)
        self.assertEqual(problems, ["C: no description", "bare: no description",
                                    "no_returns: Returns: missing",
                                    "no_returns: argument a not in Args:"])

    def test_clean(self):
        """Nothing to report: exit code 0."""
        ret, problems = self.check({"a.c": "/** Documented. */\nvoid f(void) {\n}\n"})
        self.assertEqual((ret, problems), (0, []))


if __name__ == "__main__":
    unittest.main()
