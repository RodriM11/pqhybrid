# SPDX-License-Identifier: Apache-2.0
"""Tests of scripts/run_valgrind.py."""

import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SPEC = importlib.util.spec_from_file_location(
    "run_valgrind", os.path.join(ROOT, "scripts", "run_valgrind.py"))
rv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rv)


def test(name, command, labels=None, skip=None, env=None):
    """Builds one entry of ctest --show-only=json-v1.

    Args:
        name: test name.
        command: command list.
        labels: LABELS property, or None.
        skip: SKIP_RETURN_CODE property, or None.
        env: ENVIRONMENT property, or None.

    Returns:
        The entry.
    """
    props = []
    if labels is not None:
        props.append({"name": "LABELS", "value": labels})
    if skip is not None:
        props.append({"name": "SKIP_RETURN_CODE", "value": skip})
    if env is not None:
        props.append({"name": "ENVIRONMENT", "value": env})
    return {"name": name, "command": command, "properties": props}


class RunValgrindTest(unittest.TestCase):
    """Choosing the tests to run under Valgrind."""

    def setUp(self):
        """A build directory and the tests CTest would list in it."""
        self.build = os.path.join(ROOT, "build-test-run-valgrind")
        exe = os.path.join(self.build, "tests", "t")
        self.tests = [
            test("hybrid", [exe]),
            test("comp_sig_ML_DSA_65", [exe, "ML-DSA-65"], ["component", "representative"], 77),
            test("comp_sig_ML_DSA_44", [exe, "ML-DSA-44"], ["component"], 77),
            test("generator", ["/usr/bin/python3", "-m", "unittest"]),
            test("with_env", [exe, "x"], env=["PQH_X=1"]),
        ]

    def test_selection(self):
        """Non-component and representative tests are chosen; other component tests and
        programs outside the build are not."""
        names = [e[0] for e in rv.selected(self.tests, self.build, None)]
        self.assertEqual(names, ["hybrid", "comp_sig_ML_DSA_65", "with_env"])

    def test_only_label(self):
        """--only-label keeps only the tests carrying the label."""
        names = [e[0] for e in rv.selected(self.tests, self.build, "representative")]
        self.assertEqual(names, ["comp_sig_ML_DSA_65"])

    def test_environment_and_skip(self):
        """The test's environment is applied, quick mode is set, and the skip code is kept."""
        entries = {e[0]: e for e in rv.selected(self.tests, self.build, None)}
        self.assertEqual(entries["with_env"][3]["PQH_X"], "1")
        self.assertEqual(entries["with_env"][3]["PQH_TEST_QUICK"], "1")
        self.assertEqual(entries["comp_sig_ML_DSA_65"][4], 77)
        self.assertEqual(entries["hybrid"][4], -1)


if __name__ == "__main__":
    unittest.main()
