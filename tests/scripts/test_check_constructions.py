# SPDX-License-Identifier: Apache-2.0
"""Tests of scripts/check_constructions.py."""

import importlib.util
import os
import shutil
import stat
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SPEC = importlib.util.spec_from_file_location(
    "check_constructions", os.path.join(ROOT, "scripts", "check_constructions.py"))
cc = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cc)

TEMPLATE = """# T

## Specification

## Testing

## Algorithms

<!-- BEGIN GENERATED ALGORITHMS -->
<!-- END GENERATED ALGORITHMS -->
"""


class CheckConstructionsTest(unittest.TestCase):
    """Checks of construction documents in a temporary tree."""

    def setUp(self):
        """Creates a tree with a template, one construction and a fake pqh_info."""
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, "docs", "constructions"))
        os.makedirs(os.path.join(self.root, "src", "kem", "demo"))
        with open(os.path.join(self.root, "src", "kem", "demo", "construction.def"), "w") as f:
            f.write("/* */\n")
        self.write("TEMPLATE.md", TEMPLATE)
        self.info = os.path.join(self.root, "pqh_info")
        with open(self.info, "w") as f:
            f.write("#!/bin/sh\necho \"| $2 | table |\"\n")
        os.chmod(self.info, os.stat(self.info).st_mode | stat.S_IEXEC)

    def tearDown(self):
        """Removes the temporary tree."""
        shutil.rmtree(self.root)

    def write(self, name, text):
        """Writes a document under docs/constructions.

        Args:
            name: file name.
            text: content.
        """
        with open(os.path.join(self.root, "docs", "constructions", name), "w") as f:
            f.write(text)

    def test_missing_document(self):
        """A construction without a document is reported."""
        self.assertIn("missing", cc.check(self.root, None, False)[0])

    def test_sections_must_match(self):
        """A document must have the template's sections, in order."""
        self.write("demo.md", TEMPLATE.replace("## Testing\n", ""))
        self.assertIn("differ from the template", cc.check(self.root, None, False)[0])

    def test_generated_section(self):
        """The generated section is checked against pqh_info and fixed with --fix."""
        self.write("demo.md", TEMPLATE)
        self.assertIn("out of date", cc.check(self.root, self.info, False)[0])
        self.assertEqual(cc.check(self.root, self.info, True), [])
        self.assertEqual(cc.check(self.root, self.info, False), [])
        with open(os.path.join(self.root, "docs", "constructions", "demo.md")) as f:
            self.assertIn("| demo | table |", f.read())


if __name__ == "__main__":
    unittest.main()
