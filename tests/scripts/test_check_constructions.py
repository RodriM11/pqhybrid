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

## Encodings

<!-- BEGIN GENERATED LAYOUTS -->
<!-- END GENERATED LAYOUTS -->

## Testing

## Algorithms

<!-- BEGIN GENERATED ALGORITHMS -->
<!-- END GENERATED ALGORITHMS -->
"""


# What the fake pqh_info prints for --layouts: a two-component algorithm whose secret key is
# pqhybrid-defined, and whose shared secret is a single combined part.
LAYOUT = ("DEMO\tpublic key\t0\tA\tek\t10\n"
          "DEMO\tpublic key\t0\tB\tpk\t2\n"
          "DEMO\tshared secret\t0\t-\tss\t4\n"
          "DEMO\tsecret key\t1\tA\tdk\t3\n"
          "DEMO\tsecret key\t1\tB\tsk\t2\n")

DIAGRAM = """```text
DEMO
               ┌─ A ──────────────┬─ B ───────────────┐
public key     │ ek  10 B  [0–9]  │ pk  2 B  [10–11]  │ = 12 B
shared secret  │ ss  4 B  [0–3]                       │ = 4 B
secret key *   │ dk  3 B  [0–2]   │ sk  2 B  [3–4]    │ = 5 B
               └──────────────────┴───────────────────┘
* pqhybrid-defined
```"""


class CheckConstructionsTest(unittest.TestCase):
    """Checks of construction documents in a temporary tree."""

    def setUp(self):
        """Creates a tree with a template, one construction and a fake pqh_info."""
        self.root = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.root, "docs", "constructions", "kem"))
        os.makedirs(os.path.join(self.root, "docs", "constructions", "sig"))
        os.makedirs(os.path.join(self.root, "src", "kem", "demo"))
        with open(os.path.join(self.root, "src", "kem", "demo", "construction.def"), "w") as f:
            f.write("/* */\n")
        with open(os.path.join(self.root, "docs", "constructions", "TEMPLATE.md"), "w") as f:
            f.write(TEMPLATE)
        self.info = os.path.join(self.root, "pqh_info")
        with open(self.info, "w") as f:
            f.write("#!/bin/sh\n"
                    "if [ \"$1\" = --layouts ]; then printf '%s' \"$LAYOUT\"; "
                    "else echo \"| $2 | table |\"; fi\n")
        os.environ["LAYOUT"] = LAYOUT
        os.chmod(self.info, os.stat(self.info).st_mode | stat.S_IEXEC)

    def tearDown(self):
        """Removes the temporary tree."""
        shutil.rmtree(self.root)

    def write(self, name, text, kind="kem"):
        """Writes a document under docs/constructions/<kind>.

        Args:
            name: file name.
            text: content.
            kind: "kem" or "sig".
        """
        with open(os.path.join(self.root, "docs", "constructions", kind, name), "w") as f:
            f.write(text)

    def test_missing_document(self):
        """A construction without a document is reported."""
        self.assertIn("missing", cc.check(self.root, None, False)[0])

    def test_document_in_wrong_folder(self):
        """A KEM construction's document under sig/ is reported, as is the missing kem/ one."""
        self.write("demo.md", TEMPLATE, kind="sig")
        problems = cc.check(self.root, None, False)
        self.assertTrue(any("sig/demo.md: no construction src/sig/demo" in p for p in problems))
        self.assertTrue(any("kem/demo.md: missing" in p for p in problems))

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
        with open(os.path.join(self.root, "docs", "constructions", "kem", "demo.md")) as f:
            text = f.read()
        self.assertIn("| demo | table |", text)
        self.assertIn("DEMO\n", text)

    def test_layout_markers_required_for_kem(self):
        """A KEM construction's document must have the layout markers."""
        self.write("demo.md", TEMPLATE.replace("<!-- BEGIN GENERATED LAYOUTS -->\n", ""))
        self.assertIn("byte layouts markers", cc.check(self.root, None, False)[0])

    def test_layout_diagram(self):
        """One column per component, one row per value, ranges and totals; a whole part spans
        the columns; pqhybrid-defined values are marked."""
        self.assertEqual(cc.layouts_section(LAYOUT), DIAGRAM)
        self.assertEqual(cc.layouts_section(None), cc.NO_ALGORITHM)


if __name__ == "__main__":
    unittest.main()
