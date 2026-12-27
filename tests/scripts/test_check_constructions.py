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

    def combiners(self):
        """Creates src/kem/key_combiners/ in the temporary tree, and the demo's document.

        Returns:
            The combiner document's sections for this tree's template: Specification, Testing.
        """
        os.makedirs(os.path.join(self.root, "src", "kem", "key_combiners"))
        self.write("demo.md", TEMPLATE)
        return "# K\n\n## Specification\n\n## Testing\n"

    def test_combiners_document_required(self):
        """With src/kem/key_combiners/, its document must exist."""
        self.combiners()
        problems = cc.check(self.root, None, False)
        self.assertEqual(len(problems), 1)
        self.assertIn("kem/key_combiners.md: missing", problems[0])

    def test_combiners_document(self):
        """The combiners' document is not an orphan, and has the template's combiner sections."""
        self.write("key_combiners.md", self.combiners())
        self.assertEqual(cc.check(self.root, None, False), [])

    def test_combiners_document_sections(self):
        """The combiners' document is checked for its sections and for generated markers."""
        text = self.combiners()
        self.write("key_combiners.md", text.replace("## Testing\n", ""))
        self.assertIn("differ from the combiner sections", cc.check(self.root, None, False)[0])
        self.write("key_combiners.md", text + "\n" + "\n".join(cc.ALGORITHMS) + "\n")
        self.assertIn("generated-content markers", cc.check(self.root, None, False)[0])

    def test_combiners_document_without_combiners(self):
        """Without src/kem/key_combiners/, the document is an orphan like any other."""
        self.write("demo.md", TEMPLATE)
        self.write("key_combiners.md", "# K\n")
        problems = cc.check(self.root, None, False)
        self.assertTrue(any("key_combiners.md: no construction" in p for p in problems))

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
        self.assertIn("| kem/demo | table |", text)  # the construction is passed with its type
        self.assertIn("DEMO\n", text)

    def test_layout_markers_required(self):
        """A construction's document, KEM or signature, must have the layout markers."""
        self.write("demo.md", TEMPLATE.replace("<!-- BEGIN GENERATED LAYOUTS -->\n", ""))
        self.assertIn("byte layouts markers", cc.check(self.root, None, False)[0])
        os.remove(os.path.join(self.root, "docs", "constructions", "kem", "demo.md"))
        os.makedirs(os.path.join(self.root, "src", "sig"))
        os.rename(os.path.join(self.root, "src", "kem", "demo"),
                  os.path.join(self.root, "src", "sig", "demo"))
        self.write("demo.md", TEMPLATE.replace("<!-- BEGIN GENERATED LAYOUTS -->\n", ""), "sig")
        self.assertIn("byte layouts markers", cc.check(self.root, None, False)[0])

    def test_merge_builds(self):
        """Algorithms come from the first build that has them, in the first build's table, and
        a build printing one differently is an error."""
        head = ["Algorithms:", "", "| Algorithm | Size |", "|---|---|"]
        a = head + ["| A | 1 |", "| B | 2 |"]
        b = head + ["| B | 2 |", "| C | 3 |"]
        self.assertEqual(cc.merge_lines([a, b], cc.table_row_name), a + ["| C | 3 |"])
        with self.assertRaises(cc.MergeError):
            cc.merge_lines([a, head + ["| B | 5 |"]], cc.table_row_name)
        layouts = cc.merge_lines([["A\tpk\t0\tX\tpk\t1"], ["C\tpk\t0\tX\tpk\t3"]],
                                 lambda line: line.split("\t")[0])
        self.assertEqual(layouts, ["A\tpk\t0\tX\tpk\t1", "C\tpk\t0\tX\tpk\t3"])

    def test_merged_catalogue(self):
        """docs/ALGORITHMS.md merges each section on its own: a section empty in the first build
        takes its table from another build, and the PQ backend column lists every build that
        has the algorithm."""
        def fake(name, kem_rows, sig_rows):
            """Writes a fake pqh_info printing a catalogue.

            Args:
                name: file name in the temporary tree.
                kem_rows: the KEM table's rows.
                sig_rows: the signature table's rows; empty for none.

            Returns:
                The path of the fake.
            """
            path = os.path.join(self.root, name)
            sig = ("| Algorithm | S | PQ backend |\n|---|---|---|\n" + sig_rows) if sig_rows \
                else "No signature algorithms yet.\n"
            with open(path, "w") as f:
                f.write("#!/bin/sh\ncat <<'END'\n# Algorithms\n\n## KEMs\n\n"
                        "| Algorithm | K | PQ backend |\n|---|---|---|\n" + kem_rows +
                        "\n## Signatures\n\n" + sig + "END\n")
            os.chmod(path, 0o755)
            return path
        one = fake("one", "| K1 | 1 | a |\n| K2 | 2 | a |\n", "")
        two = fake("two", "| K1 | 1 | b |\n", "| S1 | 3 | b |\n")
        text = cc.merged_catalogue([one, two])
        self.assertIn("| Algorithm | K | PQ backend |\n|---|---|---|\n"
                      "| K1 | 1 | a, b |\n| K2 | 2 | a |\n\n## Signatures", text)
        self.assertIn("| Algorithm | S | PQ backend |\n|---|---|---|\n| S1 | 3 | b |\n", text)
        self.assertNotIn("No signature algorithms yet.", text)
        with self.assertRaises(cc.MergeError):
            cc.merged_catalogue([one, fake("three", "| K1 | 9 | c |\n", "")])
        os.makedirs(os.path.join(self.root, "docs"), exist_ok=True)
        self.assertIn("out of date", cc.check_catalogue(self.root, [one, two], False)[0])
        self.assertEqual(cc.check_catalogue(self.root, [one, two], True), [])
        self.assertEqual(cc.check_catalogue(self.root, [one, two], False), [])

    def test_build_without_the_construction(self):
        """A build that enables no algorithm of a construction is passed over."""
        none = os.path.join(self.root, "none")
        with open(none, "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        os.chmod(none, 0o755)
        self.assertEqual(cc.merged_output([none, self.info], "--construction", "demo"),
                         "| demo | table |\n")
        self.assertIsNone(cc.merged_output([none], "--construction", "demo"))

    def test_variable_length_part(self):
        """A variable-length part shows its range of lengths and of its start; the total is a
        range."""
        text = cc.layouts_section("SIG\tpublic key\t0\tA\tpk\t10\nSIG\tpublic key\t0\tB\tpk\t4\n"
                                  "SIG\tsignature\t0\tA\tsig\t20\n"
                                  "SIG\tsignature\t0\tB\tsig (DER)\t8-12\n")
        self.assertIn("sig (DER)  8–12 B  [20–…]", text)
        self.assertIn("│ = 28–32 B", text)
        self.assertIn("sig  20 B  [0–19]", text)

    def test_layout_diagram(self):
        """One column per component, one row per value, ranges and totals; a whole part spans
        the columns; pqhybrid-defined values are marked."""
        self.assertEqual(cc.layouts_section(LAYOUT), DIAGRAM)
        self.assertEqual(cc.layouts_section(None), cc.NO_ALGORITHM)

    def test_layout_prefix_column(self):
        """A whole part in front of per-component parts gets a first column of its own, empty
        in the values without it; the byte ranges run on across it."""
        output = ("ALG\tpublic key\t0\t-\tlength\t4\n"
                  "ALG\tpublic key\t0\tA\tpk\t10\n"
                  "ALG\tpublic key\t0\tB\tpk\t2\n"
                  "ALG\tciphertext\t0\tA\tct\t3\n"
                  "ALG\tciphertext\t0\tB\tct\t5\n")
        lines = cc.layouts_section(output).split("\n")
        self.assertIn("│ length  4 B  [0–3]  │ pk  10 B  [4–13]  │ pk  2 B  [14–15]  │ = 16 B",
                      lines[3])
        self.assertTrue(lines[4].startswith("ciphertext  │"), lines[4])
        self.assertIn("│ ct  3 B  [0–2]    │ ct  5 B  [3–7]    │ = 8 B", lines[4])
        self.assertIn("─ A ", lines[2])
        self.assertIn("─ B ", lines[2])


if __name__ == "__main__":
    unittest.main()
