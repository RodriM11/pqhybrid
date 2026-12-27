# SPDX-License-Identifier: Apache-2.0
"""Tests of the code generator, scripts/generate.py (docs/DESIGN.md, section 12).

What is tested
--------------
The generator turns four kinds of input into committed C and CMake code:

  algorithms.yml                          which algorithms the library ships
  src/common/components/components.def    the component catalogue
  src/{kem,sig}/<construction>/construction.def
                                          each construction's slots, parameters and spec table
  src/common/backend/<backend>.def        what each backend provides

These tests check two things: that valid inputs produce the expected outputs, and that every
invalid input listed in DESIGN.md section 12.3 is rejected with a precise error message.

How the tests work
------------------
The tests never touch the real repository, whose inputs change as the library grows.
Instead, each test builds a small, self-contained repository in a temporary directory (a
"fixture tree", class `Tree` below), runs the generator on it with `--root`, and inspects the
files it wrote or the error it raised. The temporary directory is removed afterwards.

A fixture tree contains invented inputs, defined as strings at the top of this file:

  COMPONENTS            seven components covering every case the generator distinguishes:
                        KEM and signature components, PQ and classical roles, several families,
                        components with and without SEED_KEYGEN, with PK_FROM_SK and CTX_STR, and two
                        variable-length (VARLEN_SIG) signature components.
  KEM_CONSTRUCTION      "test_kem": two required slots (pq, which requires SEED_KEYGEN, and
                        classical), a UNIQUE byte-string parameter `label`, definitions allowed,
                        and a spec table of two algorithms (one label given as a string, one
                        with HEX(...)).
  CONCAT_CONSTRUCTION   "test_concat": slots distinguished only by family, two of them optional,
                        a raw shared secret, definitions not allowed.
  SIG_CONSTRUCTION      "test_sig": a pq slot requiring CTX_STR, a classical slot, and two
                        parameters (a UNIQUE `label` and a `prehash` hash identifier).
  BACKEND               one backend declaring a few components, symmetric primitives and a
                        random source.
  KEM_HEADER            a construction header for "test_kem" that follows the generator's naming
                        conventions (DESIGN.md section 6.1), so that generated code can be
                        compiled.

The `algorithms.yml` of each fixture is given by the test itself, as a YAML string.

Test groups
-----------
Valid inputs (test_empty ... test_generated_code_compiles):
  - an empty configuration generates empty but valid tables;
  - selecting spec algorithms and defining new ones produces the expected variant.c contents
    (slot assignment by role whatever the order given, optional slots, raw-secret flag,
    parameters), template tables and CMake data;
  - `--check` reports out-of-date and stale files, and regeneration removes stale ones;
  - docs/BACKENDS.md is generated from the backend declarations and keeps its hand-written notes;
  - the component tables pick, per component, the entry of the backend configured for its role
    (an #if/#elif chain when several backends implement it), and the CMake data lists the
    components, what each backend provides and the flags each algorithm requires;
  - generated C compiles with -Wall -Wextra -Werror against the fixture's construction header.

Rejected inputs (test_unknown_construction ... test_component_consistency), one test per rule of
DESIGN.md section 12.3: unknown construction or spec algorithm, wildcards, definitions where not
allowed, missing or unexpected definition fields, unknown components, unassignable slots,
missing required flags, reused UNIQUE parameters (against the spec table and between
definitions), duplicate names, more than one VARLEN_SIG component or one not last in the wire
order (except in a LENGTH_PREFIXED construction), a PREFIX_FREE label that is a prefix of
another, a backend claiming a flag the component's standard does not define, a backend
declaring a component twice or an unknown symmetric primitive, an unknown hash in a HASH
parameter, and inconsistent component declarations.

Running
-------
  python3 -m unittest discover -s tests/scripts -p "test_*.py" -v

CTest runs the same command as the `generator` test.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import generate  # noqa: E402

COMPONENTS = """
PQH_KEM_COMPONENT(PQ_A, "PQ-A", PQ, FAMA, 10, 20, 30, 32, 64, 0, SEED_KEYGEN | C2PRI)
PQH_KEM_COMPONENT(PQ_B, "PQ-B", PQ, FAMB, 11, 21, 31, 32, 0, 0, 0)
PQH_KEM_COMPONENT(CL_X, "CL-X", CLASSICAL, XDH, 32, 32, 32, 32, 0, 0, PK_FROM_SK)
PQH_KEM_COMPONENT(CL_E, "CL-E", CLASSICAL, ECDH, 65, 32, 65, 32, 0, 0, 0)
PQH_SIG_COMPONENT(PQ_S, "PQ-S", PQ, MLDSA, 100, 32, 200, 200, 32, SEED_KEYGEN | CTX_STR)
PQH_SIG_COMPONENT(CL_S, "CL-S", CLASSICAL, ECDSA, 65, 32, 8, 72, 0, VARLEN_SIG)
PQH_SIG_COMPONENT(CL_S2, "CL-S2", CLASSICAL, ECDSA, 97, 48, 8, 104, 0, VARLEN_SIG)
"""

KEM_CONSTRUCTION = """
PQH_CONSTRUCTION(test_kem, KEM, "test-spec", "01", DEFINITIONS_ALLOWED)
PQH_SLOT(pq, KEM, PQ, ANY, SEED_KEYGEN, REQUIRED)
PQH_SLOT(classical, KEM, CLASSICAL, ANY, 0, REQUIRED)
PQH_PARAM(label, BYTES, UNIQUE)
PQH_SPEC_ALG("TESTKEM-A-X", PQ_A, CL_X, "LABEL-A-X")
PQH_SPEC_ALG("TESTKEM-A-E", PQ_A, CL_E, HEX("00ff"))
"""

# A construction whose parameters choose its behaviour: a CHOICE `mode` whose SEED value requires
# SEED_KEYGEN from the pq slot, a CHOICE `combiner` whose C2PRI value requires the C2PRI property,
# and a SUFFIX_FREE label. No spec table: algorithms are defined.
CHOICE_CONSTRUCTION = """
PQH_CONSTRUCTION(test_choice, KEM, "choice-spec", "12", DEFINITIONS_ALLOWED)
PQH_SLOT(pq, KEM, PQ, ANY, 0, REQUIRED)
PQH_SLOT(classical, KEM, CLASSICAL, ANY, PK_FROM_SK, REQUIRED)
PQH_PARAM(label, BYTES, SUFFIX_FREE)
PQH_PARAM(combiner, CHOICE, UNIVERSAL|C2PRI)
PQH_PARAM(mode, CHOICE, SEED|EXPANDED)
PQH_PARAM_REQUIRES(mode, SEED, pq, SEED_KEYGEN)
PQH_PARAM_REQUIRES(combiner, C2PRI, pq, C2PRI)
"""

CONCAT_CONSTRUCTION = """
PQH_CONSTRUCTION(test_concat, KEM, "concat-spec", "03", RAW_SHARED_SECRET)
PQH_SLOT(a, KEM, PQ, FAMA, 0, REQUIRED)
PQH_SLOT(b, KEM, PQ, FAMB, 0, OPTIONAL)
PQH_SLOT(classical, KEM, CLASSICAL, ANY, 0, OPTIONAL)
PQH_SPEC_ALG("CONCAT-A-B", PQ_A, PQ_B, NONE)
PQH_SPEC_ALG("CONCAT-A-B-X", PQ_A, PQ_B, CL_X)
"""

SIG_CONSTRUCTION = """
PQH_CONSTRUCTION(test_sig, SIG, "sig-spec", "19", DEFINITIONS_ALLOWED)
PQH_SLOT(pq, SIG, PQ, ANY, CTX_STR, REQUIRED)
PQH_SLOT(classical, SIG, CLASSICAL, ANY, 0, REQUIRED)
PQH_PARAM(label, BYTES, UNIQUE)
PQH_PARAM(prehash, HASH)
PQH_SPEC_ALG("TESTSIG-S-ECDSA", PQ_S, CL_S, "COMPSIG-S-ECDSA", SHA512)
"""

BACKEND = """
PQH_BACKEND(testbe, "TestBackend", "1.0")
PQH_BACKEND_KEM_IMPL(pq, PQ_A, SEED_KEYGEN)
PQH_BACKEND_KEM_IMPL(classical, CL_X, 0)
PQH_BACKEND_SIG_IMPL(pq, PQ_S, CTX_STR)
PQH_BACKEND_SYMMETRIC(SHA512, SHA3_256)
PQH_BACKEND_RAND()
"""

# Construction headers implementing the generator's conventions, to compile generated code.
KEM_HEADER = """
#include <pqhybrid/kem.h>
#include "common/components/components.h"
#include "kem/kem_layout.h"
typedef struct { PQH_KEM_COMP_ID pq; PQH_KEM_COMP_ID classical;
                 const uint8_t *label; size_t label_len; } PQH_TEST_KEM_PARAMS;
PQH_STATUS pqh_test_kem_keypair(const PQH_TEST_KEM_PARAMS *p, uint8_t *pk, uint8_t *sk);
PQH_STATUS pqh_test_kem_encaps(const PQH_TEST_KEM_PARAMS *p, uint8_t *ct, uint8_t *ss,
                               const uint8_t *pk);
PQH_STATUS pqh_test_kem_decaps(const PQH_TEST_KEM_PARAMS *p, uint8_t *ss, const uint8_t *ct,
                               const uint8_t *sk);
void pqh_test_kem_layout(const PQH_TEST_KEM_PARAMS *p, PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out);
#define PQH_TEST_KEM_CHECK(PQ, CL) \\
    _Static_assert(PQH_COMP_ROLE_##PQ == PQH_ROLE_PQ, "pq slot"); \\
    _Static_assert(PQH_COMP_ROLE_##CL == PQH_ROLE_CLASSICAL, "classical slot")
#define PQH_TEST_KEM_PK_LEN(PQ, CL) (PQH_COMP_PK_LEN_##PQ + PQH_COMP_PK_LEN_##CL)
#define PQH_TEST_KEM_SK_LEN(PQ, CL) (PQH_COMP_SK_LEN_##PQ + PQH_COMP_SK_LEN_##CL)
#define PQH_TEST_KEM_CT_LEN(PQ, CL) (PQH_COMP_CT_LEN_##PQ + PQH_COMP_CT_LEN_##CL)
#define PQH_TEST_KEM_SS_LEN(PQ, CL) 32
"""

# Fixture inputs a Tree can contain; tests pass a subset to omit some of them.
ALL_STAGES = ("components", "kem", "concat", "sig", "choice", "backend")


class Tree:
    """A fixture repository in a temporary directory.

    `algorithms` is the content of its algorithms.yml. `stages` selects which fixture inputs are
    written (see ALL_STAGES); `components` and `backend` replace the default catalogue and
    backend declaration, for tests of malformed declarations.
    """

    def __init__(self, algorithms, stages=ALL_STAGES, components=COMPONENTS, backend=BACKEND):
        """Creates the tree and writes the selected fixture inputs and algorithms.yml.

        Args:
            algorithms: content of algorithms.yml (dedented).
            stages: which fixture inputs to write (see ALL_STAGES).
            components: content of components.def.
            backend: content of the test backend's .def file.
        """
        self.root = tempfile.mkdtemp(prefix="pqh-gen-")
        self.write("src/common/components/components.def", components)
        if "kem" in stages:
            self.write("src/kem/test_kem/construction.def", KEM_CONSTRUCTION)
            self.write("src/kem/test_kem/test_kem.h", KEM_HEADER)
        if "concat" in stages:
            self.write("src/kem/test_concat/construction.def", CONCAT_CONSTRUCTION)
        if "sig" in stages:
            self.write("src/sig/test_sig/construction.def", SIG_CONSTRUCTION)
        if "choice" in stages:
            self.write("src/kem/test_choice/construction.def", CHOICE_CONSTRUCTION)
        if "backend" in stages:
            self.write("src/common/backend/testbe.def", backend)
        self.write("algorithms.yml", textwrap.dedent(algorithms))

    def write(self, rel, content):
        """Writes a file of the tree, creating its folders.

        Args:
            rel: path relative to the tree's root.
            content: the text to write.
        """
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)

    def read(self, rel):
        """Reads a file of the tree.

        Args:
            rel: path relative to the tree's root.

        Returns:
            The file's text.
        """
        with open(os.path.join(self.root, rel), encoding="utf-8") as f:
            return f.read()

    def exists(self, rel):
        """Whether a file of the tree exists.

        Args:
            rel: path relative to the tree's root.

        Returns:
            True if it exists.
        """
        return os.path.exists(os.path.join(self.root, rel))

    def run(self, *args):
        """Runs the generator's command-line entry point on this tree.

        Args:
            *args: extra command-line arguments, e.g. "--check".

        Returns:
            The exit code: 0 (success), 1 (--check found differences) or 2 (invalid input).
        """
        return generate.main(["--root", self.root, *args])

    def cleanup(self):
        """Removes the tree."""
        shutil.rmtree(self.root, ignore_errors=True)


class GeneratorTest(unittest.TestCase):
    """The generator tests; each builds its own fixture tree (see the module docstring)."""
    def tree(self, algorithms, **kw):
        """Creates a fixture tree, removed automatically at the end of the test.

        Args:
            algorithms: content of its algorithms.yml.
            **kw: other arguments of Tree.

        Returns:
            The tree.
        """
        t = Tree(algorithms, **kw)
        self.addCleanup(t.cleanup)
        return t

    def assertError(self, algorithms, fragment, **kw):
        """Asserts that generating from a configuration fails with a given message.

        Args:
            algorithms: content of algorithms.yml.
            fragment: text the error message must contain.
            **kw: other arguments of Tree.
        """
        t = self.tree(algorithms, **kw)
        with self.assertRaises(generate.GenError) as cm:
            generate.outputs(t.root)
        self.assertIn(fragment, str(cm.exception))

    # --- valid inputs ---------------------------------------------------------------------

    def test_empty(self):
        """An empty algorithms.yml yields valid, empty tables, and --check then passes."""
        t = self.tree("kem: {}\nsig: {}\n")
        self.assertEqual(t.run(), 0)
        self.assertEqual(t.run("--check"), 0)
        self.assertIn("PQH_KEM_COMP__COUNT", t.read("src/common/components/comp_ids.h"))
        self.assertIn("set(PQH_ALL_ALGORITHMS\n)", t.read("cmake/alg_support_generated.cmake"))

    def test_selection_and_definition(self):
        """Spec selections and definitions produce the expected variant.c, tables and CMake data."""
        t = self.tree("""
            kem:
              test_kem:
                - TESTKEM-A-X
                - name: CUSTOM-B-E
                  components: [CL_E, PQ_A]
                  label: custom
              test_concat:
                - CONCAT-A-B
                - CONCAT-A-B-X
            sig:
              test_sig:
                - TESTSIG-S-ECDSA
        """)
        self.assertEqual(t.run(), 0)
        v = t.read("src/kem/test_kem/testkem_a_x/variant.c")
        self.assertIn('.method_name = "TESTKEM-A-X"', v)
        self.assertIn(".standard = 1", v)
        self.assertIn(".pq = PQH_COMP_PQ_A", v)
        self.assertIn(".classical = PQH_COMP_CL_X", v)
        self.assertIn("PQH_TEST_KEM_CHECK(PQ_A, CL_X);", v)
        self.assertIn("0x4c, 0x41, 0x42, 0x45, 0x4c", v)  # "LABEL"
        self.assertIn("    pqh_test_kem_layout(&params, value, out);", v)
        self.assertIn("pqh_kem_layout_test_kem_testkem_a_x = {&pqh_kem_template_test_kem_testkem_a_x, "
                      "layout};", v)
        d = t.read("src/kem/test_kem/custom_b_e/variant.c")
        self.assertIn(".standard = 0", d)
        self.assertIn(".pq = PQH_COMP_PQ_A", d)  # assigned by role, whatever the order given
        self.assertIn(".classical = PQH_COMP_CL_E", d)
        c = t.read("src/kem/test_concat/concat_a_b/variant.c")
        self.assertIn(".has_classical = 0", c)
        self.assertIn(".raw_shared_secret = 1", c)
        self.assertIn("PQH_TEST_CONCAT_CHECK(PQ_A, PQ_B, NONE);", c)
        s = t.read("src/sig/test_sig/testsig_s_ecdsa/variant.c")
        self.assertIn(".prehash = PQH_HASH_SHA512", s)
        self.assertIn(".length_ctx_str_max = PQH_TEST_SIG_CTX_STR_MAX", s)
        table = t.read("src/kem/kem_table.c")
        self.assertIn("#if defined(PQH_ENABLE_KEM_TEST_KEM_TESTKEM_A_X)", table)
        self.assertIn("const PQH_KEM_LAYOUT_ENTRY *const pqh_kem_layouts[] = {", table)
        self.assertIn("    &pqh_kem_layout_test_kem_testkem_a_x,", table)
        cm = t.read("cmake/alg_support_generated.cmake")
        self.assertIn("KEM_test_kem_custom_b_e", cm)
        self.assertIn("set(PQH_ALG_COMPONENTS_KEM_test_kem_custom_b_e PQ_A CL_E)", cm)
        self.assertEqual(t.run("--check"), 0)

    def test_check_detects_changes_and_stale_files(self):
        """--check reports a changed configuration and a variant.c no longer listed; regenerating removes it."""
        t = self.tree("kem:\n  test_kem:\n    - TESTKEM-A-X\n    - TESTKEM-A-E\n")
        self.assertEqual(t.run(), 0)
        t.write("algorithms.yml", "kem:\n  test_kem:\n    - TESTKEM-A-X\n")
        self.assertEqual(t.run("--check"), 1)
        self.assertTrue(t.exists("src/kem/test_kem/testkem_a_e/variant.c"))
        self.assertEqual(t.run(), 0)
        self.assertFalse(t.exists("src/kem/test_kem/testkem_a_e/variant.c"))
        self.assertEqual(t.run("--check"), 0)

    def test_backends_md_keeps_notes(self):
        """docs/BACKENDS.md tables come from the backend declaration; hand-written notes survive regeneration."""
        t = self.tree("kem: {}\n")
        self.assertEqual(t.run(), 0)
        md = t.read("docs/BACKENDS.md")
        self.assertIn("| PQ-A | yes (SEED_KEYGEN) |", md)
        self.assertIn("| SHA512 | yes |", md)
        md = md.replace("_To be written._", "Hand-written note.")
        t.write("docs/BACKENDS.md", md)
        self.assertEqual(t.run(), 0)
        self.assertIn("Hand-written note.", t.read("docs/BACKENDS.md"))

    def test_component_tables(self):
        """Component tables select the entry of the backend configured for each component's role,
        guarded by the backend macro and the component's enablement macro."""
        t = self.tree("kem: {}\n")
        self.assertEqual(t.run(), 0)
        kem = t.read("src/common/component_kem/component_kem_table.c")
        self.assertIn("#if defined(PQH_PQ_BACKEND_TESTBE) && defined(PQH_COMP_ENABLED_PQ_A)", kem)
        self.assertIn("    [PQH_COMP_PQ_A] = &pqh_pq_testbe_pq_a,", kem)
        self.assertIn("    [PQH_COMP_CL_X] = &pqh_classical_testbe_cl_x,", kem)
        self.assertNotIn("PQH_COMP_PQ_B]", kem)  # no backend implements PQ_B
        self.assertIn("pqh_comp_kem_table[PQH_KEM_COMP__COUNT + 1]", kem)
        sig = t.read("src/common/component_sig/component_sig_table.c")
        self.assertIn("    [PQH_COMP_PQ_S] = &pqh_pq_testbe_pq_s,", sig)

    def test_component_table_two_backends(self):
        """A component implemented by two backends gets one #if/#elif chain."""
        t = self.tree("kem: {}\n")
        t.write("src/common/backend/otherbe.def",
                'PQH_BACKEND(otherbe, "Other", "2.0")\nPQH_BACKEND_KEM_IMPL(pq, PQ_A, 0)\n')
        self.assertEqual(t.run(), 0)
        kem = t.read("src/common/component_kem/component_kem_table.c")
        self.assertIn("#if defined(PQH_PQ_BACKEND_OTHERBE) && defined(PQH_COMP_ENABLED_PQ_A)\n"
                      "    [PQH_COMP_PQ_A] = &pqh_pq_otherbe_pq_a,\n"
                      "#elif defined(PQH_PQ_BACKEND_TESTBE) && defined(PQH_COMP_ENABLED_PQ_A)\n"
                      "    [PQH_COMP_PQ_A] = &pqh_pq_testbe_pq_a,\n#endif", kem)

    def test_cmake_backend_data(self):
        """The CMake data lists components with type and role, each backend's components per
        role with their flags, symmetric primitives and random source, and the flags each
        algorithm's slots require."""
        t = self.tree("kem:\n  test_kem:\n    - TESTKEM-A-X\n")
        self.assertEqual(t.run(), 0)
        cm = t.read("cmake/alg_support_generated.cmake")
        for line in ("set(PQH_COMP_TYPE_PQ_A KEM)", "set(PQH_COMP_ROLE_CL_X CLASSICAL)",
                     "set(PQH_ALL_BACKENDS testbe)", "set(PQH_BACKEND_MIN_VERSION_testbe 1.0)",
                     "set(PQH_BACKEND_COMPONENTS_testbe_PQ PQ_A PQ_S)",
                     "set(PQH_BACKEND_COMPONENTS_testbe_CLASSICAL CL_X)",
                     "set(PQH_BACKEND_FLAGS_testbe_PQ_A SEED_KEYGEN)",
                     "set(PQH_BACKEND_SYMMETRIC_testbe SHA512 SHA3_256)",
                     "set(PQH_BACKEND_RAND_testbe ON)",
                     "set(PQH_ALG_REQUIRED_FLAGS_KEM_test_kem_testkem_a_x_PQ_A SEED_KEYGEN)"):
            self.assertIn(line + "\n", cm)
        self.assertNotIn("PQH_ALG_REQUIRED_FLAGS_KEM_test_kem_testkem_a_x_CL_X", cm)

    @unittest.skipIf(shutil.which("cc") is None, "no C compiler")
    def test_generated_code_compiles(self):
        """Generated variant.c and comp_ids.c compile cleanly against a construction header."""
        t = self.tree("""
            kem:
              test_kem:
                - TESTKEM-A-X
                - TESTKEM-A-E
        """)
        self.assertEqual(t.run(), 0)
        cfg = os.path.join(t.root, "build/include/pqhybrid")
        os.makedirs(cfg)
        with open(os.path.join(cfg, "pqhybrid_config.h"), "w") as f:
            f.write("#define PQH_VERSION_TEXT \"0\"\n#define PQH_ENABLE_KEM_TEST_KEM_TESTKEM_A_X\n")
        # The fixture tree gets the hand-written headers next to its generated comp_ids.h.
        for rel in ("src/common/internal.h", "src/common/components/components.h",
                    "src/common/layout.h", "src/kem/kem_layout.h"):
            shutil.copy(os.path.join(ROOT, rel), os.path.join(t.root, rel))
        for src in ("src/kem/test_kem/testkem_a_x/variant.c", "src/common/components/comp_ids.c"):
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only",
                            "-I", os.path.join(ROOT, "include"),
                            "-I", os.path.join(t.root, "build/include"),
                            "-I", os.path.join(t.root, "src"),
                            os.path.join(t.root, src)], check=True)

    # --- rejected inputs ------------------------------------------------------------------

    def test_unknown_construction(self):
        """A construction with no construction.def is rejected."""
        self.assertError("kem:\n  nope:\n    - X\n", "unknown KEM construction 'nope'")

    def test_wildcard(self):
        """'all' is rejected, both as the list and as an entry."""
        self.assertError("kem:\n  test_kem: all\n", "explicit list")
        self.assertError("kem:\n  test_kem:\n    - all\n", "wildcards are not allowed")

    def test_unknown_spec_algorithm(self):
        """Selecting a name absent from the spec table is rejected."""
        self.assertError("kem:\n  test_kem:\n    - NOPE\n", "not in the spec table")

    def test_definitions_not_allowed(self):
        """Definitions are rejected for constructions without DEFINITIONS_ALLOWED."""
        self.assertError("""
            kem:
              test_concat:
                - name: X
                  components: [PQ_A]
        """, "does not allow defining new algorithms")

    def test_definition_fields(self):
        """A definition must give exactly the construction's parameters."""
        self.assertError("""
            kem:
              test_kem:
                - name: X
                  components: [PQ_A, CL_E]
        """, "missing ['label']")
        self.assertError("""
            kem:
              test_kem:
                - name: X
                  components: [PQ_A, CL_E]
                  label: x
                  prehash: SHA512
        """, "unexpected ['prehash']")

    def test_unknown_component(self):
        """A definition naming an undeclared component is rejected."""
        self.assertError("""
            kem:
              test_kem:
                - name: X
                  components: [PQ_A, NOPE]
                  label: x
        """, "unknown component 'NOPE'")

    def test_slot_assignment(self):
        """Components that cannot fill the slots (two PQ KEMs for pq + classical) are rejected."""
        self.assertError("""
            kem:
              test_kem:
                - name: X
                  components: [PQ_A, PQ_B]
                  label: x
        """, "cannot be assigned")

    def test_required_flag(self):
        """A component lacking a flag its slot requires (SEED_KEYGEN) is rejected."""
        self.assertError("""
            kem:
              test_kem:
                - name: X
                  components: [PQ_B, CL_E]
                  label: x
        """, "requires ['SEED_KEYGEN']")

    def test_unique_parameter(self):
        """A UNIQUE parameter (label) may not repeat a spec algorithm's or another definition's."""
        self.assertError("""
            kem:
              test_kem:
                - name: X
                  components: [PQ_A, CL_E]
                  label: LABEL-A-X
        """, "reuses the label of spec algorithm 'TESTKEM-A-X'")
        self.assertError("""
            kem:
              test_kem:
                - name: X
                  components: [PQ_A, CL_E]
                  label: same
                - name: Y
                  components: [PQ_A, CL_X]
                  label: same
        """, "reuses the label of 'X'")

    def test_duplicate_name(self):
        """The same algorithm listed twice is rejected."""
        self.assertError("""
            kem:
              test_kem:
                - TESTKEM-A-X
                - TESTKEM-A-X
        """, "duplicate algorithm name")

    def test_one_varlen_component(self):
        """Two variable-length signature components cannot form one algorithm."""
        self.assertError("""
            sig:
              test_sig:
                - name: X
                  components: [CL_S, CL_S2]
                  label: x
                  prehash: SHA512
        """, "cannot be assigned")

    # A signature construction whose classical slot comes first, so that a VARLEN_SIG component
    # is not last in the wire order, with a PREFIX_FREE label.
    FIRST_CONSTRUCTION = """
PQH_CONSTRUCTION(test_first, SIG, "first-spec", "1", DEFINITIONS_ALLOWED)
PQH_SLOT(classical, SIG, CLASSICAL, ANY, 0, REQUIRED)
PQH_SLOT(pq, SIG, PQ, ANY, 0, REQUIRED)
PQH_PARAM(label, BYTES, PREFIX_FREE)
"""
    FIRST_ALGS = """
        sig:
          test_first:
            - name: FIRST-A
              components: [PQ_S, CL_S]
              label: "lab:A"
            - name: FIRST-B
              components: [PQ_S, CL_S2]
              label: "lab:B"
    """

    def first_tree(self, flags):
        """Creates a fixture tree with the test_first construction.

        Args:
            flags: the construction's flags.

        Returns:
            The tree.
        """
        t = self.tree(self.FIRST_ALGS)
        t.write("src/sig/test_first/construction.def",
                self.FIRST_CONSTRUCTION.replace("DEFINITIONS_ALLOWED)", flags + ")"))
        return t

    def test_varlen_last(self):
        """Without length prefixes, a VARLEN_SIG component must be last in the wire order."""
        t = self.first_tree("DEFINITIONS_ALLOWED")
        with self.assertRaises(generate.GenError) as cm:
            generate.outputs(t.root)
        self.assertIn("the VARLEN_SIG component 'CL_S' must be last in the wire order",
                      str(cm.exception))

    def test_length_prefixed(self):
        """LENGTH_PREFIXED lifts the VARLEN_SIG rules, and applies to signature constructions
        only."""
        t = self.first_tree("DEFINITIONS_ALLOWED | LENGTH_PREFIXED")
        generate.outputs(t.root)
        t = self.tree("kem: {}\n")
        t.write("src/kem/test_kem/construction.def",
                KEM_CONSTRUCTION.replace("DEFINITIONS_ALLOWED)", "LENGTH_PREFIXED)"))
        with self.assertRaises(generate.GenError) as cm:
            generate.outputs(t.root)
        self.assertIn("LENGTH_PREFIXED applies to signature constructions only", str(cm.exception))

    def test_shared_name(self):
        """A KEM and a signature construction may share a name: their identifiers then take the
        type, PQH_<NAME>_KEM_* and pqh_<name>_kem_*, PQH_<NAME>_SIG_* and pqh_<name>_sig_*; a
        name used once keeps the bare form."""
        t = self.tree("""
            kem:
              shared:
                - SHARED-K
            sig:
              shared:
                - SHARED-S
              test_sig:
                - TESTSIG-S-ECDSA
        """)
        t.write("src/kem/shared/construction.def",
                KEM_CONSTRUCTION.replace("test_kem", "shared").replace(
                    'PQH_SPEC_ALG("TESTKEM-A-X", PQ_A, CL_X, "LABEL-A-X")\n'
                    'PQH_SPEC_ALG("TESTKEM-A-E", PQ_A, CL_E, HEX("00ff"))',
                    'PQH_SPEC_ALG("SHARED-K", PQ_A, CL_X, "K")'))
        t.write("src/sig/shared/construction.def",
                SIG_CONSTRUCTION.replace("test_sig", "shared").replace(
                    'PQH_SPEC_ALG("TESTSIG-S-ECDSA", PQ_S, CL_S, "COMPSIG-S-ECDSA", SHA512)',
                    'PQH_SPEC_ALG("SHARED-S", PQ_S, CL_S, "S", SHA512)'))
        self.assertEqual(t.run(), 0)
        kem = t.read("src/kem/shared/shared_k/variant.c")
        sig = t.read("src/sig/shared/shared_s/variant.c")
        for text in ("PQH_SHARED_KEM_PARAMS params", "PQH_SHARED_KEM_CHECK(PQ_A, CL_X);",
                     "pqh_shared_kem_keypair(&params", "pqh_shared_kem_layout(&params",
                     '.construction = "shared"'):
            self.assertIn(text, kem)
        for text in ("PQH_SHARED_SIG_PARAMS params", "pqh_shared_sig_sign(&params",
                     "PQH_SHARED_SIG_SIG_LEN(PQ_S, CL_S)", "PQH_SHARED_SIG_CTX_STR_MAX,"):
            self.assertIn(text, sig)
        self.assertIn("pqh_test_sig_sign(&params",
                      t.read("src/sig/test_sig/testsig_s_ecdsa/variant.c"))

    def test_ctx_from_pq(self):
        """CTX_FROM_PQ makes the context limit a per-algorithm macro of the slots; it applies to
        signature constructions with slots only."""
        t = self.tree("""
            sig:
              test_sig:
                - TESTSIG-S-ECDSA
        """)
        t.write("src/sig/test_sig/construction.def",
                SIG_CONSTRUCTION.replace("DEFINITIONS_ALLOWED)", "CTX_FROM_PQ)"))
        self.assertEqual(t.run(), 0)
        self.assertIn(".length_ctx_str_max = PQH_TEST_SIG_CTX_STR_MAX_FOR(PQ_S, CL_S),",
                      t.read("src/sig/test_sig/testsig_s_ecdsa/variant.c"))
        t = self.tree("kem: {}\n")
        t.write("src/kem/test_kem/construction.def",
                KEM_CONSTRUCTION.replace("DEFINITIONS_ALLOWED)", "CTX_FROM_PQ)"))
        with self.assertRaises(generate.GenError) as cm:
            generate.outputs(t.root)
        self.assertIn("CTX_FROM_PQ applies to signature constructions only", str(cm.exception))

    def test_prefix_free_labels(self):
        """A PREFIX_FREE label may not be a prefix of another."""
        t = self.first_tree("DEFINITIONS_ALLOWED | LENGTH_PREFIXED")
        t.write("algorithms.yml", textwrap.dedent(self.FIRST_ALGS.replace('"lab:B"',
                                                                          '"lab:A-B"')))
        with self.assertRaises(generate.GenError) as cm:
            generate.outputs(t.root)
        msg = str(cm.exception)
        self.assertIn("test_first: the label of 'FIRST-A' (\"lab:A\") is the beginning of the "
                      "label of 'FIRST-B' (\"lab:A-B\")", msg)
        self.assertIn("no label may be the beginning of another label", msg)
        self.assertIn("Choose a label for 'FIRST-A'", msg)

    def test_unknown_hash(self):
        """A HASH parameter must name a PQH_HASH_ID, in a definition and in the spec table."""
        self.assertError("""
            sig:
              test_sig:
                - name: DEF
                  components: [PQ_S, CL_S2]
                  label: "DEF"
                  prehash: MD5
        """, "unknown hash 'MD5'")
        t = self.tree("sig: {}\n")
        t.write("src/sig/test_sig/construction.def",
                SIG_CONSTRUCTION.replace("SHA512)", "SHA1)"))
        with self.assertRaises(generate.GenError) as cm:
            generate.outputs(t.root)
        self.assertIn("unknown hash 'SHA1'", str(cm.exception))

    def test_unknown_symmetric_primitive(self):
        """A backend may only declare known symmetric primitives."""
        self.assertError("kem: {}\n", "unknown symmetric primitive 'MD5'",
                         backend=BACKEND.replace("SHA3_256)", "MD5)"))

    def test_backend_component_declared_twice(self):
        """A backend declares each component once."""
        self.assertError("kem: {}\n", "'CL_X' declared twice",
                         backend=BACKEND + "PQH_BACKEND_KEM_IMPL(classical, CL_X, 0)\n")

    def test_backend_conditional_flags(self):
        """A flag marked as depending on the installation is listed for CMake and marked in
        docs/BACKENDS.md; a conditional flag must be among the flags supported."""
        t = self.tree("kem: {}\n", backend=BACKEND.replace(
            "PQH_BACKEND_SIG_IMPL(pq, PQ_S, CTX_STR)",
            "PQH_BACKEND_SIG_IMPL(pq, PQ_S, CTX_STR, CTX_STR)"))
        self.assertEqual(t.run(), 0)
        self.assertIn("set(PQH_BACKEND_CONDITIONAL_FLAGS_testbe_PQ_S CTX_STR)\n",
                      t.read("cmake/alg_support_generated.cmake"))
        md = t.read("docs/BACKENDS.md")
        self.assertIn("yes (CTX_STR†)", md)
        self.assertIn("† Only if the installed library provides it", md)
        self.assertError("kem: {}\n", "are not among the flags supported",
                         backend=BACKEND.replace("PQH_BACKEND_SIG_IMPL(pq, PQ_S, CTX_STR)",
                                                 "PQH_BACKEND_SIG_IMPL(pq, PQ_S, 0, CTX_STR)"))

    def test_backend_flag_beyond_standard(self):
        """A backend may not claim a flag the component's standard does not define."""
        self.assertError("kem: {}\n", "its standard does not define it",
                         backend=BACKEND.replace("PQH_BACKEND_KEM_IMPL(classical, CL_X, 0)",
                                                 "PQH_BACKEND_KEM_IMPL(pq, PQ_B, SEED_KEYGEN)"))

    # --- CHOICE parameters, parameter-implied flags, suffix-free labels -----------------------

    CHOICE_ALGS = """
        kem:
          test_choice:
            - name: CHOICE-A-SEED-C2
              components: [PQ_A, CL_X]
              label: "lab:A-SEED"
              combiner: C2PRI
              mode: SEED
            - name: CHOICE-B-EXP-UNI
              components: [PQ_B, CL_X]
              label: "lab:B-EXP"
              combiner: UNIVERSAL
              mode: EXPANDED
    """

    def test_choice_parameters(self):
        """CHOICE values become the construction's enumerators and follow the slots in the size
        and check macros; parameter-implied flags reach CMake, except properties such as C2PRI."""
        t = self.tree(self.CHOICE_ALGS)
        self.assertEqual(t.run(), 0)
        v = t.read("src/kem/test_choice/choice_a_seed_c2/variant.c")
        self.assertIn(".combiner = PQH_TEST_CHOICE_COMBINER_C2PRI,", v)
        self.assertIn(".mode = PQH_TEST_CHOICE_MODE_SEED,", v)
        self.assertIn("PQH_TEST_CHOICE_CHECK(PQ_A, CL_X, C2PRI, SEED);", v)
        self.assertIn("PQH_TEST_CHOICE_SK_LEN(PQ_A, CL_X, C2PRI, SEED)", v)
        cm = t.read("cmake/alg_support_generated.cmake")
        self.assertIn('set(PQH_ALG_SK_LEN_KEM_test_choice_choice_a_seed_c2 '
                      '"PQH_TEST_CHOICE_SK_LEN(PQ_A, CL_X, C2PRI, SEED)")', cm)
        self.assertIn("set(PQH_ALG_REQUIRED_FLAGS_KEM_test_choice_choice_a_seed_c2_PQ_A "
                      "SEED_KEYGEN)\n", cm)
        self.assertNotIn("PQH_ALG_REQUIRED_FLAGS_KEM_test_choice_choice_b_exp_uni_PQ_B", cm)
        self.assertIn("set(PQH_ALG_REQUIRED_FLAGS_KEM_test_choice_choice_b_exp_uni_CL_X "
                      "PK_FROM_SK)", cm)

    def test_list_kem(self):
        """A KEM construction can be a PQH_SLOT_LIST too: the definition's order becomes the
        variant's list, and its sizes are summed per component."""
        t = self.tree("""
            kem:
              test_list_kem:
                - name: LIST-X-B-A
                  components: [CL_X, PQ_B, PQ_A]
        """)
        t.write("src/kem/test_list_kem/construction.def", """
PQH_CONSTRUCTION(test_list_kem, KEM, "list-spec", "1", RAW_SHARED_SECRET | DEFINITIONS_ALLOWED)
PQH_SLOT_LIST(components, KEM, ANY, ANY, 0, 2, PQ)
""")
        self.assertEqual(t.run(), 0)
        v = t.read("src/kem/test_list_kem/list_x_b_a/variant.c")
        self.assertIn("static const PQH_KEM_COMP_ID list_components[] = {\n    PQH_COMP_CL_X,\n"
                      "    PQH_COMP_PQ_B,\n    PQH_COMP_PQ_A,\n};", v)
        self.assertIn(".length_ciphertext = (PQH_TEST_LIST_KEM_CT_PART(CL_X) + "
                      "PQH_TEST_LIST_KEM_CT_PART(PQ_B) + PQH_TEST_LIST_KEM_CT_PART(PQ_A)),", v)

    # A signature construction with a list of components instead of slots.
    LIST_CONSTRUCTION = """
PQH_CONSTRUCTION(test_list, SIG, "list-spec", "1", DEFINITIONS_ALLOWED | LENGTH_PREFIXED)
PQH_SLOT_LIST(components, SIG, ANY, ANY, 0, 2, PQ)
PQH_PARAM(label, BYTES, PREFIX_FREE)
"""

    def list_tree(self, comps, construction=None):
        """Creates a fixture tree with the test_list construction and one definition.

        Args:
            comps: the definition's components, in order.
            construction: the construction.def text, LIST_CONSTRUCTION by default.

        Returns:
            The tree.
        """
        t = self.tree(f"""
            sig:
              test_list:
                - name: LIST-ALG
                  components: [{", ".join(comps)}]
                  label: "lab"
        """)
        t.write("src/sig/test_list/construction.def", construction or self.LIST_CONSTRUCTION)
        return t

    def test_slot_list(self):
        """A PQH_SLOT_LIST takes any components in the listed order, which is the wire order; the
        variant lists them and sums the per-component size macros."""
        t = self.list_tree(["CL_S", "CL_S2", "PQ_S"])
        self.assertEqual(t.run(), 0)
        v = t.read("src/sig/test_list/list_alg/variant.c")
        self.assertIn("static const PQH_SIG_COMP_ID list_components[] = {\n"
                      "    PQH_COMP_CL_S,\n    PQH_COMP_CL_S2,\n    PQH_COMP_PQ_S,\n};", v)
        self.assertIn("    .n = 3,\n    .components = list_components,", v)
        self.assertIn("PQH_TEST_LIST_CHECK(CL_S);\nPQH_TEST_LIST_CHECK(CL_S2);\n"
                      "PQH_TEST_LIST_CHECK(PQ_S);", v)
        self.assertIn(".length_signature = (PQH_TEST_LIST_SIG_PART(CL_S) + "
                      "PQH_TEST_LIST_SIG_PART(CL_S2) + PQH_TEST_LIST_SIG_PART(PQ_S)),", v)
        self.assertIn("#define PQH_LAYOUT_MAX_PARTS 3", t.read("src/common/layout_generated.h"))
        self.assertIn("#define PQH_ALG_NAME_MAX_LEN 8", t.read("src/common/names_generated.h"))

    def test_slot_list_rules(self):
        """A PQH_SLOT_LIST definition needs its minimum number of components, one of the role it
        needs, and no component twice; the list replaces the slots."""
        for comps, message in ((["PQ_S"], "'test_list' needs at least 2 components"),
                               (["CL_S", "CL_S2"], "'test_list' needs at least one PQ component"),
                               (["PQ_S", "PQ_S"], "a component is listed twice")):
            t = self.list_tree(comps)
            with self.assertRaises(generate.GenError) as cm:
                generate.outputs(t.root)
            self.assertIn(message, str(cm.exception))
        t = self.list_tree(["CL_S", "PQ_S"], self.LIST_CONSTRUCTION.replace(
            "PQH_PARAM(label", "PQH_SLOT(pq, SIG, PQ, ANY, 0, REQUIRED)\nPQH_PARAM(label"))
        with self.assertRaises(generate.GenError) as cm:
            generate.outputs(t.root)
        self.assertIn("either PQH_SLOT lines or one PQH_SLOT_LIST", str(cm.exception))

    def test_choice_unknown_value(self):
        """A CHOICE value must be one of those the construction lists."""
        self.assertError(self.CHOICE_ALGS.replace("mode: EXPANDED", "mode: BOTH"),
                         "'BOTH' is not one of ['SEED', 'EXPANDED']")

    def test_param_implied_flags(self):
        """A parameter value can require flags of a slot: SEED needs SEED_KEYGEN, C2PRI the C2PRI
        property."""
        self.assertError(self.CHOICE_ALGS.replace("mode: EXPANDED", "mode: SEED"),
                         "slot 'pq' requires ['SEED_KEYGEN'], which 'PQ_B' does not have")
        self.assertError(self.CHOICE_ALGS.replace("combiner: UNIVERSAL", "combiner: C2PRI"),
                         "slot 'pq' requires ['C2PRI'], which 'PQ_B' does not have")

    def test_suffix_free_labels(self):
        """A SUFFIX_FREE label may not be a suffix of another (which also rules out duplicates)."""
        self.assertError(self.CHOICE_ALGS.replace('"lab:B-EXP"', '"xlab:A-SEED"'),
                         "the label of 'CHOICE-A-SEED-C2' is a suffix of that of "
                         "'CHOICE-B-EXP-UNI'")

    def test_property_flags(self):
        """C2PRI is a property of PQ KEM algorithms: backends do not declare it, and classical
        components cannot have it."""
        self.assertError("kem: {}\n", "state a property of the algorithm",
                         backend=BACKEND.replace("PQH_BACKEND_KEM_IMPL(pq, PQ_A, SEED_KEYGEN)",
                                                 "PQH_BACKEND_KEM_IMPL(pq, PQ_A, C2PRI)"))
        self.assertError("kem: {}\n", "C2PRI applies to PQ KEM components only",
                         components='PQH_KEM_COMPONENT(Z, "Z", CLASSICAL, F, 1, 1, 1, 1, 0, 0, C2PRI)\n',
                         stages=("components",))

    def test_param_requires_validation(self):
        """PQH_PARAM_REQUIRES names a CHOICE parameter, one of its values and a slot."""
        for bad, msg in (("PQH_PARAM_REQUIRES(label, SEED, pq, SEED_KEYGEN)", "not a CHOICE"),
                         ("PQH_PARAM_REQUIRES(mode, FAST, pq, SEED_KEYGEN)", "not a value of"),
                         ("PQH_PARAM_REQUIRES(mode, SEED, nope, SEED_KEYGEN)", "unknown slot")):
            t = self.tree("kem: {}\n")
            t.write("src/kem/test_choice/construction.def",
                    CHOICE_CONSTRUCTION.replace("PQH_PARAM_REQUIRES(mode, SEED, pq, SEED_KEYGEN)",
                                                bad))
            with self.assertRaises(generate.GenError) as cm:
                generate.outputs(t.root)
            self.assertIn(msg, str(cm.exception))

    def test_component_consistency(self):
        """SEED_KEYGEN and the seed length, and ENCAPS_DERAND and the coins length, must agree in
        components.def; KEM lines take the coins column, signature lines do not."""
        self.assertError("kem: {}\n", "SEED_KEYGEN must be set exactly when seed length > 0",
                         components='PQH_KEM_COMPONENT(Z, "Z", PQ, F, 1, 1, 1, 1, 0, 0, SEED_KEYGEN)\n',
                         stages=("components",))
        for line in ('PQH_KEM_COMPONENT(Z, "Z", CLASSICAL, F, 1, 1, 1, 1, 0, 0, ENCAPS_DERAND)\n',
                     'PQH_KEM_COMPONENT(Z, "Z", CLASSICAL, F, 1, 1, 1, 1, 0, 1, 0)\n'):
            self.assertError("kem: {}\n", "ENCAPS_DERAND must be set exactly when coins length > 0",
                             components=line, stages=("components",))
        self.assertError("kem: {}\n", "PQH_KEM_COMPONENT takes 11 arguments, got 10",
                         components='PQH_KEM_COMPONENT(Z, "Z", PQ, F, 1, 1, 1, 1, 0, 0)\n',
                         stages=("components",))
        self.assertError("kem: {}\n", "ENCAPS_DERAND applies to KEM components only",
                         components='PQH_SIG_COMPONENT(Z, "Z", PQ, F, 1, 1, 1, 1, 0, ENCAPS_DERAND)\n',
                         stages=("components",))


if __name__ == "__main__":
    unittest.main()
