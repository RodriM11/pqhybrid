# SPDX-License-Identifier: Apache-2.0
"""Tests of scripts/generate.py on self-contained fixture trees."""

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
PQH_KEM_COMPONENT(PQ_A, "PQ-A", PQ, FAMA, 10, 20, 30, 32, 64, SEED_KEYGEN)
PQH_KEM_COMPONENT(PQ_B, "PQ-B", PQ, FAMB, 11, 21, 31, 32, 0, 0)
PQH_KEM_COMPONENT(CL_X, "CL-X", CLASSICAL, XDH, 32, 32, 32, 32, 32, SEED_KEYGEN)
PQH_KEM_COMPONENT(CL_E, "CL-E", CLASSICAL, ECDH, 65, 32, 65, 32, 0, 0)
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
typedef struct { PQH_KEM_COMP_ID pq; PQH_KEM_COMP_ID classical;
                 const uint8_t *label; size_t label_len; } PQH_TEST_KEM_PARAMS;
PQH_STATUS pqh_test_kem_keypair(const PQH_TEST_KEM_PARAMS *p, uint8_t *pk, uint8_t *sk);
PQH_STATUS pqh_test_kem_encaps(const PQH_TEST_KEM_PARAMS *p, uint8_t *ct, uint8_t *ss,
                               const uint8_t *pk);
PQH_STATUS pqh_test_kem_decaps(const PQH_TEST_KEM_PARAMS *p, uint8_t *ss, const uint8_t *ct,
                               const uint8_t *sk);
#define PQH_TEST_KEM_CHECK(PQ, CL) \\
    _Static_assert(PQH_COMP_ROLE_##PQ == PQH_ROLE_PQ, "pq slot"); \\
    _Static_assert(PQH_COMP_ROLE_##CL == PQH_ROLE_CLASSICAL, "classical slot")
#define PQH_TEST_KEM_PK_LEN(PQ, CL) (PQH_COMP_PK_LEN_##PQ + PQH_COMP_PK_LEN_##CL)
#define PQH_TEST_KEM_SK_LEN(PQ, CL) (PQH_COMP_SK_LEN_##PQ + PQH_COMP_SK_LEN_##CL)
#define PQH_TEST_KEM_CT_LEN(PQ, CL) (PQH_COMP_CT_LEN_##PQ + PQH_COMP_CT_LEN_##CL)
#define PQH_TEST_KEM_SS_LEN(PQ, CL) 32
"""

ALL_STAGES = ("components", "kem", "concat", "sig", "backend")


class Tree:
    """A minimal repository layout in a temporary directory."""

    def __init__(self, algorithms, stages=ALL_STAGES, components=COMPONENTS, backend=BACKEND):
        self.root = tempfile.mkdtemp(prefix="pqh-gen-")
        self.write("src/common/components/components.def", components)
        if "kem" in stages:
            self.write("src/kem/test_kem/construction.def", KEM_CONSTRUCTION)
            self.write("src/kem/test_kem/test_kem.h", KEM_HEADER)
        if "concat" in stages:
            self.write("src/kem/test_concat/construction.def", CONCAT_CONSTRUCTION)
        if "sig" in stages:
            self.write("src/sig/test_sig/construction.def", SIG_CONSTRUCTION)
        if "backend" in stages:
            self.write("src/common/backend/testbe.def", backend)
        self.write("algorithms.yml", textwrap.dedent(algorithms))

    def write(self, rel, content):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)

    def read(self, rel):
        with open(os.path.join(self.root, rel), encoding="utf-8") as f:
            return f.read()

    def exists(self, rel):
        return os.path.exists(os.path.join(self.root, rel))

    def run(self, *args):
        return generate.main(["--root", self.root, *args])

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)


class GeneratorTest(unittest.TestCase):
    def tree(self, algorithms, **kw):
        t = Tree(algorithms, **kw)
        self.addCleanup(t.cleanup)
        return t

    def assertError(self, algorithms, fragment, **kw):
        t = self.tree(algorithms, **kw)
        with self.assertRaises(generate.GenError) as cm:
            generate.outputs(t.root)
        self.assertIn(fragment, str(cm.exception))

    # --- valid inputs ---------------------------------------------------------------------

    def test_empty(self):
        t = self.tree("kem: {}\nsig: {}\n")
        self.assertEqual(t.run(), 0)
        self.assertEqual(t.run("--check"), 0)
        self.assertIn("PQH_KEM_COMP__COUNT", t.read("src/common/components/comp_ids.h"))
        self.assertIn("set(PQH_ALL_ALGORITHMS\n)", t.read("cmake/alg_support_generated.cmake"))

    def test_selection_and_definition(self):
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
        cm = t.read("cmake/alg_support_generated.cmake")
        self.assertIn("KEM_test_kem_custom_b_e", cm)
        self.assertIn("set(PQH_ALG_COMPONENTS_KEM_test_kem_custom_b_e PQ_A CL_E)", cm)
        self.assertEqual(t.run("--check"), 0)

    def test_check_detects_changes_and_stale_files(self):
        t = self.tree("kem:\n  test_kem:\n    - TESTKEM-A-X\n    - TESTKEM-A-E\n")
        self.assertEqual(t.run(), 0)
        t.write("algorithms.yml", "kem:\n  test_kem:\n    - TESTKEM-A-X\n")
        self.assertEqual(t.run("--check"), 1)
        self.assertTrue(t.exists("src/kem/test_kem/testkem_a_e/variant.c"))
        self.assertEqual(t.run(), 0)
        self.assertFalse(t.exists("src/kem/test_kem/testkem_a_e/variant.c"))
        self.assertEqual(t.run("--check"), 0)

    def test_backends_md_keeps_notes(self):
        t = self.tree("kem: {}\n")
        self.assertEqual(t.run(), 0)
        md = t.read("docs/BACKENDS.md")
        self.assertIn("| PQ-A | yes (SEED_KEYGEN) |", md)
        self.assertIn("| SHA512 | yes |", md)
        md = md.replace("_To be written._", "Hand-written note.")
        t.write("docs/BACKENDS.md", md)
        self.assertEqual(t.run(), 0)
        self.assertIn("Hand-written note.", t.read("docs/BACKENDS.md"))

    @unittest.skipIf(shutil.which("cc") is None, "no C compiler")
    def test_generated_code_compiles(self):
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
        for rel in ("src/common/internal.h", "src/common/components/components.h"):
            shutil.copy(os.path.join(ROOT, rel), os.path.join(t.root, rel))
        for src in ("src/kem/test_kem/testkem_a_x/variant.c", "src/common/components/comp_ids.c"):
            subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only",
                            "-I", os.path.join(ROOT, "include"),
                            "-I", os.path.join(t.root, "build/include"),
                            "-I", os.path.join(t.root, "src"),
                            os.path.join(t.root, src)], check=True)

    # --- rejected inputs ------------------------------------------------------------------

    def test_unknown_construction(self):
        self.assertError("kem:\n  nope:\n    - X\n", "unknown KEM construction 'nope'")

    def test_wildcard(self):
        self.assertError("kem:\n  test_kem: all\n", "explicit list")
        self.assertError("kem:\n  test_kem:\n    - all\n", "wildcards are not allowed")

    def test_unknown_spec_algorithm(self):
        self.assertError("kem:\n  test_kem:\n    - NOPE\n", "not in the spec table")

    def test_definitions_not_allowed(self):
        self.assertError("""
            kem:
              test_concat:
                - name: X
                  components: [PQ_A]
        """, "does not allow defining new algorithms")

    def test_definition_fields(self):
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
        self.assertError("""
            kem:
              test_kem:
                - name: X
                  components: [PQ_A, NOPE]
                  label: x
        """, "unknown component 'NOPE'")

    def test_slot_assignment(self):
        self.assertError("""
            kem:
              test_kem:
                - name: X
                  components: [PQ_A, PQ_B]
                  label: x
        """, "cannot be assigned")

    def test_required_flag(self):
        self.assertError("""
            kem:
              test_kem:
                - name: X
                  components: [PQ_B, CL_E]
                  label: x
        """, "requires ['SEED_KEYGEN']")

    def test_unique_parameter(self):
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
        self.assertError("""
            kem:
              test_kem:
                - TESTKEM-A-X
                - TESTKEM-A-X
        """, "duplicate algorithm name")

    def test_one_varlen_component(self):
        self.assertError("""
            sig:
              test_sig:
                - name: X
                  components: [CL_S, CL_S2]
                  label: x
                  prehash: SHA512
        """, "cannot be assigned")

    def test_backend_flag_beyond_standard(self):
        self.assertError("kem: {}\n", "its standard does not define it",
                         backend=BACKEND.replace("PQH_BACKEND_KEM_IMPL(classical, CL_X, 0)",
                                                 "PQH_BACKEND_KEM_IMPL(pq, PQ_B, SEED_KEYGEN)"))

    def test_component_consistency(self):
        self.assertError("kem: {}\n", "SEED_KEYGEN must be set exactly when seed length > 0",
                         components='PQH_KEM_COMPONENT(Z, "Z", PQ, F, 1, 1, 1, 1, 0, SEED_KEYGEN)\n',
                         stages=("components",))


if __name__ == "__main__":
    unittest.main()
