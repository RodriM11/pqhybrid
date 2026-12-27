<!-- SPDX-License-Identifier: Apache-2.0 -->

# pqhybrid — Architecture and Design

## 1. Purpose and scope

pqhybrid is a C library of hybrid KEMs and hybrid signatures. A hybrid combines two or more independent algorithms (classical and/or post-quantum) according to a published construction (LAMPS composite, X-Wing, the TLS hybrid groups, …).

Permanently out of scope: standalone (non-hybrid) algorithms. Components are exposed only through hybrid algorithms; libraries such as liboqs and OpenSSL cover standalone use.

### 1.1 Design requirements

Every part of the design follows these requirements; a change that conflicts with one of them changes the requirement explicitly, in this section, first.

**Structure**

- **Minimal structure.** No struct, layer, indirection, file or configuration field exists unless something needs it now. Per-object data lives in the object (`PQH_KEM`, `PQH_SIG`), static data in `static const` definitions, and each construction has exactly the parameter type it needs; there are no generic descriptor or context types layered between them. Mechanisms without a current use (e.g. per-algorithm hooks) are not built in advance; they are recorded in §21.3 and added when needed, behind internal interfaces so that adding them never changes the public API.
- **liboqs-like organisation.** CMake build; common public KEM and signature APIs; one folder per construction and per algorithm; per-algorithm enablement and minimal builds; generated code committed to the repository (§12).
- **Strict layering.** Hybrids never call a cryptographic library directly: components, symmetric primitives and randomness are reached only through pqhybrid's internal APIs, and each layer calls only the layer below it (§3).
- **Compile-time resolution.** Backend and algorithm selection is resolved at build time through generated macros and tables; there is no runtime registry and no mutable global state besides backend contexts created in `PQH_init()`.

**Cryptographic definition**

- **Constructions own the cryptography.** Slots, wire order, combiners, domain separation, encodings, per-algorithm parameters and size rules are fixed in each construction's code, from its spec, never in configuration (§6.1).
- **Spec fidelity.** An algorithm defined by a spec produces exactly the outputs the spec defines, verified against its published vectors. Where pqhybrid has to define something the spec does not (e.g. secret-key formats for TLS groups, key combiners), the result is marked **pqhybrid-defined** or `standard = 0` and documented as not interoperable (§5.5, §6.4).
- **Hybrids only through published constructions.** New algorithms may be defined for a construction that allows it, with the per-algorithm parameters its spec requires; their outputs are marked non-standard (§12.1).
- **Raw secrets stay raw.** Algorithms whose spec defines no combiner return the spec's raw secret; key combiners are opt-in at runtime and bind the component ciphertexts. Each is either an SP 800-56C key derivation, following NIST SP 800-227, or a core function that Giacon, Heuer and Poettering prove keeps the combined KEM IND-CCA when one component is (GHP18, eprint 2018/024) (§6.4).

**Public API**

- **Crypto agility.** The public API never names an algorithm: algorithms are selected by name at runtime, enumerated, and sized from the object (§5.4).
- **No randomness API.** The library exposes no way to generate random bytes or to change their source; pqhybrid's own randomness is internal and fixed at build time (§10).
- **No derandomized API.** Deterministic behaviour exists only for tests, through internal entry points unreachable from the installed library (§10.3).
- **Raw encodings in v1.** Keys, ciphertexts and signatures are flat byte strings; no ASN.1, PEM or conversion functions (§5.5).

**Backends**

- **One backend per role, as a strict restriction.** Classical components, PQ components and symmetric primitives each come from exactly one configured backend, and that backend determines which algorithms exist in the build; there is no fallback between backends (§9.1).
- **Backend isolation.** pqhybrid never changes a backend's process-wide state (e.g. liboqs's random source) in production, and uses its own OpenSSL library context (§9.3, §10.1).
- **Extensibility.** Adding a backend adds files next to existing implementations and a CMake module; it does not change constructions or the public API (§9.4).

**Security and efficiency**

- **Secret hygiene.** Every secret temporary is cleansed, on the stack or on the heap; outputs are cleansed on failure; constructions never branch on secret data; signature verification always runs every component (§13).
- **Diagnostics without leakage.** Optional logging, compiled out by default, delivers records only to an application callback and never includes secrets or timing that depends on them (§13.1).
- **Efficiency.** Backend implementations resolved at compile time; name lookup only when an object is created; no unnecessary allocation or copying; component values addressed as slices of composite buffers; incremental hashing (§14).

**Quality**

- **Everything tested.** Every component, symmetric primitive, combiner and algorithm is covered by published vectors where they exist, negative and tamper tests, known answers (§15.2) and cross-backend interop where possible; CI runs sanitizers, Valgrind and constant-time checks on a build matrix (§15, §17).
- **Everything documented.** Every construction has its document, following the template; generated catalogues list every available construction and algorithm (`docs/ALGORITHMS.md`) and every backend with what it provides for each role (`docs/BACKENDS.md`); CI enforces all three (§19).
- **Conventions enforced by CI.** clang-format, SPDX headers (Apache-2.0), DCO sign-off, Conventional Commits, generator idempotency (§18).
- **Benchmarks.** Every algorithm can be benchmarked, with its components and pqhybrid's overhead reported separately (§16).

**Process**

- **Pull requests only.** All changes land through pull requests reviewed and merged by the maintainer; automated contributors open and update pull requests but never merge (§18). GitHub does not enforce this for the repository (no branch protection or required checks), so the rule is binding on contributors themselves and stated in `CLAUDE.md`.

## 2. Terminology

| Term | Meaning |
|---|---|
| **Component** | A single algorithm used as a building block: ML-KEM-768, X25519, ECDSA-P256, ML-DSA-65, … Identified by a `PQH_KEM_COMP_ID` or a `PQH_SIG_COMP_ID`. |
| **Role** | `classical`, `pq` or `symmetric`. Every component and symmetric primitive belongs to one role. |
| **Family** | The algorithm a component instantiates, independent of its parameter set: `MLKEM`, `HQC`, `MLDSA`, `ECDH`, `XDH`, `ECDSA`, `EDDSA`, `RSA`, … Used by constructions to assign components to slots, and by classical dispatch to reach the family's code. |
| **Symmetric primitive** | Hash, XOF, MAC or KDF used by constructions (SHA-2, SHA-3/SHAKE/cSHAKE, HMAC/HKDF, KMAC). |
| **Backend** | A library providing implementations for one or more roles: `openssl`, `liboqs` (an in-tree portable C `reference` backend is planned, §21.3). |
| **Construction** | A specification of how components are combined (LAMPS composite KEM, LAMPS composite signatures, X-Wing, RFC 10024, TLS HQC-KEM, TLS ML-KEM/X448). Named after the document that defines it. Implemented once. |
| **Variant** | A concrete algorithm of a construction: its components (one per slot) plus the construction's per-algorithm parameters. Either selected from the construction's spec table, or defined in `algorithms.yml`. Exposed publicly under its name. |

## 3. Layered architecture

```
 ┌──────────────────────────────────────────────────────────────────┐
 │ Public API         PQH_KEM_* / PQH_SIG_*, algorithms by name      │  include/pqhybrid/
 ├──────────────────────────────────────────────────────────────────┤
 │ Hybrid layer       constructions (one folder each)                │  src/kem/, src/sig/
 │                    └── algorithms (one folder each)               │
 ├──────────────────────────────────────────────────────────────────┤
 │ Component layer    uniform component KEM / SIG API                │  src/common/component_kem/
 │                    table: component → backend implementation      │  src/common/component_sig/
 │                    (same mechanism for classical and PQ)          │
 │ Symmetric layer    digests (sha2, sha3), kdfs (hkdf, kmac)        │  src/common/symmetric/
 ├──────────────────────────────────────────────────────────────────┤
 │ Backends           openssl | liboqs                               │  <backend>/ folders in each layer,
 │                    selected per role at configure time            │  common/backend/
 └──────────────────────────────────────────────────────────────────┘
```

Each layer calls only the layer directly below it. Backend selection is resolved entirely at compile time through generated macros; there is no runtime registry, and no mutable global state besides backend contexts created in `PQH_init()`.

## 4. Repository layout

```
pqhybrid/
├── CMakeLists.txt
├── algorithms.yml                                                    hybrid algorithms shipped by the library (§12)
├── cmake/
│   ├── options.cmake                                                 user-facing options
│   ├── backends.cmake                                                backend of each role, components they provide (§11.2, step 1)
│   ├── backends/
│   │   ├── openssl.cmake                                             dependency, version check, available components per role
│   │   └── liboqs.cmake
│   ├── alg_support.cmake                                             variant resolution, PQH_MINIMAL_BUILD
│   ├── alg_support_generated.cmake                                   generated
│   └── pqhybrid_config.h.cmake                                       template for the configuration header
├── include/pqhybrid/
│   ├── pqhybrid.h                                                    umbrella header
│   ├── common.h                                                      PQH_STATUS, PQH_init/PQH_destroy, memory helpers, version
│   ├── kem.h                                                         PQH_KEM API
│   ├── log.h                                                         logging callback and levels (§13.1)
│   └── sig.h                                                         PQH_SIG API
├── src/
│   ├── CMakeLists.txt
│   ├── common/
│   │   ├── common.c                                                  PQH_init/PQH_destroy, status strings
│   │   ├── mem.{h,c}                                                 cleanse, secure free
│   │   ├── lock.h                                                    static locks, POSIX or C11 (PQH_THREADS)
│   │   ├── log.{h,c}                                                 internal logging macros, callback delivery (§13.1)
│   │   ├── rand/                                                     internal pqh_randombytes (§10)
│   │   │   ├── rand.{h,c}                                            source selection (build time), test override
│   │   │   ├── rand_system.c                                         OS sources per platform
│   │   │   └── rand_openssl.c                                        OpenSSL DRBG (pqhybrid library context)
│   │   ├── layout.{h,c}                                              byte layouts: parts of a value, shared by KEMs and signatures (§19.1)
│   │   ├── layout_generated.h                                        generated: parts per value, for the algorithm with the most components (§12.2)
│   │   ├── names_generated.h                                         generated: length of the longest algorithm name (§6.4)
│   │   ├── components/
│   │   │   ├── components.def                                        component catalogue (hand-written, §7.1)
│   │   │   ├── comp_ids.{h,c}                                        component IDs and metadata (generated from components.def)
│   │   │   └── ec_scalar.{h,c}                                       P-256/P-384 group orders, private-scalar range check, ECPrivateKey (RFC 5915), without and with the public key
│   │   ├── backend/
│   │   │   ├── openssl.def                                           what the OpenSSL backend provides, per role (§9.2)
│   │   │   ├── openssl_helpers.{h,c}                                 library context, prefetched algorithms, EVP_PKEY <-> bytes
│   │   │   ├── liboqs.def
│   │   │   └── liboqs_helpers.{h,c}
│   │   ├── component_kem/
│   │   │   ├── component_kem.{h,c}                                   uniform API: table lookup (§7.4)
│   │   │   ├── component_kem_table.c                                 generated: component → implementation of its role's backend
│   │   │   ├── classical/
│   │   │   │   └── openssl/  kem_ecdh_openssl.c  kem_xdh_openssl.c   implementations of the OpenSSL backend for classical KEMs
│   │   │   └── pq/
│   │   │       ├── liboqs/  kem_liboqs.c                             all liboqs KEMs (ML-KEM, HQC, NTRU, FrodoKEM)
│   │   │       └── openssl/  kem_mlkem_openssl.c                     ML-KEM through OpenSSL (>= 3.5)
│   │   ├── component_sig/
│   │   │   ├── component_sig.{h,c}
│   │   │   ├── component_sig_table.c
│   │   │   ├── classical/
│   │   │   │   └── openssl/  sig_ecdsa_openssl.c  sig_eddsa_openssl.c
│   │   │   └── pq/
│   │   │       ├── liboqs/  sig_liboqs.c                                every liboqs signature (ML-DSA, SLH-DSA, round 3)
│   │   │       └── openssl/  sig_mldsa_openssl.c
│   │   └── symmetric/
│   │       ├── symmetric.h                                           umbrella header
│   │       ├── digest/
│   │       │   ├── digest.{h,c}                                      PQH_HASH_ID, one-shot hash by identifier
│   │       │   ├── sha2.{h,c}                                        generic API + compile-time dispatch
│   │       │   ├── sha3.{h,c}                                        (SHA3, SHAKE)
│   │       │   └── openssl/  sha2_openssl.c  sha3_openssl.c
│   │       └── kdf/
│   │           ├── hkdf.{h,c}                                        (includes HMAC)
│   │           ├── kmac.{h,c}
│   │           └── openssl/  hkdf_openssl.c  kmac_openssl.c
│   ├── kem/
│   │   ├── kem.c                                                     PQH_KEM_* implementation
│   │   ├── kem_table.c                                               generated: templates and layouts of the enabled algorithms
│   │   ├── kem_layout.{h,c}                                          byte layouts of the KEM algorithms (§19.1)
│   │   ├── lamps_composite_kem/                                      draft-ietf-lamps-pq-composite-kem-24
│   │   │   ├── construction.def                                      slots, parameters, spec algorithm table (§12.2)
│   │   │   ├── lamps_composite_kem.{h,c}
│   │   │   ├── CMakeLists.txt                                        adds the construction's sources
│   │   │   ├── mlkem768_ecdh_p256_sha3_256/  variant.c
│   │   │   └── mlkem1024_ecdh_p384_sha3_256/
│   │   ├── xwing/
│   │   │   ├── construction.def
│   │   │   ├── xwing.{h,c}
│   │   │   └── x_wing/
│   │   ├── cfrg_hybrid_kems_12/                                      draft-irtf-cfrg-hybrid-kems-12
│   │   │   ├── construction.def
│   │   │   ├── cfrg_hybrid_kems_12.{h,c}
│   │   │   ├── random_scalar.{h,c}                                   RandomScalar of the construction's groups
│   │   │   └── mlkem768_x25519_ug/  …
│   │   ├── common/
│   │   │   └── kem_concat.{h,c}                                      concatenation helper shared by the TLS constructions
│   │   ├── key_combiners/                                            optional KDF combiners for raw-secret algorithms (§6.4)
│   │   │   └── key_combiners.{h,c}
│   │   ├── rfc10024/                                                 RFC 10024 (ECDHE-MLKEM for TLS 1.3)
│   │   │   ├── construction.def
│   │   │   ├── rfc10024.{h,c}
│   │   │   └── x25519mlkem768/  secp256r1mlkem768/  secp384r1mlkem1024/
│   │   ├── rfc9954/                                                  RFC 9954, pqhybrid-defined combinations
│   │   │   ├── construction.def
│   │   │   ├── rfc9954.{h,c}
│   │   │   └── ntruhps2048677x25519/  mlkem768frodokem976aes/  …
│   │   ├── oqsprovider/                                              oqs-provider's hybrid KEMs, in its encodings
│   │   │   ├── construction.def
│   │   │   ├── oqsprovider.{h,c}
│   │   │   └── p384_mlkem768/  x448_mlkem768/  …
│   │   ├── tls_mlkem_x448_04/                                        draft-preussmattsson-tls-mlkem1024-x448-04
│   │   │   ├── construction.def
│   │   │   ├── tls_mlkem_x448_04.{h,c}
│   │   │   └── mlkem1024x448/  mlkem768x448/
│   │   └── tls_hqckem_03/                                            draft-preussmattsson-tls-hqckem-03
│   │       ├── construction.def
│   │       ├── tls_hqckem_03.{h,c}
│   │       ├── hqckem192x25519/  hqckem256x448/
│   │       ├── hqckem192mlkem768/  hqckem256mlkem1024/
│   │       └── hqckem192mlkem768x25519/  hqckem256mlkem1024x448/
│   └── sig/
│       ├── sig.c
│       ├── sig_table.c                                               generated: templates and layouts of the enabled algorithms
│       ├── sig_layout.{h,c}                                          byte layouts of the signature algorithms (§19.1)
│       ├── common/sig_composite.{h,c}                                composite message representative, length-prefixed signatures, keys, layouts (§6.5)
│       ├── rfc10073/                                                 RFC 10073 (composite ML-DSA)
│       │   ├── construction.def
│       │   ├── rfc10073.{h,c}
│       │   ├── mldsa44_ed25519_sha512/  mldsa44_ecdsa_p256_sha256/
│       │   ├── mldsa65_ecdsa_p256_sha512/  mldsa65_ecdsa_p384_sha512/
│       │   └── mldsa65_ed25519_sha512/  mldsa87_ecdsa_p384_sha512/
│       ├── composite_parallel_rfc9955/                                       composite signatures in parallel (§6.5)
│       │   ├── construction.def
│       │   ├── composite_parallel_rfc9955.{h,c}
│       │   └── mldsa65_mayo_3_sha512_par/  …  ecdsa_p384_sdith3_l5_gf2_short_sha512_par/   (48)
│       ├── composite_nested_rfc9955/                                         composite signatures with strong nesting (§6.5)
│       │   ├── construction.def
│       │   ├── composite_nested_rfc9955.{h,c}
│       │   └── ecdsa_p384_mldsa65_sha512_nest/  …  ecdsa_p384_sdith3_l5_gf2_short_sha512_nest/   (50)
│       └── oqsprovider/                                                      oqs-provider's hybrid signatures, in its encodings
│           ├── construction.def
│           ├── oqsprovider.{h,c}
│           └── p384_mldsa65/  p384_mayo3/  …
├── tests/                                                            see §15
├── scripts/
│   ├── generate.py                                                   code generator (§12)
│   ├── format.sh                                                     clang-format check/fix
│   ├── check_spdx.sh                                                 SPDX header in every file
│   ├── check_commits.sh                                              DCO sign-off and Conventional Commits
│   ├── check_docs.py                                                 every function documented, with parameters and result (§18)
│   ├── run_valgrind.py                                               the Valgrind selection of a build's tests (§15.4)
│   ├── check_constructions.py                                        construction documents and docs/ALGORITHMS.md, merged across builds (§19)
│   ├── update_docs.py                                                builds pqh_info once per PQ backend and runs check_constructions.py (§19.2)
│   └── vectors/                                                      importers for upstream test vectors (wycheproof.py, …), and
│                                                                     oqsprovider.c, which writes oqs-provider's own (§15.3)
├── docs/
│   ├── DESIGN.md  TODO.md
│   ├── ALGORITHMS.md                                                 catalogue of constructions and algorithms (generated, §19)
│   ├── BACKENDS.md                                                   backends available for each role, with what each provides (§19.3)
│   ├── constructions/                                                one document per construction (§19), as in src/
│   │   ├── TEMPLATE.md
│   │   ├── kem/                                                      lamps_composite_kem.md  xwing.md  rfc10024.md
│   │   │                                                             tls_mlkem_x448_04.md  tls_hqckem_03.md
│   │   │                                                             cfrg_hybrid_kems_12.md  rfc9954.md  oqsprovider.md
│   │   │                                                             key_combiners.md (§6.4)
│   │   └── sig/                                                      rfc10073.md  composite_parallel_rfc9955.md
│   │                                                                 composite_nested_rfc9955.md  oqsprovider.md
│   └── ADDING_AN_ALGORITHM.md  ADDING_A_CONSTRUCTION.md  ADDING_A_BACKEND.md
├── .github/workflows/                                                one workflow per concern (§17)
├── .github/actions/openssl/                                          OpenSSL >= 3.5 for CI: built and cached (Linux), Homebrew (macOS)
├── .clang-format
├── LICENSE  README.md
```

## 5. Public API

Headers live under `include/pqhybrid/`; all public identifiers use the `PQH_` prefix.

### 5.1 Common

```c
typedef enum {
    PQH_SUCCESS = 0,
    PQH_ERROR = -1,
    PQH_ERR_INVALID_ARG = -2,
    PQH_ERR_UNSUPPORTED = -3,
    PQH_ERR_VERIFY = -4,
    PQH_ERR_NOT_INIT = -5,        /* PQH_init() has not been called */
} PQH_STATUS;

PQH_STATUS PQH_init(void);       /* idempotent, thread-safe */
void       PQH_destroy(void);
const char *PQH_version(void);
void PQH_MEM_cleanse(void *p, size_t len);
void PQH_MEM_secure_free(void *p, size_t len);
```

`PQH_init()` initialises the configured backends (OpenSSL library context, prefetched algorithm objects). It must be called before any other function; objects created afterwards are immutable and may be shared between threads.

### 5.2 KEM

```c
typedef struct PQH_KEM {
    const char *method_name;      /* spec identifier, e.g. "X-Wing" */
    const char *construction;     /* "xwing", "lamps_composite_kem", "tls_hqckem_03", … */
    const char *spec;             /* e.g. "draft-connolly-cfrg-xwing-kem" */
    const char *spec_version;     /* pinned version */
    int standard;                 /* 1: output defined by the spec; 0: defined in algorithms.yml
                                     or produced through a key combiner (§6.4) */
    int raw_shared_secret;        /* 1: the spec defines no combiner; the shared secret is a raw
                                     concatenation meant for a protocol key schedule */
    const char *combiner;         /* key combiner applied (§6.4), or NULL */
    size_t length_public_key;
    size_t length_secret_key;
    size_t length_ciphertext;
    size_t length_shared_secret;
    /* algorithm implementation, as in OQS_KEM */
    PQH_STATUS (*keypair)(uint8_t *pk, uint8_t *sk);
    PQH_STATUS (*encaps)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    PQH_STATUS (*decaps)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    /* private */
    struct PQH_KEY_COMBINER *key_combiner; /* NULL unless a key combiner is active (§6.4) */
} PQH_KEM;

PQH_KEM   *PQH_KEM_new(const char *method_name);   /* NULL if unknown or not enabled */
void       PQH_KEM_free(PQH_KEM *kem);
PQH_STATUS PQH_KEM_keypair(const PQH_KEM *kem, uint8_t *pk, uint8_t *sk);
PQH_STATUS PQH_KEM_encaps(const PQH_KEM *kem, uint8_t *ct, uint8_t *ss, const uint8_t *pk);
PQH_STATUS PQH_KEM_decaps(const PQH_KEM *kem, uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

/* Raw-secret algorithms only (§6.4); NULL domain_sep selects the default */
PQH_KEM   *PQH_KEM_new_with_combiner(const char *method_name, const char *combiner_name,
                                     const uint8_t *domain_sep, size_t domain_sep_len);
int         PQH_KEM_combiner_count(void);
const char *PQH_KEM_combiner_identifier(size_t i);

int         PQH_KEM_alg_count(void);
const char *PQH_KEM_alg_identifier(size_t i);
int         PQH_KEM_alg_is_enabled(const char *method_name);
```

### 5.3 Signatures

```c
typedef struct PQH_SIG {
    const char *method_name;
    const char *construction;
    const char *spec;
    const char *spec_version;
    int standard;
    size_t length_public_key;
    size_t length_secret_key;
    size_t length_signature;      /* maximum; actual length returned by sign */
    size_t length_ctx_str_max;    /* maximum context string length; 0: contexts not supported */
    /* algorithm implementation */
    PQH_STATUS (*keypair)(uint8_t *pk, uint8_t *sk);
    PQH_STATUS (*sign)(uint8_t *sig, size_t *sig_len, const uint8_t *m, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
    PQH_STATUS (*verify)(const uint8_t *m, size_t mlen, const uint8_t *sig, size_t sig_len,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
} PQH_SIG;

PQH_SIG   *PQH_SIG_new(const char *method_name);
void       PQH_SIG_free(PQH_SIG *sig);
PQH_STATUS PQH_SIG_keypair(const PQH_SIG *sig, uint8_t *pk, uint8_t *sk);
PQH_STATUS PQH_SIG_sign(const PQH_SIG *sig, uint8_t *signature, size_t *signature_len,
                        const uint8_t *msg, size_t msg_len,
                        const uint8_t *ctx, size_t ctx_len, const uint8_t *sk);
PQH_STATUS PQH_SIG_verify(const PQH_SIG *sig, const uint8_t *msg, size_t msg_len,
                          const uint8_t *signature, size_t signature_len,
                          const uint8_t *ctx, size_t ctx_len, const uint8_t *pk);
/* alg_count / alg_identifier / alg_is_enabled as for KEM */
```

Signing and verification always take a context string. There are no separate context-less variants: one function per operation at every layer (public API, constructions, components). Context handling is checked by `PQH_SIG_sign`/`PQH_SIG_verify` before any cryptographic work:

| Input | Result |
|---|---|
| `ctx_len == 0` (with `ctx` NULL or not) | No context; accepted by every algorithm |
| `ctx_len > 0` and `length_ctx_str_max == 0` | `PQH_ERR_UNSUPPORTED`. `sign` produces no signature (`*signature_len = 0`, buffer cleansed); `verify` fails. The context is never silently ignored |
| `ctx_len > 0` and `ctx == NULL` | `PQH_ERR_INVALID_ARG` |
| `ctx_len > length_ctx_str_max` (RFC 10073: 255 bytes, as `len(ctx)` is a single byte) | `PQH_ERR_INVALID_ARG` |

All v1 signature algorithms (RFC 10073 and the composite signatures of §6.5) support context strings; the rule matters for future constructions that do not. The conformance and hybrid tests cover every row of the table.

### 5.4 Crypto agility: no algorithm-specific API

The public API contains no identifier naming an algorithm: no per-algorithm functions, name macros or length macros. Applications select algorithms by name at runtime (`PQH_KEM_new("X-Wing")`), enumerate them (`PQH_KEM_alg_count`, `PQH_KEM_alg_identifier`), and read every size from the object. Switching algorithm is a change of string, never of code. An application that sizes its buffers from the object works with any build of the same version; one that uses the build-wide maxima below must be compiled against the build it runs with, since the maxima depend on which algorithms are enabled.

To allow static allocation without naming algorithms, `pqhybrid_config.h` provides build-wide maxima over the enabled algorithms:

```c
#define PQH_KEM_MAX_LENGTH_PUBLIC_KEY     /* generated */
#define PQH_KEM_MAX_LENGTH_SECRET_KEY
#define PQH_KEM_MAX_LENGTH_CIPHERTEXT
#define PQH_KEM_MAX_LENGTH_SHARED_SECRET
#define PQH_SIG_MAX_LENGTH_PUBLIC_KEY
#define PQH_SIG_MAX_LENGTH_SECRET_KEY
#define PQH_SIG_MAX_LENGTH_SIGNATURE
```

The function pointers in `PQH_KEM`/`PQH_SIG` point to internal functions; applications call the `PQH_KEM_*`/`PQH_SIG_*` functions, which also apply key combiners (§6.4).

### 5.5 Encodings

#### 5.5.1 What the library offers

- **Format.** Every public key, secret key, ciphertext, signature and shared secret is a flat byte string: the component encodings (§7.2) concatenated in the construction's wire order, plus any framing the construction defines. There are no tags or ASN.1 structures in v1, and no length prefixes except the 4-byte length before each component signature of the composite signature constructions (§6.5), and the 4-byte length of the classical part at the start of the `oqsprovider` constructions' keys and signatures, as oqs-provider encodes them.
- **Origin of each encoding.** Where the construction's spec defines an encoding, pqhybrid uses it exactly. Where it does not (for example, TLS specs define no secret-key format, since TLS keys are ephemeral), pqhybrid defines one, and the construction document marks it as **pqhybrid-defined**: such encodings are not interoperable with other implementations.
- **Lengths.** All lengths except signatures are fixed per algorithm and available in the `PQH_KEM`/`PQH_SIG` objects; build-wide maxima are compile-time constants (§5.4). Signatures with a variable-length component (ECDSA, DER-encoded) have a maximum length; the actual length is returned by `sign`.
- **Input checks.** Callers pass buffers of the algorithm's fixed lengths; `verify` rejects signature lengths outside the algorithm's valid range. Component values are checked as their standards and the construction's spec require (e.g. ECDH public keys must be valid points on the curve; where the spec requires it, an all-zero X25519 or X448 shared secret is rejected). Constructions document which checks they perform.
- **No conversion API in v1.** pqhybrid does not split composite values into their components, convert between seed and expanded private-key forms, or produce DER/PEM (SubjectPublicKeyInfo, PKCS#8) structures. DER/PEM with OIDs is deferred (§21.3).

#### 5.5.2 Encodings per construction

Component encodings are listed in §7.2; `‖` is concatenation, in wire order. Entries marked † are fixed when each spec version is pinned and verified against its test vectors.

| Construction | Public key | Secret key | Ciphertext / signature | Shared secret |
|---|---|---|---|---|
| `lamps_composite_kem` | ML-KEM ek ‖ classical pk | ML-KEM seed d ‖ z (64) ‖ classical sk: raw for X25519/X448, RFC 5915 `ECPrivateKey` (DER, curve OID, no public key) for ECDH | ML-KEM ct ‖ classical ct | 32 bytes, SHA3-256 combiner |
| `rfc10073` | ML-DSA pk ‖ classical pk (ECDSA: uncompressed point) | ML-DSA seed (32) ‖ classical sk: raw for Ed25519, RFC 5915 `ECPrivateKey` (DER, curve OID, no public key) for ECDSA | ML-DSA sig ‖ classical sig (ECDSA: DER, variable length) | — |
| `xwing` | ML-KEM-768 ek (1184) ‖ X25519 pk (32) | 32-byte seed | ML-KEM-768 ct (1088) ‖ X25519 ct (32) | 32 bytes, SHA3-256 combiner |
| `rfc10024` | TLS client key share, in the group's order (ML-KEM first for X25519MLKEM768; ECDH first for the NIST-curve groups) | **pqhybrid-defined**: component secret keys in wire order, ML-KEM in expanded form (FIPS 203 decapsulation key) | TLS server key share, same order | Raw concatenation (`raw_shared_secret = 1`) |
| `tls_mlkem_x448_04` | ML-KEM ek ‖ X448 pk | **pqhybrid-defined**, as for `rfc10024` | ML-KEM ct ‖ X448 pk | Raw concatenation |
| `tls_hqckem_03` | HQC ek ‖ [ML-KEM ek] ‖ [classical pk] | **pqhybrid-defined**, as for `rfc10024` | HQC ct ‖ [ML-KEM ct] ‖ [classical ct] | Raw concatenation |
| `rfc9954` | The components' values in the definition's order, any number from two, at least one PQ. The shipped definitions put the EC group first, unless it is not FIPS-approved and a PQ KEM is; without an EC group, ML-KEM first; then ML-KEM, the other PQ KEM | **pqhybrid-defined**, as for `rfc10024` | Same order | Raw concatenation |
| `composite_parallel_rfc9955` | **pqhybrid-defined**: the components' public keys in the definition's order (ECDSA: uncompressed point) | **pqhybrid-defined**: the components' private keys in that order (ML-DSA expanded, FIPS 204; EC raw) | **pqhybrid-defined**: len ‖ sig for each component in that order, each len 4 bytes big-endian (ECDSA: DER, variable length) | — |
| `oqsprovider` (KEM) | len(classical pk) (4) ‖ the components' public keys, classical first except for oqs-provider's `reverse_share` algorithms, which put the PQ component first | len(classical sk) (4) ‖ the components' secret keys in that order: raw for X25519/X448, RFC 5915 `ECPrivateKey` (DER, curve OID and public key) for ECDH; ML-KEM expanded | The components' ciphertexts in that order | Raw concatenation in that order |
| `oqsprovider` (signature) | len(classical pk) (4) ‖ ECDSA uncompressed point ‖ PQ pk | len(classical sk) (4) ‖ RFC 5915 `ECPrivateKey` (DER, curve OID and public key) ‖ PQ sk (ML-DSA expanded) | len(ECDSA sig) (4) ‖ ECDSA sig (DER, variable length) ‖ PQ sig; both over the message, ECDSA hashing it as oqs-provider chooses from the PQ scheme's NIST category | — |
| `composite_nested_rfc9955` | **pqhybrid-defined**, as for `composite_parallel_rfc9955` | **pqhybrid-defined**, as for `composite_parallel_rfc9955` | **pqhybrid-defined**, as for `composite_parallel_rfc9955`; component i signs M′ and the signature before it | — |

For the TLS constructions, the expanded ML-KEM form is chosen for secret keys because decapsulation then needs no key expansion; these keys are not meant to be stored or exchanged with other implementations.

## 6. Hybrid layer

### 6.1 Constructions

A construction implements a spec once, generically over the algorithms it defines. Everything that is a cryptographic decision of the construction is fixed in its code, never in configuration:

- **Slots**: the components the construction combines (e.g. `pq` and `classical`), each with its type, role and the component flags it requires (§7.3.1; e.g. `SEED_KEYGEN` for X-Wing's `pq` slot and `PK_FROM_SK` for its `classical` slot).
- **Wire order**: how slots are laid out in keys, ciphertexts, signatures and combiner inputs. Usually a fixed slot order (LAMPS: `pq ‖ classical`); where the spec defines a rule instead, the construction implements the rule (RFC 10024: classical part first for NIST curves, PQ part first for X25519).
- **Combiner**: KDFs, prehashing, domain separation, encodings.
- **Per-algorithm parameters**: values the spec assigns to each algorithm individually (LAMPS: label; LAMPS signatures: label and prehash; CFRG hybrid KEMs: label, combiner and key format).
- **Size rules**: C macros over component constants.
- **Spec algorithm table**: every algorithm the spec defines, with its components and per-algorithm parameters.
- **Whether new algorithms may be defined** for it in `algorithms.yml` (LAMPS: yes; X-Wing: no).

Slots, parameters, the spec table and the definition policy are declared in the construction's `construction.def` (§12.2), which both the C code and the generator read.

Each construction has its own parameter type and exposes its operations, internally, as functions taking it:

```c
/* src/kem/lamps_composite_kem/lamps_composite_kem.h (internal) */
typedef struct {
    PQH_KEM_COMP_ID pq;
    PQH_KEM_COMP_ID classical;
    const uint8_t *label;
    size_t label_len;
} PQH_LAMPS_COMPOSITE_KEM_PARAMS;

PQH_STATUS pqh_lamps_composite_kem_keypair(const PQH_LAMPS_COMPOSITE_KEM_PARAMS *p, uint8_t *pk, uint8_t *sk);
PQH_STATUS pqh_lamps_composite_kem_encaps(const PQH_LAMPS_COMPOSITE_KEM_PARAMS *p, uint8_t *ct, uint8_t *ss,
                                const uint8_t *pk);
PQH_STATUS pqh_lamps_composite_kem_decaps(const PQH_LAMPS_COMPOSITE_KEM_PARAMS *p, uint8_t *ss, const uint8_t *ct,
                                const uint8_t *sk);
```

There is no generic construction interface: each construction's parameter type holds exactly what it needs. Generated code relies on naming conventions only, all in the construction's header `<construction>.h`:

| Item | Convention |
|---|---|
| Parameter type | `PQH_<CONSTRUCTION>_PARAMS`, with one field per slot (named after the slot; optional slots also have `int has_<slot>`) and per parameter (`BYTES`: `<name>` and `<name>_len`; `HASH`: `<name>`; `CHOICE`: `<name>`, of type `PQH_<CONSTRUCTION>_<NAME>` with values `PQH_<CONSTRUCTION>_<NAME>_<VALUE>`) |
| Operations | `pqh_<construction>_keypair/encaps/decaps` or `pqh_<construction>_keypair/sign/verify`, taking the parameter struct first |
| Shared names | A KEM and a signature construction may have the same name (`oqsprovider`). Their identifiers then take the type after the name, so that both can be built together: `PQH_<CONSTRUCTION>_KEM_PARAMS`, `PQH_<CONSTRUCTION>_KEM_PK_LEN`, `pqh_<construction>_kem_keypair`, and `_SIG` likewise. The `construction` field of the algorithm objects stays the bare name |
| Size rules | `PQH_<CONSTRUCTION>_PK_LEN`, `_SK_LEN`, `_CT_LEN`, `_SS_LEN` or `_SIG_LEN`, taking the component IDs of the slots in declaration order (`NONE` for an empty optional slot), then the values of the `CHOICE` parameters in declaration order, by their short names |
| Slot checks | `PQH_<CONSTRUCTION>_CHECK`, same arguments, expanding to `_Static_assert`s |
| Context strings | `PQH_<CONSTRUCTION>_CTX_STR_MAX` (signatures; 0 if unsupported); with `CTX_FROM_PQ`, `PQH_<CONSTRUCTION>_CTX_STR_MAX_FOR`, taking the slots' component IDs |
| Byte layout | `pqh_<construction>_layout(params, value, layout)`: the parts of each value in wire order, each with its component, content and length (`src/kem/kem_layout.h`, `src/sig/sig_layout.h`, sharing `src/common/layout.h`); a variable-length part (an ECDSA signature) gives its shortest and longest length. The construction documents draw it (§19.1), and `test_kem_algs` and `test_sig_algs` check it against the specs' tables |

The construction's own `CMakeLists.txt` adds its sources; it is included only when one of its algorithms is enabled.

### 6.2 Algorithms

Each algorithm listed in `algorithms.yml` has a folder whose `variant.c` is generated (§12), either from the construction's spec table entry or from the definition in `algorithms.yml`. It contains, all with internal linkage except the template:

- the construction's parameter struct, filled for this algorithm;
- three (KEM) or three (SIG) functions with the signatures of the `PQH_KEM`/`PQH_SIG` function pointers, each calling the construction's function with the parameter struct;
- a `const PQH_KEM` (or `PQH_SIG`) template with name, construction, spec, flags, sizes (from the construction's size macros) and the function pointers.

```c
/* src/kem/lamps_composite_kem/mlkem768_ecdh_p256_sha3_256/variant.c (generated) */
static const uint8_t label[] = { /* from the spec table */ };

static const PQH_LAMPS_COMPOSITE_KEM_PARAMS params = {
    .pq = PQH_COMP_ML_KEM_768,
    .classical = PQH_COMP_ECDH_P256,
    .label = label,
    .label_len = sizeof(label),
};
PQH_LAMPS_COMPOSITE_KEM_CHECK(ML_KEM_768, ECDH_P256);    /* slot constraints, as _Static_assert on component constants */

static PQH_STATUS keypair(uint8_t *pk, uint8_t *sk) { return pqh_lamps_composite_kem_keypair(&params, pk, sk); }
static PQH_STATUS encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    return pqh_lamps_composite_kem_encaps(&params, ct, ss, pk);
}
static PQH_STATUS decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    return pqh_lamps_composite_kem_decaps(&params, ss, ct, sk);
}

const PQH_KEM pqh_kem_template_lamps_composite_kem_mlkem768_ecdh_p256_sha3_256 = {
    .method_name = "MLKEM768-ECDH-P256-SHA3-256",
    .construction = "lamps_composite_kem",
    .spec = "draft-ietf-lamps-pq-composite-kem",
    .spec_version = "24",
    .standard = 1,
    .raw_shared_secret = 0,
    .length_public_key = PQH_LAMPS_COMPOSITE_KEM_PK_LEN(ML_KEM_768, ECDH_P256),
    .length_secret_key = PQH_LAMPS_COMPOSITE_KEM_SK_LEN(ML_KEM_768, ECDH_P256),
    .length_ciphertext = PQH_LAMPS_COMPOSITE_KEM_CT_LEN(ML_KEM_768, ECDH_P256),
    .length_shared_secret = 32,
    .keypair = keypair,
    .encaps = encaps,
    .decaps = decaps,
};
```

Templates are internal symbols (hidden in the shared library); their names never appear in public headers. Algorithm folders contain only generated files: behaviour specific to some of a construction's algorithms is implemented in the construction, controlled by its parameter struct, or in the components.

### 6.3 Data flow

`PQH_KEM_new(name)` looks the name up in a generated table of templates, allocates a `PQH_KEM` and copies the template into it, as `OQS_KEM_new` does. `PQH_KEM_decaps(kem, …)` calls `kem->decaps(…)`, then applies the key combiner if one is active (§6.4).

Inside a construction, components are addressed only through the component API, with slices computed from component metadata:

```c
/* kem_concat: shared secret = concatenation of component shared secrets.
 * `comp` lists the components in wire order, as computed by the calling construction. */
PQH_STATUS pqh_kem_concat_decaps(const PQH_KEM_COMP_ID *comp, size_t n, uint8_t *ss,
                                 const uint8_t *ct, const uint8_t *sk) {
    size_t o_ct = 0, o_sk = 0, o_ss = 0;
    for (size_t i = 0; i < n; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(comp[i]);
        PQH_STATUS r = pqh_comp_kem_decaps(comp[i], ss + o_ss, ct + o_ct, sk + o_sk);
        if (r != PQH_SUCCESS) {
            PQH_MEM_cleanse(ss, o_ss + m->ss_len);
            return r;
        }
        o_ct += m->ct_len; o_sk += m->sk_len; o_ss += m->ss_len;
    }
    return PQH_SUCCESS;
}
```

The TLS constructions (`rfc10024`, `tls_mlkem_x448_04`, `tls_hqckem_03`) all follow the concatenation design of RFC 9954 and share `src/kem/common/kem_concat.c`; each keeps its own construction file so that it can diverge if its spec does. `rfc9954` applies the same design to pqhybrid-defined combinations of any number of components from two, at least one PQ, in the order the definition lists them (`PQH_SLOT_LIST`, §12.2); the shipped ones combine an experimental PQ KEM with an EC group, with ML-KEM, or with both, which no spec defines; with a `-CT` key combiner they are the parallel KEM combiner of Giacon, Heuer and Poettering (docs/constructions/kem/rfc9954.md, Security notes). Their specs define no combiner: the shared secret is the concatenation of component secrets, meant to be fed into the TLS 1.3 key schedule, which also binds the handshake transcript. pqhybrid returns it unchanged, as the specs define it, and sets `raw_shared_secret = 1`. Callers outside TLS activate a key combiner (§6.4). The construction documents state this.

For signatures, the LAMPS composite construction builds the spec's message representative (prefix, domain separator, context, prehash of the message) through the symmetric layer, signs it with each component on its slice of the secret key, and concatenates the component signatures. Verification always runs every component verification and returns success only if all succeed; no early exit on the first failure. The pqhybrid-defined composite constructions (§6.5) build the same message representative, with prefixes of their own, through `src/sig/common/sig_composite.c`, which `rfc10073` shares, and add a length before each component signature.

### 6.4 Key combiners for raw-secret algorithms

For algorithms whose spec defines no combiner (`raw_shared_secret = 1`), a key combiner can be activated at runtime with `PQH_KEM_new_with_combiner()`. The returned object behaves as any `PQH_KEM`: `encaps` and `decaps` output the combined key, `length_shared_secret` is the combiner's output length, `combiner` names it and `standard = 0`. `PQH_KEM_new()` keeps returning the raw secret, as required for TLS. Activation is refused for algorithms whose spec defines a combiner (LAMPS composite KEM, X-Wing).

The combiners, their exact definitions and their security properties are in [docs/constructions/kem/key_combiners.md](constructions/kem/key_combiners.md). They come in two families. The **SP 800-56C** ones (`SHA3-256-CT`, `HKDF-SHA256-CT`, `KMAC256-CT`) derive the key from the concatenated secrets and ciphertexts, as NIST SP 800-227, Section 4.6, approves; their IND-CCA proof needs a random oracle. The **PRF-then-XOR** ones (`KMAC256-PRF-XOR-CT`, `HMAC-SHA256-PRF-XOR-CT`, `HMAC-SHA256-PRF-XOR-CT-OTHERS`) key one PRF per component with that component's secret and XOR the outputs, after Giacon, Heuer and Poettering (GHP18, eprint 2018/024); their IND-CCA proof is in the standard model, but they are not SP 800-56C methods. Every combiner takes the ciphertexts: without them, the combined KEM is not IND-CCA.

- Inputs are laid out in the algorithm's wire order; component lengths are fixed, so concatenations are unambiguous. The PRF-then-XOR combiners also need each Kᵢ and cᵢ: `pqh_key_combiner_new()` reads them from the algorithm's secret and ciphertext layouts (§19.1), which give one fixed-length part per component, in wire order, and refuses an algorithm whose layouts do not.
- The domain separator defaults to `"pqhybrid:" ‖ method_name ‖ ":" ‖ combiner_name`, unique per combination; the caller may override it.
- A combiner is a static **method** (`PQH_KEY_COMBINER_METHOD`: name, output length, separator limit, derivation) plus the parameters of one object: the component lengths, the raw secret's and the ciphertext's lengths, and the domain separator. The derivation receives the combiner itself and reads what it needs from it, so every method has the same signature and uses all of its arguments. These form a `PQH_KEY_COMBINER`, allocated by `PQH_KEM_new_with_combiner()` in one block with its domain separator, and owned by the `PQH_KEM` through its single private field `key_combiner` (NULL without a combiner). Parameters a future combiner needs are added to the combiner, not to `PQH_KEM`.

Internal definitions (`src/kem/key_combiners/key_combiners.h`, not installed):

```c
/* One static const method per combiner */
typedef struct {
    const char *name;                 /* "SHA3-256-CT" */
    size_t out_len;                   /* combined shared secret length */
    size_t max_domain_sep_len;        /* KMAC256-CT, KMAC256-PRF-XOR-CT: 512, the backend's
                                         customisation limit */
    PQH_STATUS (*derive)(uint8_t *out, const struct PQH_KEY_COMBINER *c,
                         const uint8_t *raw_ss,   /* K1 || ... || Kn, c->raw_ss_len bytes */
                         const uint8_t *ct);      /* c1 || ... || cn, c->ct_len bytes */
} PQH_KEY_COMBINER_METHOD;

/* The combiner of one PQH_KEM: its method and parameters, in one allocation */
typedef struct PQH_KEY_COMBINER {
    const PQH_KEY_COMBINER_METHOD *method;
    size_t n;                                   /* components */
    size_t ss_part_len[PQH_LAYOUT_MAX_PARTS];   /* each Ki */
    size_t ct_part_len[PQH_LAYOUT_MAX_PARTS];   /* each ci */
    size_t raw_ss_len, ct_len;                  /* their sums */
    size_t domain_sep_len;
    uint8_t domain_sep[];   /* flexible array member: its bytes follow the struct in the
                               same allocation, sizeof(PQH_KEY_COMBINER) + domain_sep_len */
} PQH_KEY_COMBINER;

const PQH_KEY_COMBINER_METHOD *pqh_key_combiner_method_find(const char *name);
PQH_KEY_COMBINER *pqh_key_combiner_new(const PQH_KEY_COMBINER_METHOD *method, const char *alg_name,
                                       size_t raw_ss_len, const uint8_t *domain_sep,
                                       size_t domain_sep_len);   /* NULL domain_sep: the default */
void              pqh_key_combiner_free(PQH_KEY_COMBINER *combiner);
PQH_STATUS        pqh_key_combiner_derive(const PQH_KEY_COMBINER *combiner, uint8_t *out,
                                          const uint8_t *raw_ss, const uint8_t *ct);
```

How it is used:

- `PQH_KEM_new_with_combiner()` checks `raw_shared_secret` and looks the method up. `pqh_key_combiner_new()` reads the component lengths from the algorithm's layouts and, without a caller's domain separator, builds the default one in a stack buffer (bounded by the generated `PQH_ALG_NAME_MAX_LEN`); then one allocation checks the separator's length against the method's limit and copies it; `PQH_KEM_new_with_combiner()` then checks that the ciphertext lengths add up to the algorithm's ciphertext. The object then gets `key_combiner`, `combiner` (the method's name) and `length_shared_secret = method->out_len`. The symmetric layer always provides every primitive the combiners use, so there is no per-combiner dependency to check; one is added if a symmetric backend ever provides a subset.
- `encaps` and `decaps` first run the construction as for a raw object, into a stack buffer for the raw secret. Both the raw secret and the ciphertext are already in the algorithm's wire order, so they are exactly the K₁ ‖ … ‖ Kₙ and c₁ ‖ … ‖ cₙ inputs of the combiner; the PRF-then-XOR combiners find each Kᵢ and cᵢ in them with the combiner's component lengths. The raw secret is then cleansed. On any failure, the output is cleansed.
- `PQH_KEM_free()` frees the combiner with its domain separator (public data, so it is not cleansed).
- The exact encodings are pqhybrid's, not a published specification: they interoperate only with implementations adopting the same definitions. Combiners defined by future specifications (e.g. CFRG generic hybrid KEM combiners) are added under their spec names.
- Combiners use the symmetric layer and add the corresponding symmetric primitives to the build dependencies of raw-secret algorithms.
- Binding the encapsulation keys (`-CT-EK` combiners) is deferred (§21.3).
- No combiner assembles its inputs into a buffer. `SHA3-256-CT` hashes them incrementally. `KMAC256-CT` takes them as separate KMAC inputs (key, data, customisation string). `HKDF-SHA256-CT` produces a single SHA-256 block, so its HKDF-Expand is one HMAC, T(1) = HMAC-SHA256(PRK, c₁ ‖ … ‖ cₙ ‖ domain_sep ‖ 0x01) (RFC 5869 §2.3), computed incrementally. This also avoids the backend's own limit on HKDF info (OpenSSL: 32 KiB), so its domain separator has no length limit. `KMAC256-PRF-XOR-CT` passes each Kᵢ and the whole ciphertext to KMAC as they are. The HMAC-SHA256 PRF-then-XOR combiners feed each HMAC the ciphertext parts it takes, then the domain separator, so leaving cᵢ out needs no copy; their domain separators have no length limit either. Each PRF output is XORed into the output as it is computed, and the 32-byte temporary is cleansed.
- Tests (`tests/hybrid/test_key_combiners.c`): known answers per combiner computed independently, through the combiners of X25519MLKEM768 (two components) and HQCKEM192MLKEM768X25519 (three, so that a middle ciphertext is left out); every raw-secret algorithm with every combiner, its component lengths adding up to the algorithm's secret and ciphertext lengths, its output equal to the combiner applied to the raw secret and the ciphertext; changing the first or last byte of any component's ciphertext changes the derived key; the default and a caller's domain separator; the refusals. Every (algorithm, combiner) pair also has a regression known answer (§15.2).

### 6.5 Composite signatures (pqhybrid-defined)

RFC 10073 combines ML-DSA with one traditional signature. pqhybrid adds two constructions of its own, `composite_parallel_rfc9955` and `composite_nested_rfc9955` (named after RFC 9955, which describes both the parallel and the nested construction), that combine any number of signature components, at least two, at least one of them PQ, in the order an algorithm's definition lists them. Nothing in the constructions depends on which schemes the components are. No specification defines them: every algorithm is defined in `algorithms.yml` (`standard = 0`), and every encoding is **pqhybrid-defined**. They follow the parallel and strong-nesting constructions of the hybrid-signature literature (RFC 9955, *Hybrid Signature Spectrums*; Bindel et al., eprint 2017/460, combiners C_∥ and C_str-nest; Bindel and Hale, eprint 2023/423), extended to any number of components in the usual way. `composite_parallel_rfc9955` is plan item 9 (§21.2), `composite_nested_rfc9955` item 10.

**What both share.** The construction is easiest to follow on one algorithm, ECDSA-P384-MLDSA65-MAYO-3-SHA512-PAR:

1. **Components and their order.** The construction takes a list of signature components (`PQH_SLOT_LIST`, §12.2): any number, at least two, of any role and family, with at least one PQ component and none twice. The order is the order in which the definition lists them, and it is used for the public key, the private key, the signature and signing. Here the definition lists ECDSA P-384, then ML-DSA-65, then MAYO-3. The shipped algorithms list the EC component first, then ML-DSA, then the round 3 signature, as a convention; the constructions do not impose it.
2. **Keys.** The public key is the components' public keys concatenated in that order; the private key is their private keys concatenated, each in its component's native form (ML-DSA's expanded, FIPS 204, as liboqs provides it). There are no length fields: every key length is fixed per component.
3. **Message representative.** Each algorithm has a label, `PQHSIG-` followed by its name (here `PQHSIG-ECDSA-P384-MLDSA65-MAYO-3-SHA512-PAR`). The components sign
   M′ = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M),
   as in RFC 10073, §3.2, where Prefix is the construction's own 32-byte ASCII string, `pqhybrid-composite-parallel-sigs` or `pqhybrid-composite-strong-nested`, ctx the caller's context string (at most 255 bytes, since len(ctx) is one byte) and M the message. The prefixes differ from each other and from RFC 10073's `CompositeAlgorithmSignatures2025`, so an M′ of one construction is never an M′ of another; within a construction no label is the beginning of another (`PREFIX_FREE`, §12.2), so M′ also determines the algorithm.
4. **Component contexts.** The label is also passed as the context string to every component that accepts one (`CTX_STR`), and the others sign M′ with an empty context. Of the v1 components, ML-DSA and SLH-DSA accept one; the round 3 signatures and the EC components do not. An algorithm without such a component (ECDSA P-384 with a round 3 signature) still keeps the algorithms apart through M′, which contains the label and which every component signs.
5. **Signature encoding.** Every component signature is preceded by its length, 4 bytes big-endian:
   signature = len₁ ‖ σ₁ ‖ … ‖ lenₙ ‖ σₙ.
   The lengths cost 4 bytes per component. They make the signature parse unambiguously whatever the components' lengths and order: without them, only one variable-length component could be allowed, and only in the last position (§7.3.1).
6. **Verification.** `verify` reads the length fields strictly: it rejects a length that runs past the end of the signature, a length outside the component's signature lengths (`sig_min_len`–`sig_max_len`) and any byte after the last component signature. It then verifies every component, each whatever the others return, and succeeds only if all do. Neither step stores anything per component, so no limit on the number of components follows from the code.

**`composite_parallel_rfc9955`.** Every component signs M′ independently (step 3), and the signature is the encoding of step 5. Example: σ₁ = ECDSA-P384(M′), σ₂ = ML-DSA-65(M′, ctx = Label), σ₃ = MAYO-3(M′). A forger must break every component, and an attacker who can forge only some components cannot strip the others: the label binds the algorithm into M′ (and into ML-DSA's context), so a component signature is not valid in another algorithm, nor with fewer components (RFC 9955, non-separability).

**`composite_nested_rfc9955`.** Component i signs M′ followed by the signatures of the components before it, in their encoding: for the components 1 to n in the definition's order, σᵢ = Signᵢ(M′ ‖ len₁ ‖ σ₁ ‖ … ‖ lenᵢ₋₁ ‖ σᵢ₋₁), with the label as context for the components that accept one. Example: σ₁ = ECDSA-P384(M′), σ₂ = ML-DSA-65(M′ ‖ len₁ ‖ σ₁, ctx = Label), σ₃ = MAYO-3(M′ ‖ len₁ ‖ σ₁ ‖ len₂ ‖ σ₂). Each later component therefore also signs the earlier signatures (strong nesting, C_str-nest in eprint 2017/460), so none of them can be removed or replaced, even by another valid signature of the same message under the same key, without breaking the later ones; in parallel, such a replacement verifies. What component i signs is the prefix of M′ ‖ signature that ends where its length field starts, so both operations keep M′ and the signature side by side in one stack buffer, bounded by M′'s longest length and the build's longest signature (`PQH_SIG_MAX_LENGTH_SIGNATURE`, §13). Verification checks the length fields first, as in step 6, then verifies every component over its prefix. Its names end in `-NEST` (see below).

**Algorithms.** The shipped algorithms are at categories 3 and 5 only; ML-DSA-65 at category 3, ML-DSA-87 at category 5, and ECDSA P-384 at both. Several round 3 schemes define more than one parameter set per category, so a name gives the exact parameter set pqhybrid uses (§7.1), as the component is named:

| Scheme | Category 3 | Category 5 |
|---|---|---|
| MAYO | `MAYO-3` | `MAYO-5` |
| SNOVA | `SNOVA_III_K` | `SNOVA_V_K` |
| UOV | `OV-III-pkc-skc` | `OV-V-pkc-skc` |
| QR-UOV | `QRUOV-3q31L10-shake` | `QRUOV-5q31L10-shake` |
| SQIsign | `SQIsign-p500-27` | `SQIsign-p664-17` |
| FAEST | `FAEST-EM-192S` | `FAEST-EM-256S` |
| MQOM | `mqom3_cat3_gf2_shorter_ct` | `mqom3_cat5_gf2_shorter_ct` |
| SDitH | `SDitH3-L3-gf2-short` | `SDitH3-L5-gf2-short` |

A name lists the components in order, then the prehash, then the construction: `-PAR` for `composite_parallel_rfc9955`, `-NEST` for `composite_nested_rfc9955`. For example, `MLDSA65-MAYO-3-SHA512-PAR` and `ECDSA-P384-MLDSA87-SDitH3-L5-gf2-short-SHA512-NEST`. The suffix keeps the names of the two constructions apart when they combine the same components, and says which construction an algorithm uses.

| Construction | Combinations | Algorithms |
|---|---|---|
| `composite_parallel_rfc9955` | ML-DSA + each round 3 signature; ECDSA P-384 + each round 3 signature; ECDSA P-384 + ML-DSA + each round 3 signature | 48 |
| `composite_nested_rfc9955` | ECDSA P-384 + ML-DSA; ML-DSA + each round 3 signature; ECDSA P-384 + each round 3 signature; ECDSA P-384 + ML-DSA + each round 3 signature | 50 |

ECDSA with ML-DSA in parallel is not shipped: it is RFC 10073's design, which pqhybrid ships under that spec. The round 3 signatures are implemented through liboqs only (§7.4), so these algorithms are available with `PQH_PQ_BACKEND=liboqs`.

**Tests.** No published vectors exist. `tests/hybrid/test_sig_algs.c` checks every algorithm against sizes written from the components' specifications; round trips with contexts of 0, 16 and 255 bytes, and a 256-byte context rejected; M′ rebuilt independently, the signature split independently by its length fields, and each component signature verified on its own; rejection of another message or context, a changed byte in each component signature, each length field changed, a truncated or extended signature, a component signature from another key pair and swapped component signatures; and the byte layouts. For nesting, each component signature is verified over M′ followed by the bytes before it, and after the first not over M′ alone; the first component signature taken from another signature of the same message under the same key fails nested and verifies in parallel. `tests/hybrid/test_composite_parallel_rfc9955.c` and `test_composite_nested_rfc9955.c` run the constructions directly on four components that no shipped algorithm has (ECDSA P-256, ECDSA P-384, Ed25519 and ML-DSA-65). Every algorithm also has a regression known answer of pqhybrid's own outputs, from the deterministic test mode (§10.3, §15.2).

## 7. Component layer

### 7.1 Identity and metadata

Components are declared once, by hand, in `src/common/components/components.def`, one line per component, with one macro per component type:

```c
/*                ID          name          role       family pk    sk    ct    ss  seed coins flags */
PQH_KEM_COMPONENT(ML_KEM_768, "ML-KEM-768", PQ,        MLKEM, 1184, 2400, 1088, 32, 64,  0,    SEED_KEYGEN | C2PRI)
PQH_KEM_COMPONENT(HQC_3,      "HQC-3",      PQ,        HQC,   4514, 32,   8978, 32, 0,   0,    C2PRI)
PQH_KEM_COMPONENT(X25519,     "X25519",     CLASSICAL, XDH,   32,   32,   32,   32, 0,   32,   PK_FROM_SK | ENCAPS_DERAND)

/*                ID                 name                 role       family pk    sk    sig_min sig_max seed flags */
PQH_SIG_COMPONENT(ML_DSA_65,         "ML-DSA-65",         PQ,        MLDSA, 1952, 4032, 3309,   3309,   32,  SEED_KEYGEN | CTX_STR)
PQH_SIG_COMPONENT(ECDSA_P256_SHA256, "ECDSA-P256-SHA256", CLASSICAL, ECDSA, 65,   32,   8,      72,     0,   VARLEN_SIG)
PQH_SIG_COMPONENT(ED25519,           "Ed25519",           CLASSICAL, EDDSA, 32,   32,   64,     64,     0,   PK_FROM_SK)
```

Backend-specific names and availability are not in this file; they live in each backend's code and CMake module (§9.2). From `components.def`, the generator produces `comp_ids.{h,c}`. KEM and signature components have separate ID types, counts and metadata types, so each carries only the fields that apply to it, and a KEM ID cannot index the signature table or the reverse:

```c
typedef enum { PQH_COMP_ML_KEM_768, PQH_COMP_HQC_3, PQH_COMP_X25519, /* … */
               PQH_KEM_COMP__COUNT } PQH_KEM_COMP_ID;
typedef enum { PQH_COMP_ML_DSA_65, PQH_COMP_ECDSA_P256_SHA256, PQH_COMP_ED25519, /* … */
               PQH_SIG_COMP__COUNT } PQH_SIG_COMP_ID;

typedef struct {
    const char *name;             /* "ML-KEM-768" */
    PQH_ROLE role;                /* CLASSICAL or PQ */
    PQH_FAMILY family;            /* MLKEM, HQC, ECDH, XDH, RSA, … */
    size_t pk_len, sk_len, ct_len, ss_len;
    size_t seed_len;              /* SEED_KEYGEN only, else 0 */
    size_t coins_len;             /* ENCAPS_DERAND only, else 0 */
    uint32_t flags;               /* PQH_COMP_F_* (§7.3.1) */
} PQH_KEM_COMP_META;

typedef struct {
    const char *name;             /* "ECDSA-P256-SHA256" */
    PQH_ROLE role;
    PQH_FAMILY family;            /* MLDSA, ECDSA, EDDSA, RSA, … */
    size_t pk_len, sk_len;
    size_t sig_min_len;           /* equal to sig_max_len unless VARLEN_SIG */
    size_t sig_max_len;
    size_t seed_len;              /* SEED_KEYGEN only, else 0 */
    uint32_t flags;               /* SEED_KEYGEN, PK_FROM_SK, CTX_STR, VARLEN_SIG (PQH_COMP_F_*) */
} PQH_SIG_COMP_META;

const PQH_KEM_COMP_META *pqh_kem_comp_meta(PQH_KEM_COMP_ID id);
const PQH_SIG_COMP_META *pqh_sig_comp_meta(PQH_SIG_COMP_ID id);
```

Component names are unique across both types, so enumerator names (`PQH_COMP_<ID>`) never collide.

### 7.2 Canonical encodings

For each component, pqhybrid fixes one encoding, out of the several an algorithm may admit, for each of its values (public key, secret key, ciphertext, signature, shared secret). Every backend must produce and accept exactly that format, converting to and from its own internal representation. Many algorithms admit several encodings; for ECDSA-P256, a public key can be a SEC1 uncompressed point (65 bytes), a compressed point (33 bytes) or a DER SubjectPublicKeyInfo, and a signature can be DER (up to 72 bytes) or raw `r ‖ s` (64 bytes). OpenSSL natively produces DER signatures; other libraries produce `r ‖ s`. Fixing one format per value means that keys and ciphertexts do not depend on the backend that produced them, that constructions can locate each component's part of a composite value from component lengths alone, and that outputs match the spec's test vectors whatever the backend.

Where a pinned spec requires a particular encoding, the component's format is the spec's. If two constructions ever need different encodings of the same algorithm, they become two component IDs: the encoding is part of a component's identity.

| Component | Public key | Secret key | Ciphertext / signature | Shared secret |
|---|---|---|---|---|
| X25519 / X448 | raw, RFC 7748 (32 / 56) | raw scalar (32 / 56), unclamped | ephemeral public key | raw DH output; an all-zero output (small-order peer point) is rejected |
| ECDH P-256/384/521 | SEC1 uncompressed point, checked on the curve | fixed-length big-endian scalar in [1, n−1]¹ | ephemeral public key | x-coordinate, fixed length |
| ECDSA P-256/384 | SEC1 uncompressed point, checked on the curve | fixed-length big-endian scalar in [1, n−1]¹ | DER, variable length; only the canonical encoding verifies | — |
| Ed25519 | raw (32) | raw (32), RFC 8032 | raw (64) | — |
| ML-KEM / ML-DSA | FIPS 203 / 204 | per pinned spec (seed or expanded)¹ | FIPS 203 / 204 | FIPS 203 |
| SLH-DSA (SHA2 / SHAKE, 128/192/256, s/f) | FIPS 205: `PK.seed ‖ PK.root` (2n) | FIPS 205: `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root` (4n) | FIPS 205, pure SLH-DSA | — |
| HQC-1 / HQC-3 / HQC-5 | ek: 2241 / 4514 / 7237 | 32-byte seed, as in liboqs 0.17.0 (FIPS 207 pending) | 4433 / 8978 / 14421 | 32 |
| Round 3 additional signatures (MAYO, SNOVA, UOV, QR-UOV, SQIsign, FAEST, MQOM, SDitH; categories 3 and 5) | as in liboqs 0.17.0 (`components.def`) | as in liboqs 0.17.0 | as in liboqs 0.17.0, fixed length | — |

¹ Final choice fixed when each construction's spec version is pinned. The classical components implemented so far use fixed-length scalars; a construction whose spec stores the classical private key in another form converts in the construction (`lamps_composite_kem` wraps the scalar in a fixed RFC 5915 `ECPrivateKey`; `oqsprovider` in one that also carries the public key, and checks on use that it is the scalar's).

HQC parameter sets are named HQC-1, HQC-3 and HQC-5 (security categories 1, 3 and 5), with sizes from the current HQC specification pending FIPS 207. Constructions may use other names for them (draft-preussmattsson-tls-hqckem-03 writes HQC-KEM-128/192/256); algorithm names keep the spec's identifiers (e.g. HQCKEM192MLKEM768), while component IDs use the HQC specification's names (`HQC_1`, `HQC_3`, `HQC_5`). liboqs 0.17.0 implements these parameter sets as `hqc_1`, `hqc_3` and `hqc_5`, with exactly these sizes and the 32-byte seed as secret key.

NTRU-HPS-2048-677 and NTRU-HPS-4096-821 (NIST round-3 NTRU, categories 3 and 5) and FrodoKEM-976-AES and FrodoKEM-1344-AES (ISO/IEC 18033-2:2006/Amd 2:2026, the salted variant) are PQ KEMs outside NIST's standards, used by `rfc9954` only. NTRU-HPS is not NTRU+, the KEM South Korea's KpqC competition selected. Their component IDs follow liboqs's names (`NTRU_HPS2048677`, `FRODOKEM_976_AES`, …), their sizes those of their NIST submissions, which liboqs 0.17.0 implements; FrodoKEM-976's shared secret is 24 bytes. eFrodoKEM, meant for ephemeral keys only, is not a component.

The round 3 candidates of NIST's additional signatures process (FAEST, MAYO, MQOM, QR-UOV, SDitH, SNOVA, SQIsign and UOV) are PQ signatures outside NIST's standards. Most of them define several parameter sets per category; pqhybrid uses one of each scheme at categories 3 and 5: MAYO-3/5, SNOVA_III_K/V_K (without AES), OV-III/V-pkc-skc (compressed keys), QRUOV-3q31L10/5q31L10 (SHAKE), SQIsign-p500-27/p664-17, FAEST-EM-192S/256S, mqom3_cat3/cat5_gf2_shorter_ct and SDitH3-L3/L5-gf2-short. Their component IDs and names follow liboqs's (`MAYO_3`, `OV_III_PKC_SKC`, …), their sizes those liboqs 0.17.0 implements. Every signature of these sets has the same length. None takes a context string (liboqs's `_with_ctx_str` functions of these schemes accept only an empty context, given as NULL) or has seed key generation, and liboqs reports none as strongly unforgeable. SQIsign's encoding has bits that verification ignores (a few bits of its last field elements, observed with liboqs 0.17.0), so a valid signature can be changed into another valid signature of the same message.

Classical key agreement is exposed as a KEM: encapsulation generates an ephemeral key pair, the ciphertext is the ephemeral public key, and the shared secret is the DH output. The ephemeral private key is the randomness of that encapsulation, so derandomised encapsulation (`ENCAPS_DERAND`, §7.3.1) takes it as its coins.

**All-zero X25519/X448 outputs.** X25519(k, P) and X448(k, P) are all zero exactly when P is a small-order point (the clamped scalar is a multiple of the cofactor). RFC 7748 §6.1 allows implementations to check for this and abort. The XDH components always do: encapsulation to a small-order public key and decapsulation of a small-order ciphertext return `PQH_ERROR`. OpenSSL applies this check unconditionally, and the component does not undo it. Key pairs and ciphertexts produced honestly never give an all-zero output. Whether a point is small-order depends only on that public value, so the error reveals nothing about a private key. Every construction inherits the check. For the TLS hybrids it is what the protocol requires (RFC 8446 §7.4.2). X-Wing and the LAMPS composite KEM compute the DH output without the check, and would combine the all-zero value; their security does not need it, since the combiner also hashes the ML-KEM secret. pqhybrid deliberately keeps the error there too, so that the classical component rejects the same inputs in every construction. Each construction document records this under its deviations.

### 7.3 Uniform component API

```c
PQH_STATUS pqh_comp_kem_keypair(PQH_KEM_COMP_ID id, uint8_t *pk, uint8_t *sk);
PQH_STATUS pqh_comp_kem_keypair_from_seed(PQH_KEM_COMP_ID id, uint8_t *pk, uint8_t *sk,
                                          const uint8_t *seed);
PQH_STATUS pqh_comp_kem_pk_from_sk(PQH_KEM_COMP_ID id, uint8_t *pk, const uint8_t *sk);
PQH_STATUS pqh_comp_kem_encaps(PQH_KEM_COMP_ID id, uint8_t *ct, uint8_t *ss, const uint8_t *pk);
PQH_STATUS pqh_comp_kem_encaps_derand(PQH_KEM_COMP_ID id, uint8_t *ct, uint8_t *ss,
                                      const uint8_t *pk, const uint8_t *coins);
PQH_STATUS pqh_comp_kem_decaps(PQH_KEM_COMP_ID id, uint8_t *ss, const uint8_t *ct, const uint8_t *sk);

PQH_STATUS pqh_comp_sig_keypair(PQH_SIG_COMP_ID id, uint8_t *pk, uint8_t *sk);
PQH_STATUS pqh_comp_sig_keypair_from_seed(PQH_SIG_COMP_ID id, uint8_t *pk, uint8_t *sk,
                                          const uint8_t *seed);
PQH_STATUS pqh_comp_sig_pk_from_sk(PQH_SIG_COMP_ID id, uint8_t *pk, const uint8_t *sk);
PQH_STATUS pqh_comp_sig_sign(PQH_SIG_COMP_ID id, uint8_t *sig, size_t *sig_len,
                             const uint8_t *m, size_t mlen,
                             const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
PQH_STATUS pqh_comp_sig_verify(PQH_SIG_COMP_ID id, const uint8_t *m, size_t mlen,
                               const uint8_t *sig, size_t sig_len,
                               const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
```

Semantics, enforced by the conformance tests:

- Components without native context support return `PQH_ERR_UNSUPPORTED` for a non-empty `ctx`; they never ignore it.
- `sig_len` is set by the component; callers size buffers with `sig_max_len`.
- `keypair_from_seed` exists for components with `SEED_KEYGEN` (§7.3.1). It is a functional capability required by some constructions (X-Wing, seed-form LAMPS keys), not a test feature.
- `pk_from_sk` exists for components with `PK_FROM_SK` (§7.3.1): it computes the public key of a given private key, for constructions whose secret key does not carry the component's public key (X-Wing, LAMPS composite KEM). It generates nothing, so it is distinct from `keypair_from_seed`: the private key is an input, not an output.
- `encaps_derand` exists for KEM components with `ENCAPS_DERAND` (§7.3.1): encapsulation with its randomness, `coins_len` bytes, given instead of drawn, so the same coins and public key always give the same ciphertext and secret. It is a functional capability for constructions that define how the encapsulation randomness is drawn (the CFRG hybrid KEMs: sk_E = RandomScalar(random(32))), and the operation derandomised encapsulation KATs will use (§21.3, item 2).
- Components cleanse their internal copies of secrets; output buffers are cleansed on failure.
- Output buffers must not overlap any input buffer; components do not support aliasing.

The uniform API dispatches every component, classical or PQ, the same way: through a table indexed by component ID (§7.4).

Constructions use the family to assign a definition's components to slots: `tls_hqckem_03` distinguishes its `hqc` and `mlkem` slots, both PQ KEMs, by family.

#### 7.3.1 Component flags

`flags` records properties of a component beyond its sizes. Constructions declare which flags each slot requires, and which flags a parameter value requires (`PQH_PARAM_REQUIRES`, §12.2); an algorithm whose component lacks a required flag cannot be built.

| Flag | Meaning | Components in v1 | Required by |
|---|---|---|---|
| `SEED_KEYGEN` | The component's standard defines deterministic key generation from a fixed-length seed, and pqhybrid exposes it internally as `keypair_from_seed(seed, pk, sk)` with `seed_len` bytes of seed | ML-KEM (64-byte `d ‖ z`, FIPS 203), ML-DSA (32-byte ξ, FIPS 204), SLH-DSA (`SK.seed ‖ SK.prf ‖ PK.seed`, 3n bytes, the inputs of `slh_keygen_internal`, FIPS 205) | X-Wing (PQ slot: the secret key is a seed expanded into the ML-KEM seed); LAMPS composite KEM and signatures (PQ slot), where the pinned spec stores the PQ private key in seed form† |
| `PK_FROM_SK` | The public key is a function of the private key, and pqhybrid exposes that function internally as `pk_from_sk(sk, pk)`. Key generation is not involved: the private key is given | X25519 / X448 (`X25519(k, 9)`, `X448(k, 5)`, RFC 7748 §6), ECDH and ECDSA P-256 / P-384 (Q = d·G, SEC 1 §3.2.1), Ed25519 (RFC 8032 §5.1.5) | X-Wing (classical slot: the X25519 private key is taken from the expanded seed); LAMPS composite KEM (classical slot: tradPK is recomputed from tradSK for the combiner) |
| `CTX_STR` | The signature component accepts a context string natively, and binds it into the signature (FIPS 204 / 205: up to 255 bytes) | ML-DSA, SLH-DSA | RFC 10073 (PQ slot) and `composite_parallel_rfc9955` (any component that has it): the construction passes its label to ML-DSA as context |
| `C2PRI` | The PQ KEM is shown ciphertext second-preimage resistant (draft-irtf-cfrg-hybrid-kems-12, §6.1.2) | ML-KEM ([XWING], eprint 2024/039), HQC ([CHH_25], "Starfighters — on the general applicability of X-Wing", eprint 2025/1397) | CFRG hybrid KEMs (PQ slot, with the C2PRI combiner, the CG framework) |
| `ENCAPS_DERAND` | The component's standard defines encapsulation as a function of explicit randomness, and pqhybrid exposes it internally as `encaps_derand(ct, ss, pk, coins)` with `coins_len` bytes of coins | X25519 / X448 and ECDH P-256 / P-384: the coins are the ephemeral private key, in the component's private-key encoding (`coins_len = sk_len`); ct is its public key and ss the DH output with pk. ML-KEM defines it too (`ML-KEM.Encaps_internal` with a 32-byte m, FIPS 203), to be added with §21.3, item 2 | CFRG hybrid KEMs (classical slot: the ephemeral key is drawn by RandomScalar) |
| `VARLEN_SIG` | The component's signature length varies from one signature to another, between `sig_min_len` and `sig_max_len` | ECDSA (DER encoding, §7.2) | Any signature construction concatenating components without length prefixes: the generator allows at most one `VARLEN_SIG` component per algorithm, and only in the last position of the wire order, so that its length is the remainder of the composite signature. `verify` accepts composite lengths in the resulting range. A construction that puts each component signature's length before it (`LENGTH_PREFIXED`, §12.2; the composite signatures of §6.5) has neither restriction |

Components without `CTX_STR` return `PQH_ERR_UNSUPPORTED` when given a non-empty context, rather than ignoring it. `SEED_KEYGEN` and `PK_FROM_SK` are distinct: the first derives a key pair from a seed, as the standard's key generation does with its random input; the second computes only the public key of a private key the caller already has. Classical keys have no standard seed form (RFC 7748, RFC 8032 and SEC 1 define the private key itself as the random input), so XDH, ECDH, Ed25519 and ECDSA do not carry `SEED_KEYGEN`; constructions that derive a classical private key from their own seed (X-Wing) take the derived bytes as the private key and call `pk_from_sk`. Components that share a key type share its capabilities: ECDH and ECDSA on a curve use the same EC key pairs (§7.2), so they carry the same key flags, and the OpenSSL backend implements their key generation and `pk_from_sk` once (`pqh_openssl_ec_comp_keypair`, `pqh_openssl_ec_comp_pk_from_sk`), as the entries of both. Nor does HQC: its secret key is a 32-byte seed from which decapsulation expands the key pair, but the current HQC specification defines no key generation taking a caller-supplied seed, and liboqs 0.17.0 does not provide one (`OQS_KEM_hqc_*_keypair_derand` returns an error and the keypair seed length is 0). The CFRG hybrid KEMs therefore store HQC keys in the draft's alternative, expanded format (§21.3, item 17).

#### 7.3.2 Algorithm and backend levels

`SEED_KEYGEN`, `PK_FROM_SK`, `ENCAPS_DERAND` and `CTX_STR` describe what a component's *standard* defines; whether a *backend* implements it for that component is a separate fact. They are therefore checked twice:

| Level | Declared in | Checked by | Effect |
|---|---|---|---|
| Algorithm | `flags` in `components.def` | The generator and the generated `_Static_assert`s | An algorithm whose component, by its standard, cannot have a flag its slot requires is rejected, whatever the backend |
| Backend | Each backend's `.def` file, CMake module and implementation files, per component (e.g. liboqs 0.17.0 provides seed key generation for ML-KEM through `OQS_KEM_ml_kem_*_keypair_derand` with a 64-byte seed, but not for HQC, ML-DSA or SLH-DSA, whose public API has no seeded key generation; OpenSSL 3.5 provides it for ML-KEM, ML-DSA and SLH-DSA through the `seed` key-generation parameter; context strings in liboqs's and OpenSSL's ML-DSA and SLH-DSA) | Configure time (§11.2) | An algorithm is available only if the backend selected for each component's role implements every flag its slot requires |

A consequence in v1: with the default `PQH_PQ_BACKEND=liboqs`, the constructions whose PQ signature slot requires `SEED_KEYGEN` (RFC 10073) are unavailable, since liboqs 0.17.0 lacks ML-DSA seed key generation; they are built with `PQH_PQ_BACKEND=openssl` (§21.3, item 19).

**Flags depending on the installation.** A backend's `.def` file can mark some of the flags it supports for a component as depending on the installed library, with a fourth argument: `PQH_BACKEND_SIG_IMPL(pq, ML_DSA_65, SEED_KEYGEN | CTX_STR, SEED_KEYGEN)` declares that pqhybrid's implementation provides seed key generation when the installed library does. The backend's CMake module detects each such flag, by checking for the function in the installed headers rather than by version, and sets `PQH_<BE>_HAS_<FLAG>_<ID>`; `pqh_refine_backend_flags()` (`cmake/backend_flags.cmake`) then keeps a detected flag and passes the macro to the implementation files, which set the corresponding function pointer only under it, and removes an undetected one, so that the availability check disables the algorithms that need it. A flag is absent unless detected. `docs/BACKENDS.md` marks such flags with †. No backend declares one yet: liboqs's seeded ML-DSA key generation will be the first (§21.3, item 19).

At run time, an operation a backend does not implement for a component (such as `keypair_from_seed`, `pk_from_sk` or `encaps_derand`) has a NULL function pointer in that backend's tables, and the dispatch returns `PQH_ERR_UNSUPPORTED`. The configure-time check prevents any enabled algorithm from needing such an operation, so this path is a safeguard, not a behaviour users see.

`VARLEN_SIG` and `C2PRI` are *property flags*: they have only the algorithm level, a backend `.def` file cannot declare them, and the configure-time availability check ignores them. `C2PRI` is a proof about the algorithm, which holds for every correct implementation. `VARLEN_SIG` describes pqhybrid's canonical encoding of the component (§7.2), which every backend must produce whatever its native format (e.g. a backend producing raw `r ‖ s` ECDSA signatures converts them to DER), so it cannot vary between backends either.

### 7.4 Component implementations

Classical and PQ components, KEMs and signatures, are implemented and reached through one mechanism. What differs between components (encodings, curves, padding, the backend's own API) is handled inside each backend's implementation files; the dispatch does not know about roles or families.

**Input checks of a component's standard.** Checks that a component's standard makes part of its algorithm belong to the backend's implementation of that algorithm, and pqhybrid does not add them on top of a backend. Examples: the ML-KEM encapsulation and decapsulation key checks (FIPS 203 §7.2–7.3), EC public-key validation, the RFC 7748 all-zero check (§7.2), and whatever HQC-KEM checks FIPS 207 specifies. The component reports a backend's rejection as `PQH_ERROR` (§13.1), and the conformance tests check that each check rejects. If a backend lacks a check that the standard requires, the gap is documented, in the backend notes and in the Deviations of the constructions affected, until the backend implements it. Checks that a construction defines beyond its components' standards are the construction's: the TLS key-share lengths, the LAMPS ECPrivateKey framing, and so on. So are pqhybrid's canonical encodings, such as accepting only uncompressed EC points.

**Implementation entries.** A backend implements a component by defining one `static const` entry of the type matching the component's type:

```c
/* src/common/component_kem/component_kem.h (internal) */
typedef struct {
    PQH_STATUS (*keypair)(const void *h, uint8_t *pk, uint8_t *sk);
    PQH_STATUS (*keypair_from_seed)(const void *h, uint8_t *pk, uint8_t *sk,
                                    const uint8_t *seed);              /* NULL if not implemented */
    PQH_STATUS (*pk_from_sk)(const void *h, uint8_t *pk, const uint8_t *sk); /* NULL if not implemented */
    PQH_STATUS (*encaps)(const void *h, uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    PQH_STATUS (*encaps_derand)(const void *h, uint8_t *ct, uint8_t *ss, const uint8_t *pk,
                                const uint8_t *coins);                 /* NULL if not implemented */
    PQH_STATUS (*decaps)(const void *h, uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
    const void *h;                                                      /* backend-specific data */
} PQH_COMP_KEM_IMPL;

/* src/common/component_sig/component_sig.h (internal) */
typedef struct {
    PQH_STATUS (*keypair)(const void *h, uint8_t *pk, uint8_t *sk);
    PQH_STATUS (*keypair_from_seed)(const void *h, uint8_t *pk, uint8_t *sk,
                                    const uint8_t *seed);              /* NULL if not implemented */
    PQH_STATUS (*pk_from_sk)(const void *h, uint8_t *pk, const uint8_t *sk); /* NULL if not implemented */
    PQH_STATUS (*sign)(const void *h, uint8_t *sig, size_t *sig_len,
                       const uint8_t *m, size_t mlen,
                       const uint8_t *ctx, size_t ctxlen, const uint8_t *sk);
    PQH_STATUS (*verify)(const void *h, const uint8_t *m, size_t mlen,
                         const uint8_t *sig, size_t sig_len,
                         const uint8_t *ctx, size_t ctxlen, const uint8_t *pk);
    const void *h;                                                      /* backend-specific data */
} PQH_COMP_SIG_IMPL;
```

`h` carries whatever the backend's functions need for that component:

| Backend file | Components | `h` |
|---|---|---|
| `component_kem/classical/openssl/kem_ecdh_openssl.c` | ECDH P-256/384/521 | curve name and coordinate size |
| `component_kem/classical/openssl/kem_xdh_openssl.c` | X25519, X448 | OpenSSL key type and key size |
| `component_kem/pq/liboqs/kem_liboqs.c` | every KEM liboqs provides (ML-KEM, HQC, …) | struct of liboqs's per-algorithm KEM functions (`OQS_KEM_ml_kem_768_encaps`, …) |
| `component_kem/pq/openssl/kem_mlkem_openssl.c` | ML-KEM | `EVP_KEM` and key-management objects prefetched in `PQH_init()` |
| `component_sig/classical/openssl/sig_ecdsa_openssl.c` | ECDSA P-256/384 | curve name, digest, maximum DER length |
| `component_sig/classical/openssl/sig_eddsa_openssl.c` | Ed25519 (Ed448 later) | OpenSSL key type |
| `component_sig/pq/liboqs/sig_liboqs.c` | every signature liboqs provides (ML-DSA, SLH-DSA, the round 3 additional signatures) | struct of liboqs's per-algorithm signature functions, including the context-string variants |
| `component_sig/pq/openssl/sig_mldsa_openssl.c` | ML-DSA | `EVP_SIGNATURE` and key-management objects prefetched in `PQH_init()` |

A backend groups its entries into files as its API requires: one file per family when the code differs per family (OpenSSL classical), one file for all components of a type when the backend's API is uniform (liboqs). Implementation file names always carry the backend as a suffix (`kem_ecdh_openssl.c`, `sha2_openssl.c`), even inside the backend's folder, so a file is identifiable on its own. Entries are named `pqh_<role>_<backend>_<component>` (e.g. `pqh_pq_liboqs_ml_kem_768`, `pqh_classical_openssl_ecdsa_p256_sha256`).

**Tables.** `component_kem_table.c` and `component_sig_table.c` are generated from `components.def`: for each component, they select the entry of the backend configured for the component's role.

```c
/* component_kem_table.c (generated) */
const PQH_COMP_KEM_IMPL *const pqh_comp_kem_table[PQH_KEM_COMP__COUNT] = {
#if defined(PQH_PQ_BACKEND_LIBOQS)
    [PQH_COMP_ML_KEM_768] = &pqh_pq_liboqs_ml_kem_768,
#elif defined(PQH_PQ_BACKEND_OPENSSL)
    [PQH_COMP_ML_KEM_768] = &pqh_pq_openssl_ml_kem_768,
#endif
#if defined(PQH_CLASSICAL_BACKEND_OPENSSL)
    [PQH_COMP_ECDH_P256] = &pqh_classical_openssl_ecdh_p256,
    [PQH_COMP_X25519]    = &pqh_classical_openssl_x25519,
#endif
    /* … */
};

/* component_sig_table.c (generated) */
const PQH_COMP_SIG_IMPL *const pqh_comp_sig_table[PQH_SIG_COMP__COUNT] = {
#if defined(PQH_PQ_BACKEND_LIBOQS)
    [PQH_COMP_ML_DSA_65] = &pqh_pq_liboqs_ml_dsa_65,
#elif defined(PQH_PQ_BACKEND_OPENSSL)
    [PQH_COMP_ML_DSA_65] = &pqh_pq_openssl_ml_dsa_65,
#endif
#if defined(PQH_CLASSICAL_BACKEND_OPENSSL)
    [PQH_COMP_ECDSA_P256_SHA256] = &pqh_classical_openssl_ecdsa_p256_sha256,
    [PQH_COMP_ED25519]           = &pqh_classical_openssl_ed25519,
#endif
    /* … */
};
```

Entries are guarded so that only components used by enabled algorithms are compiled.

**Dispatch.** One function per operation, identical for every component of a type:

```c
PQH_STATUS pqh_comp_kem_encaps(PQH_KEM_COMP_ID id, uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    const PQH_COMP_KEM_IMPL *impl = pqh_comp_kem_table[id];
    return impl->encaps(impl->h, ct, ss, pk);
}

PQH_STATUS pqh_comp_sig_sign(PQH_SIG_COMP_ID id, uint8_t *sig, size_t *sig_len,
                             const uint8_t *m, size_t mlen,
                             const uint8_t *ctx, size_t ctxlen, const uint8_t *sk) {
    const PQH_COMP_SIG_IMPL *impl = pqh_comp_sig_table[id];
    return impl->sign(impl->h, sig, sig_len, m, mlen, ctx, ctxlen, sk);
}
```

`keypair_from_seed`, `pk_from_sk` and `encaps_derand` check for a NULL pointer and return `PQH_ERR_UNSUPPORTED` (§7.3.2). Component-level rules, such as rejecting a non-empty context for components without `CTX_STR`, are applied by each backend's entry functions and checked by the conformance tests.

**Interop tests.** With `PQH_TEST_INTEROP`, entries of a non-selected backend that is linked anyway (e.g. OpenSSL's ML-KEM and ML-DSA when liboqs is the PQ backend) are compiled too; tests call them directly. They are never reachable through the tables.

## 8. Symmetric layer

`src/common/symmetric/` has two groups, `digest/` and `kdf/`, each following the same pattern as components: the generic API and its compile-time dispatch at the top of the group, and one folder per backend holding its implementation files, selected by `PQH_SYMMETRIC_BACKEND`. `symmetric.h` only includes the primitives' headers.

| Files | Primitives | Backends |
|---|---|---|
| `digest/sha2.{h,c}` | SHA-256, SHA-384, SHA-512 (one-shot and incremental) | openssl |
| `digest/digest.{h,c}` | `PQH_HASH_ID` (SHA-256/384/512, SHA3-256/384/512), output length and one-shot hash by identifier, for `HASH` construction parameters | — (uses sha2/sha3) |
| `digest/sha3.{h,c}` | SHA3-256/384/512, SHAKE128/256 (one-shot and incremental; SHAKE output squeezed incrementally) | openssl |
| `kdf/hkdf.{h,c}` | HMAC (one-shot and incremental), HKDF-Extract, HKDF-Expand | openssl |
| `kdf/kmac.{h,c}` | KMAC128/256 | openssl |

A second symmetric backend adds a `<backend>/` folder in `digest/` and in `kdf/`, with a file `<primitive>_<backend>.c` for each primitive it provides, and an `#elif` branch in each dispatch file. Incremental contexts (`pqh_sha2_ctx`, `pqh_sha3_ctx`, `pqh_hmac_ctx`) hold a pointer to state owned by the backend selected in the build (OpenSSL: an `EVP_MD_CTX`, or an `EVP_MAC_CTX` for HMAC); each backend's file interprets it, and every context ends with a `final` or `release` call that frees it.

cSHAKE is not provided: no v1 construction uses it (KMAC, which is built on cSHAKE, comes from OpenSSL's `EVP_MAC`), and OpenSSL provides cSHAKE digests (`CSHAKE-128`, `CSHAKE-256`) only from 4.0. When a construction needs it, it is added to the OpenSSL backend under `OPENSSL_VERSION_NUMBER >= 0x40000000L`, and the constructions using it are available only when building against OpenSSL 4.0 or later (§21.3). OpenSSL's KMAC accepts keys of 4 to 512 bytes and customisation strings of up to 512 bytes; `pqh_kmac` returns `PQH_ERR_UNSUPPORTED` outside these limits.

Each KDF type has its own API, because their inputs differ and constructions always call the KDF their spec names:

```c
PQH_STATUS pqh_hkdf_extract(PQH_HASH_ID h, const uint8_t *salt, size_t salt_len,
                            const uint8_t *ikm, size_t ikm_len, uint8_t *prk);
PQH_STATUS pqh_hkdf_expand(PQH_HASH_ID h, const uint8_t *prk, size_t prk_len,
                           const uint8_t *info, size_t info_len, uint8_t *out, size_t out_len);
PQH_STATUS pqh_kmac(PQH_KMAC_ID k, const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len,
                    const uint8_t *custom, size_t custom_len, uint8_t *out, size_t out_len);
```

When a construction lets its variants choose a KDF, the construction switches on the variant parameter. A KDF from one backend always uses that backend's own hashes internally.

In v1, OpenSSL is the only symmetric backend. A portable `reference` implementation is deferred (§21.3).

## 9. Backends

### 9.1 Roles and selection

```sh
-DPQH_CLASSICAL_BACKEND=openssl     # openssl | none
-DPQH_PQ_BACKEND=liboqs             # liboqs | openssl
-DPQH_SYMMETRIC_BACKEND=openssl     # openssl
```

Selection is a strict restriction: the selected backend determines which components or primitives exist for that role. With `PQH_PQ_BACKEND=openssl`, only the PQ algorithms OpenSSL ships are available; HQC and other algorithms only liboqs has are not. There is no fallback between backends. `PQH_CLASSICAL_BACKEND=none` gives PQ/PQ-only builds; `PQH_PQ_BACKEND` has no `none`.

In v1, OpenSSL (≥ 3.5) is the only classical and symmetric backend, and one of two PQ backends (with liboqs ≥ 0.17.0). Since every build needs symmetric primitives, OpenSSL is a required dependency in v1, including PQ/PQ-only builds.

### 9.2 What a backend consists of

| Part | Location | Content |
|---|---|---|
| Declaration | `src/common/backend/<name>.def` | What the backend provides: name, minimum version, and per role the components it implements with the flags it supports for each (§7.3.2), the symmetric primitives, and whether it can be a random source. Read by the table generator, the CMake modules and the documentation generator |
| CMake module | `cmake/backends/<name>.cmake` | `find_package`, minimum version check, refinement of the declared components from the installed library |
| Helpers | `src/common/backend/<name>_helpers.{h,c}` | init/cleanup, test-RNG hook, shared conversion code |
| Implementations | `component_{kem,sig}/<role>/<name>/`, `symmetric/digest/<name>/`, `symmetric/kdf/<name>/` | component implementation entries (§7.4); one file per symmetric primitive provided |

Availability is declared once, in the backend's `.def` file, and refined at configure time against the installed library: the OpenSSL version, liboqs's `oqsconfig.h` (`OQS_ENABLE_KEM_*` and `OQS_ENABLE_SIG_*` macros, since liboqs can be built with a subset of its algorithms), and the flags marked as depending on the installation (§7.3.2).

```c
/* src/common/backend/liboqs.def */
PQH_BACKEND(liboqs, "liboqs", "0.17.0")

/*                  role ID           flags supported (§7.3.2) */
PQH_BACKEND_KEM_IMPL(pq, ML_KEM_768,  SEED_KEYGEN)
PQH_BACKEND_KEM_IMPL(pq, ML_KEM_1024, SEED_KEYGEN)
PQH_BACKEND_KEM_IMPL(pq, HQC_3,       0)
PQH_BACKEND_SIG_IMPL(pq, ML_DSA_65,   CTX_STR)  /* no seed key generation in liboqs 0.17.0 */
/* a flag provided only by some installations (§7.3.2): role, ID, flags, conditional flags */
/* PQH_BACKEND_SIG_IMPL(pq, ML_DSA_65, SEED_KEYGEN | CTX_STR, SEED_KEYGEN) */
/* … */
```

### 9.3 Backends in v1

- **openssl** (≥ 3.5): classical, PQ (ML-KEM, ML-DSA) and symmetric roles, and the `openssl` random source. The minimum is enforced at configure time (the installation found), at compile time (an `#error` against the headers used) and in `PQH_init()` (the libcrypto loaded, which can differ from the one built against). Uses a library-owned `OSSL_LIB_CTX` with the default provider loaded, isolated from the application's default context and providers, created in `PQH_init()` and freed in `PQH_destroy()`. Digest, MAC and KDF objects (`EVP_MD`, `EVP_MAC`, `EVP_KDF`) are fetched once in `PQH_init()`. Key operations create their contexts by name in pqhybrid's library context (`EVP_PKEY_CTX_new_from_name`, `EVP_DigestSignInit_ex`), whose method store caches the fetched implementations; OpenSSL has no API that creates these contexts from a prefetched `EVP_KEYMGMT`. Errors are reported through the thread's error queue between a mark set by each backend function and the end of that function, and removed there, so the application's own entries are left untouched (§13.1). The marks cost about 25 ns per call and can be compiled out with `PQH_OPENSSL_ERROR_MARKS=OFF`: OpenSSL's errors then stay in the thread's queue, as after a direct OpenSSL call, for the application to handle; failures are still logged.
  As PQ backend it implements ML-KEM (`EVP_PKEY_encapsulate`/`decapsulate`, seed key generation through `OSSL_PKEY_PARAM_ML_KEM_SEED`), and ML-DSA and SLH-DSA (`EVP_PKEY_sign_message_init` with the prefetched `EVP_SIGNATURE`, context strings through `OSSL_SIGNATURE_PARAM_CONTEXT_STRING`, hedged signing, seed key generation through `OSSL_PKEY_PARAM_ML_DSA_SEED` / `OSSL_PKEY_PARAM_SLH_DSA_SEED`), whose operations are shared (`sig_pq_openssl.c`) and whose parameter sets are in one file per algorithm. Keys are imported per operation with `EVP_PKEY_fromdata`, which runs OpenSSL's FIPS 203 / 204 key checks; rejected peer keys are logged at DEBUG, unusable own keys at ERROR.
- **liboqs** (≥ 0.17.0): PQ role, the default PQ backend; ML-KEM, ML-DSA, SLH-DSA (liboqs's pure `slh_dsa_pure_*` sets), HQC, NTRU-HPS, FrodoKEM and the round 3 additional signatures (§7.1). liboqs's macro names mix cases (`OQS_ENABLE_SIG_snova_SNOVA_III_K`) and prefix some schemes with their family (`uov_ov_…`, `mqom_mqom3_…`), so `cmake/backends/liboqs.cmake` maps the component IDs to them and compares without case. The minimum is enforced, as for OpenSSL, at configure time (`OQS_VERSION_TEXT` in the installed `oqsconfig.h`), at compile time (an `#error` against `OQS_VERSION_MAJOR`/`MINOR`/`PATCH` of the headers used) and in `PQH_init()` (`OQS_version()` of the library loaded). A development version counts as its release number (liboqs main, `0.18.0-dev`, as 0.18.0), so new liboqs functionality can be used before a release. Availability is refined from `oqsconfig.h`: a component whose `OQS_ENABLE_KEM_*`/`OQS_ENABLE_SIG_*` is off is not provided. `PQH_init()` calls `OQS_init()`, which is idempotent; `PQH_destroy()` never calls `OQS_destroy()`, which is process-wide and would affect other liboqs users. Entry points are the per-algorithm functions (`OQS_KEM_ml_kem_768_encaps`, `OQS_SIG_ml_dsa_65_sign_with_ctx_str`, …), called directly without `OQS_KEM`/`OQS_SIG` objects. liboqs reports failures as an `OQS_STATUS` without detail; each becomes a log record (component `backend/liboqs`): DEBUG for rejected peer input (an ML-KEM encapsulation key failing the FIPS 203 modulus check), ERROR otherwise (e.g. a decapsulation key failing the FIPS 203 hash check). Verification failures are `PQH_ERR_VERIFY` and are not logged. HQC decapsulation never fails (implicit rejection). liboqs 0.17.0 has no ML-DSA or HQC seed key generation (§7.3.2).

### 9.4 Adding a backend

1. Add `src/common/backend/<name>.def`, `cmake/backends/<name>.cmake` and the new value to the role option(s). A flag that only some installations provide is declared as depending on the installation and detected by the module (§7.3.2).
2. Add `<name>_helpers.{h,c}` (init, cleanup, RNG hook).
3. Add its component implementation files under `component_{kem,sig}/<role>/<name>/` (grouped as its API requires, §7.4) and, for the symmetric role, one file per primitive under `symmetric/digest/<name>/` and `symmetric/kdf/<name>/`, as applicable.
4. Regenerate: the component tables, the CMake availability data and `docs/BACKENDS.md` follow from the `.def` file. Add the backend's notes to `docs/BACKENDS.md` (§19.3).

The conformance suite runs automatically against it.

## 10. Randomness

### 10.1 What needs randomness

Backends generate the randomness of every component operation themselves (key generation, encapsulation, ECDSA nonces, hedged ML-DSA): OpenSSL through the DRBG of pqhybrid's library context, liboqs through `OQS_randombytes` as liboqs is configured. pqhybrid never changes a backend's random source in production; `OQS_randombytes_custom_algorithm()` in particular is process-wide and would affect every liboqs user in the process.

pqhybrid's own code draws random bytes only where a construction generates a secret itself, such as X-Wing's 32-byte seed at key generation (the seed expansion that follows is deterministic). These draws go through the internal function `pqh_randombytes()`.

The library exposes no interface to generate random bytes or to change their source.

### 10.2 `pqh_randombytes` (internal)

Structured as liboqs's `OQS_randombytes`, with the source fixed at build time:

| `PQH_RAND_SOURCE` | Source |
|---|---|
| `openssl` | `RAND_bytes_ex()` on pqhybrid's library context (OpenSSL's SP 800-90A DRBG); requires the OpenSSL backend in the build |
| `system` | Linux: `getrandom()` (retried on `EINTR`, looped for short reads); macOS: `getentropy()` in chunks of at most 256 bytes |

- Default: `openssl` when the OpenSSL backend is in the build (always the case in v1), otherwise `system`.
- `pqh_randombytes()` returns a status: a failing source makes the calling operation fail with `PQH_ERROR` and cleanse its outputs, instead of aborting the process.
- Declared in a non-installed header, with hidden visibility in the shared library.

### 10.3 Deterministic mode for tests

Deterministic mode is test code (`tests/common/test_rng.{h,c}`), compiled only into the test binaries that use it; the library has no hook for it beyond the existing `pqh_rand_set_test_override()`. It routes every random source pqhybrid uses to one DRBG, the AES-256-CTR DRBG of the NIST PQC known-answer tests (the submissions' `rng.c`), instantiated with a 48-byte seed. It lasts from `pqh_test_rng_begin(seed)` to `pqh_test_rng_end()`, which a test calls whatever its outcome:

- **Begin.** Instantiates the DRBG, then:
  - `pqh_randombytes()`: `pqh_rand_set_test_override()` (`src/common/rand/rand.h`);
  - liboqs: `OQS_randombytes_custom_algorithm()`;
  - OpenSSL: calls `PQH_init()`, which creates pqhybrid's own library context, and then, before anything draws from that context, adds a built-in RAND provider defined in the test code, loads it and makes it the context's DRBG type (`RAND_set_DRBG_type()`, which fails once a DRBG of the context exists). Every DRBG of the context (primary, public, private) is then of that type: each ignores its parent and reseeding and draws from the test DRBG, so ECDSA nonces, OpenSSL's ML-KEM and ML-DSA randomness and EC key generation all come from it.
- **End.** `PQH_destroy()` frees the context, its test DRBGs with it; `pqh_randombytes()` loses the override; liboqs, which has one random source for the process and no way to read which is selected, is switched back to the source it starts with, which its build decides: OpenSSL when liboqs is built with `OQS_USE_OPENSSL`, otherwise the system source. A source that an application selected before the test cannot be restored, since liboqs cannot report it; the tests select none. OpenSSL's default context and every other one never had the test DRBG. A later `PQH_init()` creates a new context with OpenSSL's default DRBG; `tests/hybrid/test_test_rng.c` checks that no source still gives the DRBG's stream.

`pqh_test_drbg_init(seed)` restarts the stream during deterministic mode, so a test can give each run its own seed. Two more operations serve the known answers (§15.2). Every source draws through one function, so both see the bytes whichever source asks, in the order asked:

- **Recording** (`pqh_test_rng_record()` … `pqh_test_rng_record_end()`): every byte the DRBG gives is also copied into a buffer. `scripts/update_kats.py` records the randomness of each operation this way.
- **Replay** (`pqh_test_rng_replay()` … `pqh_test_rng_replay_end()`): the sources get given bytes instead of the DRBG's. The end reports whether the operation took exactly those bytes; one that took fewer, or asked for more (it then gets zeros), fails. The known-answer tests rerun each operation on its recorded randomness this way, whether a specification gave it (X-Wing's seed and eseed) or pqhybrid recorded it. The state is process-local: a test that crashes cannot leave it behind. There is no public derandomized API.

## 11. Build system

### 11.1 Options

| Option | Default | Purpose |
|---|---|---|
| `PQH_CLASSICAL_BACKEND` | `openssl` | §9.1 |
| `PQH_PQ_BACKEND` | `liboqs` | §9.1 |
| `PQH_SYMMETRIC_BACKEND` | `openssl` | §9.1 |
| `PQH_ENABLE_{KEM,SIG}_<CONSTRUCTION>` | ON | enable/disable a whole construction |
| `PQH_ENABLE_{KEM,SIG}_<CONSTRUCTION>_<VARIANT>` | ON | enable/disable one algorithm listed in `algorithms.yml` |
| `PQH_MINIMAL_BUILD` | empty | exact list of variants; everything else off |
| `PQH_OPT_TARGET` | `generic` | `generic` or `auto` (`-march=native`) |
| `PQH_RAND_SOURCE` | `openssl` if the OpenSSL backend is built, else `system` | source of pqhybrid's own random bytes (§10.2) |
| `BUILD_SHARED_LIBS` | OFF | shared or static library |
| `PQH_BUILD_TESTS` / `PQH_BUILD_BENCHMARKS` | ON / ON | |
| `PQH_TEST_INTEROP` | ON with tests | also compile the PQ implementations of the other PQ backend, when it is installed, for the interop tests only (§15.2); the test binaries and the library then link both. Without the other backend installed, the interop tests are skipped |
| `PQH_USE_SANITIZER` | empty | e.g. `Address;Undefined` |
| `PQH_OPENSSL_ERROR_MARKS` | ON | OpenSSL backend: remove pqhybrid's errors from the thread's OpenSSL error queue with a mark per call (§9.3); OFF leaves them in the queue for the application |
| `PQH_LOGGING` | OFF | compile in diagnostic logging (§13.1); off, the logging calls generate no code |
| `PQH_THREADS` | `auto` | synchronisation making `PQH_init()`/`PQH_destroy()` thread-safe: `pthread` (POSIX mutex), `c11` (C11 atomic spin lock, no threads library), or `auto` (POSIX threads if found, else C11 atomics) |

### 11.2 Resolution

At configure time:

1. Load the backend modules for the selected roles; determine available components and symmetric primitives.
2. Determine the requested variants (defaults, construction and variant switches, `PQH_MINIMAL_BUILD`).
3. For each algorithm, check that every component is available from the backend of its role, that this backend implements every capability the component's slot requires (e.g. `SEED_KEYGEN`, §7.3.2), and that every symmetric primitive is available from the symmetric backend.
   - Explicitly requested and unsatisfiable → configuration error naming the missing piece.
   - Enabled only by default → disabled with a status message.
4. Enable the components, implementation files, symmetric primitives and constructions: in a minimal build (`PQH_MINIMAL_BUILD`), exactly those used by its algorithms; in any other build, every component the selected backends provide, so that the conformance suite (§15) covers each of them. A backend's implementation files are always compiled; each guards its entries with the component's `PQH_COMP_ENABLED_<ID>` macro.
5. Generate `pqhybrid_config.h` (version, backend macros `PQH_HAVE_BACKEND_<NAME>` and `PQH_<ROLE>_BACKEND_<NAME>`, `PQH_COMP_ENABLED_<ID>` per component, `PQH_ENABLE_*` per variant).
6. Print a summary: backends and versions per role, then every variant as enabled or unavailable, with the reason.

The library is installed with a CMake package config (`find_package(pqhybrid)`) and a pkg-config file.

## 12. `algorithms.yml` and code generation

Four inputs, with separate purposes:

| File | Content | Changes when |
|---|---|---|
| `algorithms.yml` | Which hybrid algorithms the library ships | On demand |
| `src/{kem,sig}/<construction>/construction.def` | The construction's slots, per-algorithm parameters, definition policy and spec algorithm table | The construction or its spec changes |
| `src/common/components/components.def` | Component catalogue | A component is added |
| `src/common/backend/<backend>.def` | What each backend provides, per role, with supported flags | A backend or one of its implementations is added |

### 12.1 `algorithms.yml`

Under each construction, an entry either **selects** an algorithm from the construction's spec table by name, or **defines** a new algorithm for the construction: its name, its components in any order, and the per-algorithm parameters the construction requires. Order, combiner, encodings and sizes always come from the construction.

Every algorithm that gets built is listed explicitly. There is no wildcard selecting "every algorithm of a construction": what such a wildcard covers would change whenever a construction's spec table changes (for instance, on a new spec version), silently adding or removing public algorithms. Adding an algorithm to the library is always a visible one-line change in `algorithms.yml`.

```yaml
# SPDX-License-Identifier: Apache-2.0

kem:
  lamps_composite_kem:
    - MLKEM768-ECDH-P256-SHA3-256
    - MLKEM1024-ECDH-P384-SHA3-256
    - name: BIKEL3-ECDH-P256-SHA3-256
      components: [BIKE_L3, ECDH_P256]
      label: "BIKEL3-P256"

  xwing:
    - X-Wing

  rfc10024:
    - X25519MLKEM768
    - SecP256r1MLKEM768
    - SecP384r1MLKEM1024

  tls_mlkem_x448_04:
    - MLKEM1024X448
    - MLKEM768X448

  tls_hqckem_03:
    - HQCKEM192X25519
    - HQCKEM256X448
    - HQCKEM192MLKEM768
    - HQCKEM256MLKEM1024
    - HQCKEM192MLKEM768X25519
    - HQCKEM256MLKEM1024X448

sig:
  rfc10073:
    - MLDSA44-Ed25519-SHA512
    - MLDSA65-ECDSA-P256-SHA512
    - MLDSA87-ECDSA-P384-SHA512
    - name: MLDSA87-Ed25519-SHA512
      components: [ML_DSA_87, ED25519]
      label: "COMPSIG-MLDSA87-Ed25519-SHA512"
      prehash: SHA512
```

(The two defined entries illustrate the format; they are not part of the v1 selection in §21.1.)

- Byte-string parameters accept a string or `{hex: "…"}`.
- Defined algorithms get `standard = 0` in their `PQH_KEM`/`PQH_SIG` object and are marked non-standard in the generated documentation.

### 12.2 `construction.def`

Hand-written with the construction, readable by both the C code (as X-macros) and the generator:

```c
/* src/sig/rfc10073/construction.def
 * RFC 10073, Composite ML-DSA */

/*               name      type spec         version flags */
PQH_CONSTRUCTION(rfc10073, SIG, "RFC 10073", "RFC",  DEFINITIONS_ALLOWED)

/*       name       type role       family required flags          presence */
PQH_SLOT(pq,        SIG, PQ,        MLDSA, SEED_KEYGEN | CTX_STR,  REQUIRED)
PQH_SLOT(classical, SIG, CLASSICAL, ANY,   0,                      REQUIRED)

/*        name     type   */
PQH_PARAM(label,   BYTES, UNIQUE)
PQH_PARAM(prehash, HASH)

/* Spec algorithm table (section 6): name, slots in PQH_SLOT order, params in PQH_PARAM order */
PQH_SPEC_ALG("MLDSA44-Ed25519-SHA512",    ML_DSA_44, ED25519,
             "COMPSIG-MLDSA44-Ed25519-SHA512",    SHA512)
PQH_SPEC_ALG("MLDSA65-ECDSA-P256-SHA512", ML_DSA_65, ECDSA_P256_SHA256,
             "COMPSIG-MLDSA65-ECDSA-P256-SHA512", SHA512)
PQH_SPEC_ALG("MLDSA87-ECDSA-P384-SHA512", ML_DSA_87, ECDSA_P384_SHA384,
             "COMPSIG-MLDSA87-ECDSA-P384-SHA512", SHA512)
/* … remaining entries of the spec table */
```

- `PQH_CONSTRUCTION(name, type, spec, version, flags)`: `name` matches the folder; flags are `0`, `DEFINITIONS_ALLOWED` (algorithms may be defined in `algorithms.yml`), `RAW_SHARED_SECRET` (KEMs whose spec defines no combiner, §6.4) `LENGTH_PREFIXED` (signatures only: each component signature, or the variable-length one, is preceded by its length, so the `VARLEN_SIG` rules of §7.3.1 do not apply) and/or `CTX_FROM_PQ` (signatures with slots only: the context string goes to the PQ component alone, so an algorithm takes contexts when that component does, and its limit is `PQH_<C>_CTX_STR_MAX_FOR(<slots>)` rather than one value for the construction).
- `PQH_SLOT(name, type, role, family, flags, presence)`: slots in declaration order, which is the wire order; `role` is `CLASSICAL`, `PQ` or `ANY`; `family` a family or `ANY`; `flags` the component flags required; `presence` is `REQUIRED` or `OPTIONAL`.
- `PQH_SLOT_LIST(name, type, role, family, flags, minimum, needs)`: instead of `PQH_SLOT` lines, a list of components: a definition lists any number of components, at least `minimum`, each of `type`, `role` (`CLASSICAL`, `PQ` or `ANY`) and `family` (or `ANY`) with `flags`, none twice, and at least one of the role `needs` (`CLASSICAL`, `PQ` or `NONE`). The listed order is the wire order. The generated `variant.c` gives the construction the number of components (`n`) and an array of them named after the list; the sizes are sums of the construction's per-component macros (`PQH_<C>_PK_PART(id)`, `_SK_PART`, `_SIG_PART`), and the check macro is invoked once per component. The longest list among the algorithms sets the number of parts of a layout (`src/common/layout_generated.h`), so no construction code limits the number of components. A list construction needs `DEFINITIONS_ALLOWED`, and has no `PQH_SPEC_ALG` or `PQH_PARAM_REQUIRES`. A construction with no spec, whose algorithms are all defined, takes a list rather than slots, so that it fixes neither the number nor the kind of its components: `composite_parallel_rfc9955` declares `PQH_SLOT_LIST(components, SIG, ANY, ANY, 0, 2, PQ)` and `rfc9954` `PQH_SLOT_LIST(components, KEM, ANY, ANY, 0, 2, PQ)`. Slots remain for constructions whose spec gives each component a role.
- `PQH_PARAM(name, type[, attribute])`: `BYTES`, `HASH` or `CHOICE`. A `BYTES` parameter can be `UNIQUE` (values differ across all algorithms of the construction: domain separators) `SUFFIX_FREE` (no value is a suffix of another, which implies `UNIQUE`: the labels of draft-irtf-cfrg-hybrid-kems, §6.5.1) or `PREFIX_FREE` (described below). A `CHOICE` parameter lists its values, `PQH_PARAM(combiner, CHOICE, UNIVERSAL|C2PRI)`; `algorithms.yml` and the spec table give one of them by its short name.
- **`PREFIX_FREE`**: no value may be the beginning of another value of the construction, and no two values may be equal (so it includes `UNIQUE`). The labels of `rfc10073`, `composite_parallel_rfc9955` and `composite_nested_rfc9955` (§6.5) are `PREFIX_FREE`. The reason is the message they sign, M′ = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ PH(M): nothing marks where the label ends, and the byte after it is the context's length, which the caller chooses. Take two algorithms with labels `AB` and `ABC`. In the second, the byte after `AB` is the letter `C`, the byte 67; in the first, it is len(ctx). If the first is used with a 67-byte context that consists of one byte n and then n = 66 more bytes, its M′ is Prefix ‖ `AB` ‖ 67 ‖ 66 ‖ (66 bytes) ‖ PH(M), and that is exactly the M′ of the second with those 66 bytes as its context: Prefix ‖ `ABC` ‖ 66 ‖ (66 bytes) ‖ PH(M). The two algorithms would sign the same bytes, so a component that signs only M′ (ECDSA, Ed25519, a round 3 signature) would accept the first algorithm's component signature in the second. `UNIQUE` does not prevent this, since `AB` and `ABC` differ; `PREFIX_FREE` does. The generator checks every pair of values, those of the spec's algorithms and those defined in `algorithms.yml`, and stops with an error that names both algorithms and both values and asks for another value.
- `PQH_PARAM_REQUIRES(param, value, slot, flags)`: when the `CHOICE` parameter `param` has `value`, the component in `slot` must carry `flags` (CFRG hybrid KEMs: the seed key format needs `SEED_KEYGEN`, the C2PRI combiner `C2PRI`). The generator checks it, the CMake availability check includes the flags that are not property flags (§7.3.2), and the construction's check macro asserts it.
- `PQH_SPEC_ALG(name, slots…, params…)`: one per algorithm of the spec; `NONE` for an empty optional slot; byte strings as string literals or `HEX("…")`.

Flags are written by their short names (`C2PRI`, `CTX_STR`, `ENCAPS_DERAND`, `PK_FROM_SK`, `SEED_KEYGEN`, `VARLEN_SIG`) in both `components.def` and `construction.def`; the X-macros expand them to the same `PQH_COMP_F_*` constants, so a slot requirement and a component property are the same value, compared directly.

The construction's header also provides the size rules and a check macro, invoked in every generated `variant.c` with the algorithm's component IDs, which turns slot constraints into C11 `_Static_assert`s over the constant macros generated from `components.def` (`PQH_COMP_ROLE_<ID>`, `PQH_COMP_FAMILY_<ID>`, `PQH_COMP_FLAGS_<ID>`). An algorithm that violates a constraint does not compile, and the error message names the constraint.

### 12.3 Validation

`scripts/generate.py` rejects:

- an unknown construction, or a selected name absent from the construction's spec table;
- any entry that is not an explicit name or definition (no wildcards);
- a definition for a construction that does not allow them;
- in a definition: an unknown component, a set of components that cannot be assigned to the construction's slots unambiguously (by type, role and family), a component lacking a flag its slot or one of its parameter values requires, more than one `VARLEN_SIG` component or one that is not last in the wire order (except for `LENGTH_PREFIXED` constructions), a missing, extra or mistyped parameter, a `CHOICE` value the parameter does not list;
- in `components.def`: `C2PRI` on a component that is not a PQ KEM, `ENCAPS_DERAND` on a signature component, and a seed or coins length that disagrees with `SEED_KEYGEN` or `ENCAPS_DERAND`;
- in a backend declaration: an unknown component, a flag the component's standard does not define, or a property flag (§7.3.2);
- a duplicated algorithm name, a duplicated `UNIQUE` label (domain separators must be unique across the spec table and all definitions), a `SUFFIX_FREE` label that is a suffix of another, or a `PREFIX_FREE` label that is the beginning of another label of the construction;
- `LENGTH_PREFIXED` on a KEM construction.

### 12.4 Outputs

The generator writes code for every algorithm listed in `algorithms.yml`; CMake decides which are compiled (§11):

- `src/common/components/comp_ids.{h,c}`, `component_kem_table.c`, `component_sig_table.c`
- `src/{kem,sig}/<construction>/<variant>/variant.c`; variant files of algorithms no longer listed are removed (`--check` reports them)
- `src/common/layout_generated.h`: the most parts of a layout value, one per component of the algorithm with the most components (at least 3)
- `src/common/names_generated.h`: `PQH_ALG_NAME_MAX_LEN`, the length of the longest algorithm name, which bounds the key combiners' default domain separator
- `src/kem/kem_table.c` and `src/sig/sig_table.c`, the template tables (each also lists its algorithms' layout functions, generated in their `variant.c`); public headers have no generated content
- `cmake/alg_support_generated.cmake`: the list of algorithms (CMake names `KEM_<construction>_<variant>`, `SIG_…`, giving the options `PQH_ENABLE_KEM_<…>`), and per algorithm its construction, source and components
- test registration lists

The build-wide maxima of §5.4 depend on which algorithms are enabled and on size macros defined in C, so they are evaluated by the compiler at configure time (`cmake/maxima.cmake`): a source including the enabled algorithms' construction headers and computing the maxima of their size macros (each maximum a chain of enumerators, `M_1 = PQH_MAX2(M_0, <size of the first algorithm>)`, …, so that its expression grows linearly with the number of algorithms) is compiled, not linked or run (cross-compiling works), into a static library; its constant strings are read back with `file(STRINGS)` and written into `pqhybrid_config.h`. The generator provides each algorithm's header and size macros (`PQH_ALG_HEADER_<alg>`, `PQH_ALG_<PK|SK|CT|SS|SIG>_LEN_<alg>` in `alg_support_generated.cmake`).

Generated files carry a "do not edit" header and are committed. Their layout is fixed by the generator, so they are excluded from the clang-format check; `generate.py --check` verifies them instead. CI regenerates and fails on any diff. The algorithm and size tables (`docs/ALGORITHMS.md`, linked from `README.md`) are produced by a built tool (`pqh_info --markdown`) from the compiled constants, merged across one build per PQ backend (§19.2); CI checks them.

## 13. Errors, memory and secrets

- All internal functions return `PQH_STATUS`; backend errors are mapped to it, and backend error queues (OpenSSL) are cleared.
- Memory is allocated where it is needed and not otherwise (§14): objects that outlive a call (`PQH_KEM`, `PQH_SIG`, a combiner's domain separator) are on the heap; per-operation temporaries of bounded size are on the stack, sized by generated maximum-length constants. Backend libraries allocate internally as their APIs require (OpenSSL's `EVP_PKEY`, `EVP_MD_CTX` and similar objects, including the state of incremental hash contexts, §8); pqhybrid frees every such object before returning, and heap memory holding secrets with `PQH_MEM_secure_free()`.
- Every secret temporary (component shared secrets, KDF inputs, expanded keys from seeds) is cleansed before return, on success and failure.
- On failure, output secret buffers (`ss`, `sk`) are cleansed; no partial results are returned.
- Constructions never branch on secret data; KEM decapsulation behaviour on invalid input (implicit rejection vs error) follows each spec exactly.

### 13.1 Logging

Logging is a diagnostic aid, compiled in only with `-DPQH_LOGGING=ON` (which defines `PQH_LOGGING` in the installed `pqhybrid_config.h`). Without it the internal logging calls generate no code, and the public functions below exist but return `PQH_ERR_UNSUPPORTED`, so the ABI does not depend on the option.

```c
typedef enum { PQH_LOG_NONE, PQH_LOG_ERROR, PQH_LOG_WARN, PQH_LOG_INFO, PQH_LOG_DEBUG } PQH_LOG_LEVEL;
typedef struct {
    PQH_LOG_LEVEL level;
    const char *component;   /* "init", "kem", "sig", "rand", "backend/openssl", ... */
    const char *function;    /* producing function (__func__) */
    const char *message;     /* at most PQH_LOG_MESSAGE_MAX (256) bytes, NUL included */
} PQH_LOG_RECORD;
typedef void (*PQH_LOG_CALLBACK)(const PQH_LOG_RECORD *record, void *user);

PQH_STATUS PQH_set_log_callback(PQH_LOG_CALLBACK callback, void *user);   /* NULL stops logging */
PQH_STATUS PQH_set_log_level(PQH_LOG_LEVEL level);                         /* default WARN */
const char *PQH_log_level_string(PQH_LOG_LEVEL level);
```

- **Delivery.** Records go only to the callback; the library never writes to stdout or stderr. With no callback nothing is formatted. Both functions may be called before `PQH_init()`, so initialisation can be logged.
- **Levels.** ERROR: an operation failed (backend error, randomness failure, allocation). WARN: the caller misused the API (NULL or out-of-range argument, unsupported context string, library not initialised, unknown algorithm). INFO: lifecycle (`PQH_init`, `PQH_destroy`). DEBUG: detail for diagnosis (e.g. a signature length rejected before verification).
- **Content.** Messages carry only non-secret data: algorithm names from the library's own tables, lengths, `PQH_STATUS` values, and backend error codes and strings. Never key material, shared secrets, seeds, random bytes, messages, context strings or signatures, nor names supplied by the caller (they may be arbitrary text).
- **Timing.** No record is produced on paths whose occurrence or timing could reveal secret-dependent behaviour; in particular a failed decapsulation is not logged (implicit rejection must stay indistinguishable).
- **Backends.** Each backend translates its errors (the OpenSSL error queue, liboqs status codes) into ERROR records at the point where they become a `PQH_STATUS`, under the component `backend/<name>`, and then clears the backend's error state (§13). Each backend PR adds this together with its tests.
- **Cost and threads.** The check before each record is one relaxed atomic load. The callback and its pointer change together under a lock (§11.1, `PQH_THREADS`); records are formatted on the stack (no heap) and delivered without the lock held, possibly concurrently from several threads, so the callback must be thread-safe and must not call pqhybrid. After a change of callback, calls to the previous one already under way may still complete; applications set the callback once at start-up.
- **Tests.** `tests/unit/test_log.c` runs in both configurations: without logging, the API reports `PQH_ERR_UNSUPPORTED`; with it, level filtering, record fields, truncation, and the absence of sentinel secret bytes (raw or hexadecimal) in records produced on failing keypair, encapsulation and randomness paths, plus no record on failed decapsulation. CI builds Linux, macOS, sanitizers and Valgrind with and without `PQH_LOGGING`.

## 14. Efficiency

- Backend implementations resolved at compile time; component dispatch is one array lookup and one indirect call; liboqs called through its per-algorithm functions.
- OpenSSL algorithm objects prefetched once in `PQH_init()`.
- Component values addressed as slices of the composite buffers; no copies.
- No unnecessary allocation: the heap holds objects whose lifetime spans calls, created once by `PQH_KEM_new()` / `PQH_SIG_new()`; the operations themselves use stack temporaries of bounded size (§13). Allocations made inside backends are the backends' own cost and are measured by the benchmarks.
- Hashing in combiners and prehashes is incremental; inputs are not concatenated into temporary buffers.
- Release builds use `-O3`; optional LTO; `PQH_OPT_TARGET` as in liboqs.
- Known cost: with a byte-based API, OpenSSL rebuilds `EVP_PKEY` objects from bytes on every call. Benchmarks report key-import time separately; a prepared-key API is deferred until the numbers justify it.

## 15. Testing

### 15.1 Layout

```
tests/
├── common/          test DRBG and deterministic mode (test_rng.{h,c}, §10.3), .rsp parser (rsp.h),
│                    hex helpers (hex.h), test macros
├── unit/            dispatch, metadata, encodings, slicing, config macros
├── conformance/     component KEM/SIG suite, run against the selected backend per role;
│                    classical known answers; vector runner (test_component_vectors, for
│                    Wycheproof and ACVP files); backend-specific tests
├── symmetric/       hash, XOF, HMAC, HKDF, KMAC
├── hybrid/          per-algorithm tests: test_kem_algs (every enabled KEM against sizes and wire
│                    orders from the specs), test_kem_vectors (known answers, §15.2),
│                    test_key_combiners, test_cfrg_hybrid_kems_12 (RandomScalar, combiners);
│                    test_sig_algs (every enabled signature algorithm against sizes and
│                    structure from the specs), test_sig_vectors (known answers),
│                    test_composite_parallel_rfc9955, test_composite_nested_rfc9955,
│                    test_rfc9954_components (components no shipped algorithm has);
│                    test_kat_coverage (every enabled algorithm has a known answer with
│                    randomness), test_test_rng (deterministic mode, §10.3)
├── interop/         cross-backend PQ component tests (PQH_TEST_INTEROP): liboqs vs OpenSSL
├── vectors/         known answers and vectors (.rsp), per construction/variant and per component
│                    (components/wycheproof/: X25519, X448, ECDH and ECDSA P-256/384, Ed25519;
│                    components/acvp/: ML-KEM, ML-DSA, SLH-DSA; kem/xwing/, kem/lamps_composite_kem/:
│                    the specs' vectors, imported by scripts/vectors/hybrid_kem.py; sig/rfc10073/:
│                    the spec's vectors, imported by scripts/vectors/hybrid_sig.py;
│                    kem/<construction>/<name>-pqhybrid.rsp, sig/…: the known answers pqhybrid
│                    builds, written by scripts/update_kats.py; random_scalar/: computed by
│                    scripts/vectors/cfrg_hybrid_kems_12.py; components/nist_kat/: NTRU-HPS
│                    and FrodoKEM, the submissions' KATs, imported by scripts/vectors/nist_kat.py;
│                    the round 3 additional signatures' KATs, generated by liboqs's kat_sig and
│                    imported by scripts/vectors/nist_kat_sig.py; kem/oqsprovider/,
│                    sig/oqsprovider/: written by oqs-provider, scripts/vectors/oqsprovider.c)
├── speed_kem.c  speed_sig.c
└── CMakeLists.txt   CTest registration
```

### 15.2 What is tested

| Level | Tests | Sources |
|---|---|---|
| Symmetric | Known-answer tests; HKDF output-length limits; invalid arguments | FIPS 180-4 / 202 examples, RFC 4231, RFC 5869, SP 800-185 |
| Classical components | Sizes, round trip, known answers, invalid points/keys/signatures | RFC 7748, RFC 8032, Wycheproof |
| PQ components | Sizes, round trip, tampered inputs (implicit rejection for ML-KEM, HQC, NTRU-HPS and FrodoKEM); NTRU-HPS and FrodoKEM decapsulation against their submissions' known answers; verification of the round 3 additional signatures' known answers; ML-KEM key generation from seed, decapsulation including implicit rejection, encapsulation- and decapsulation-key checks; ML-DSA and SLH-DSA key generation from seed (backends with `SEED_KEYGEN`) and verification of pure ML-DSA and SLH-DSA with contexts. Their signature generation is hedged and has no known-answer test. Beyond the vectors, the component tests check pqhybrid's wrapper and what the constructions rely on, not the schemes, which their backends' own suites test in depth: sizes and one round trip (signatures with an empty and a non-empty message); the error mapping, once each (a wrong key, a changed last byte, a signature of the wrong length give `PQH_ERR_VERIFY`; a changed ciphertext gives another secret or an error with a cleansed output); the context-string rules; and every declared flag working, deterministically, while an undeclared one returns `PQH_ERR_UNSUPPORTED`. The argument checks and the behaviour before `PQH_init()`, the same for every component, are tested once, in `tests/unit/test_components.c`. HQC has no published vectors yet: round trips and tampering only | NIST ACVP vectors (ACVP-Server `gen-val/json-files`); NTRU-HPS and FrodoKEM NIST KAT files; KATs of the round 3 additional signatures (§15.3) |
| Hybrid variants | Published decapsulation/verification vectors (decapsulation gives the vector's secret; the vector's public key matches its secret key); sizes and, for concatenations, wire order checked against the specs' tables by running each component on its slices; round trips; tampering each component's part of ct separately (decaps must give the spec's rejection behaviour) and of sig/pk (verify must fail); the ML-KEM encapsulation key check; truncated/extended signatures; non-empty context handling | Vectors published with the pinned spec versions: X-Wing (appendix C), composite ML-KEM (appendix G); RFC 10024 and the TLS drafts publish none. draft-irtf-cfrg-hybrid-kems publishes none for its generic frameworks: its algorithms are checked against their combiner computed from the components' outputs (`test_cfrg_hybrid_kems_12`); the known answers of every algorithm without published ones are pqhybrid's (Known answers) |
| Known answers | One kind of known answer for every algorithm, run by one runner per type (`tests/hybrid/test_kem_vectors.c`, `test_sig_vectors.c`) on the files of `tests/vectors/kem/<construction>/` and `sig/<construction>/`, one file per algorithm and source. A record holds the randomness of each operation where it has it (`keygen_rand`, `encaps_rand`; `sign_rand`), and the outputs (pk, sk, ct, ss; msg, ctx, sig). Every record gets the same checks, as far as its fields allow. **With randomness**: in deterministic mode (§10.3), key generation replayed on `keygen_rand` gives pk and sk, encapsulation on `encaps_rand` gives ct and ss, signing msg with ctx on `sign_rand` gives sig, and each operation takes exactly the recorded bytes. **Every record**: decapsulating ct with sk gives ss, and pk belongs to sk; sig verifies, and fails over another message and with another context; for the LAMPS composite KEMs and RFC 10073, sk gives pk (the ML-KEM or ML-DSA key pair of the seed, and the traditional public key of the traditional private key), so a published key pair checks key generation without its randomness. Sources: a specification's known answers, imported, where it publishes them (X-Wing, LAMPS composite KEM, RFC 10073), and vectors written by another implementation of a format pqhybrid matches (oqs-provider, `scripts/vectors/oqsprovider.c`). Where they give the randomness (X-Wing: seed and eseed), they are the algorithm's known answer with randomness. Every other algorithm, and every raw-secret KEM algorithm with each key combiner, gets one built by pqhybrid (`<name>-pqhybrid.rsp`): the randomness each operation draws from the NIST DRBG seeded with SHA-384(`"pqhybrid kat:" ‖ algorithm`), recorded, and the outputs; a combiner record holds the combined ss of the first record's randomness, keys and ciphertext. So the specifications' published values without randomness are still checked (key pair, decapsulation, verification), and every algorithm's key generation, encapsulation and signing is checked against fixed bytes. `test_kat_coverage` fails for an enabled algorithm, or an algorithm with a combiner, that no record with randomness covers. The values depend only on the algorithm and the bytes drawn, not on which backend implements a component or on its version (the liboqs and OpenSSL implementations of ML-KEM and ML-DSA draw the same bytes and give the same outputs), so one set of files serves every build. A backend that draws other bytes, or another amount, fails the known answer like a pqhybrid change would, and is investigated the same way. When an algorithm's specification changes (e.g. a round 3 scheme of the NIST on-ramp), its files are regenerated and the pull request shows which values changed | Imported (`scripts/vectors/hybrid_kem.py`, `hybrid_sig.py`); built (`scripts/update_kats.py`: one build per PQ backend, each record computed twice, records merged; two builds disagreeing on a record fail the update; the `-pqhybrid.rsp` files are rewritten in full) |
| Interop | ML-KEM, ML-DSA and SLH-DSA through liboqs and OpenSSL in one binary: identical ML-KEM keys from one seed; ciphertexts from one decapsulated by the other, also with implicit rejection; signatures from one verified by the other, with and without context | — |

Variants without published vectors (e.g. the HQC groups of draft-preussmattsson-tls-hqckem) are marked experimental and covered by component vectors, round trips, tampering and known answers built by pqhybrid.

### 15.3 Vectors

Importers in `scripts/vectors/` convert upstream formats into a simple `key = hex` `.rsp` format read by the C tests. Each `.rsp` file starts with a header recording its source URL, upstream commit or version and the SHA-256 of the upstream file. Changing a construction's spec version without re-importing its vectors fails CI.

Where a spec publishes no known answers for an algorithm, or publishes them without the randomness, pqhybrid builds the algorithm's known answer with randomness: `scripts/update_kats.py` writes `tests/vectors/<kem|sig>/<construction>/<name>-pqhybrid.rsp`, in the same format, next to any imported file (§15.2). X-Wing's importer brings in the draft's `seed` and `eseed` as the randomness of key generation and encapsulation, so X-Wing's known answers are the draft's. RandomScalar, the derivation of a classical private key that pqhybrid defines for `cfrg_hybrid_kems_12`, is computed from its definition by `scripts/vectors/cfrg_hybrid_kems_12.py` (SHAKE256 with hashlib, the public keys with pyca/cryptography); the header names the script and the versions used.

`scripts/vectors/acvp.py` converts NIST's ACVP-Server vectors (ML-KEM-keyGen and -encapDecap for FIPS 203; ML-DSA-keyGen and -sigVer for FIPS 204; SLH-DSA-keyGen and -sigVer for FIPS 205) into one file per operation and parameter set. Vectors the component API cannot express are not imported, and each file's header says which: ML-KEM encapsulation with a given `m`, ML-DSA and SLH-DSA signature generation, the pre-hash variants and the internal interface.

`scripts/vectors/nist_kat_sig.py` imports the known answers of the round 3 additional signatures as verification vectors (the first 3 of 100 per parameter set, 1 for UOV, whose public keys are 189 and 447 KB). They are generated by liboqs's KAT generator (`tests/kat_sig.c`, the NIST PQCgenKAT_sign procedure), built from the liboqs release, and each output is checked against the SHA-256 that liboqs records for it (`tests/KATs/sig/kats.json`); the files keep the licence of each scheme's implementation in liboqs. Several of these schemes sign with randomness, so the vectors check verification only.

`scripts/vectors/oqsprovider.c` writes the vectors of the `oqsprovider` constructions with oqs-provider itself, through OpenSSL: per KEM, key pairs as oqs-provider stores them with an encapsulation each; per signature, key pairs with signatures under an empty context and, where the PQ scheme takes one, a 16-byte context. oqs-provider defines these encodings and publishes no vectors, so its own output is the reference; each file's header names the oqs-provider commit, the liboqs version and the OpenSSL version used. It is a C program, built by hand against an OpenSSL with oqs-provider (its header gives the commands), since no Python binding reaches oqs-provider's key parameters.

`scripts/vectors/nist_kat.py` imports the known-answer files of the NTRU-HPS and FrodoKEM NIST submissions as decapsulation vectors (the first 5 of 100 per parameter set; FrodoKEM's keys and ciphertexts are large). FrodoKEM's come from its reference repository (microsoft/PQCrypto-LWEKE). NTRU's repository (jschanck/ntru) publishes its generator but not the files, so they are generated with its reference implementation. Every file is checked against the SHA-256 that liboqs publishes for the algorithm's full KAT (`tests/KATs/kem/kats.json`), and the header records that check. The converted files keep their source's licence (MIT, CC0-1.0).

### 15.4 Tooling

- AddressSanitizer + UndefinedBehaviorSanitizer builds.
- Component tests carry the CTest label `component` (`tests/CMakeLists.txt`): the conformance test of each component, its vector files, the classical known answers and the PQ interop test. A component behaves the same whatever pqhybrid's build options, so one Linux job per PQ backend runs them, the sanitizer jobs run them, and the other jobs leave them out (`ctest -LE component`). Every job runs every other test, the hybrid tests included.
- Valgrind memcheck (`scripts/run_valgrind.py`, on a liboqs and an OpenSSL PQ build): every test without the label `component`, and the component tests labelled `representative`, those of one component per backend implementation file (ML-KEM-768, X25519, ECDH P-256, ML-DSA-65, SLH-DSA-SHA2-128f, Ed25519, ECDSA P-256), since the other components go through the same pqhybrid code. In quick mode (`PQH_TEST_QUICK`), the tests that loop over components leave out the slow ones (the SLH-DSA small ("s") parameter sets and the slow round 3 signatures). Valgrind checks pqhybrid's hybrid code, not the components, so `test_sig_algs` runs one algorithm per configuration of each construction: the same construction, prehash and sequence of component kinds, where a kind is the role, whether the component takes a context string, whether its signature length varies, and whether it is ML-DSA, ECDSA or of another family (the code paths the constructions distinguish). For each configuration it runs the first algorithm with no slow component (ML-DSA-65 and ML-DSA-87 are of the same kind, and so are MAYO and UOV).
- Constant-time checking of pqhybrid's own code (constructions, combiners) with Valgrind, secrets marked as undefined, in the style of liboqs; suppressions for backend internals.
- Coverage (gcov/lcov) reported per PR.
- Fuzzing deferred.

## 16. Benchmarks

`speed_kem` and `speed_sig`, built with `PQH_BUILD_BENCHMARKS`:

```
speed_kem [--alg NAME | --all] [--duration SEC] [--warmup SEC] [--components]
          [--format table|csv|json]
```

- Per operation: iterations, mean and median time, cycles (`rdtsc` on x86-64, `cntvct_el0` on aarch64, else wall time).
- `--components`: times each component separately, plus classical key import, and reports hybrid overhead (hybrid time minus the sum of component times).
- Header: backend per role with versions, compiler and flags, `PQH_OPT_TARGET`.

## 17. Continuous integration

GitHub Actions, with one workflow file per concern in `.github/workflows/`. The repository is public, so GitHub-hosted runners cost nothing; the workflows are still kept lean, so that a push gets its results quickly and does not queue behind others (the plan runs a limited number of jobs at once, fewer on macOS):
- every matrix combination covers something the others do not;
- macOS does not run on pull requests: it is the slowest and scarcest runner, and macOS-specific breakage is rare, so it runs after merges, weekly and on demand;
- checks depending only on the build system and backend code run when those change;
- changes to documentation alone skip the builds;
- the light checks share one job;
- a newer push cancels a pull request's running CI, and commits are pushed in batches, one push per finished set, so that each set gets one CI result (CLAUDE.md, CONTRIBUTING.md).

Pull requests from forks run the same workflows. GitHub holds the first run of a first-time contributor's workflows until the maintainer approves it. Those runs get a read-only token and no secrets, and every workflow already declares `permissions: contents: read`.

A pull request push runs 15 jobs, and 18 when it changes the build system, the backend code or the actions (`versions.yml`).

| Workflow | When | Content |
|---|---|---|
| `linux.yml` | PRs, main | 9 combinations on Ubuntu 24.04 x86-64 and arm64: gcc and clang; static and shared; `PQH_THREADS=c11`; `PQH_LOGGING` on and off; error marks off; `PQH_PQ_BACKEND=openssl` with each compiler; PQ interop; install and `find_package()` consumer. The component tests run in one job per PQ backend (§15.4) |
| `versions.yml` | PRs changing `CMakeLists.txt`, `cmake/`, `src/common/backend/` or the actions; main; weekly; on demand | rejection of OpenSSL 3.0 and liboqs 0.16.0 (configure and compile time); liboqs main (informational: `continue-on-error`) |
| `macos.yml` | main; weekly; on demand | macOS arm64; clang; static with `PQH_LOGGING`, shared without; install and consumer |
| `sanitizers.yml` | PRs, main | ASan + UBSan: logging on with liboqs, logging off with OpenSSL as PQ backend |
| `valgrind.yml` | PRs (logging on), main (on and off) | Valgrind memcheck of every test but the component ones, and of one representative component per backend implementation file, on a liboqs and an OpenSSL PQ build, in quick mode (§15.4) |
| `repo-checks.yml` | PRs, main | one job for clang-format 18, SPDX headers, function descriptions (`scripts/check_docs.py`) and generated files; one for `docs/ALGORITHMS.md` and the construction documents (§19.4) |
| `commits.yml` | PRs | DCO sign-off and Conventional Commits, for every commit and the PR title |

The build workflows (`linux`, `macos`, `sanitizers`, `valgrind`) ignore changes that touch only `*.md`, `docs/` or `LICENSE`.

Workflows added by later PRs:

| Job | Content |
|---|---|
| Backend configurations | classical = none (PQ/PQ variants only); minimal build per construction |
| Quality | spec-version / vector consistency; construction documentation checks (§19.4) |
| Analysis | constant-time check; coverage |
| Benchmarks | build + smoke run (`--duration 0.01`), no measurements kept |

OpenSSL 3.5 and liboqs 0.17.0 are built from source and cached where the runner image lacks them: `.github/actions/openssl` builds OpenSSL 3.5.10 on Linux (Ubuntu 24.04 ships 3.0) and caches it per architecture, and uses Homebrew's `openssl@3` on macOS; `.github/actions/liboqs` builds liboqs (shared, only the algorithms pqhybrid uses) on Linux and macOS from a tag or a branch (`ref`: 0.17.0 by default, `main` for the development version), and caches it per commit, OS and architecture.

## 18. Conventions

- C11; public headers C++-compatible (`extern "C"`).
- `.clang-format` based on LLVM: 4-space indentation, 100 columns, attached braces, right-aligned pointers, include sorting off. clang-format version pinned to 18; `scripts/format.sh --check|--fix`.
- License Apache-2.0; `SPDX-License-Identifier` in every file; any third-party code imported later keeps its own license, is listed in a `NOTICE` file and is excluded from formatting.
- DCO: `Signed-off-by` on every commit.
- Conventional Commits for commit messages and PR titles.
- Naming: public `PQH_*`; internal `pqh_*`; backend-specific files `<name>_<backend>.c`.
- Every function is documented, including each input and its result: in C, a `/** ... */` comment above its definition or its header declaration with `@param` for every parameter and `@return` for every non-void function; in Python, a docstring with `Args:` and `Returns:` sections. `scripts/check_docs.py` checks it in CI, and Clang builds use `-Wdocumentation`, which rejects `@param` names that do not match the function.
- Work goes through pull requests; only the maintainer merges to `main`. Automated contributors (e.g. Claude, acting as a collaborator account without admin rights) open and update pull requests and reply to reviews, but never merge or enable auto-merge. GitHub does not enforce this (the repository has no rulesets, branch protection or required status checks), so CI results are checked by the maintainer before merging and the rule is binding on automated contributors through `CLAUDE.md`.

## 19. Documentation

### 19.1 Construction documents

Every construction has a document `docs/constructions/<type>/<construction>.md` (`kem/` or `sig/`, as its source folder in `src/`), written with the construction and following `docs/constructions/TEMPLATE.md`, which both types share:

| Section | Content |
|---|---|
| Specification | Document and pinned version, status (RFC, WG draft, individual draft), link |
| Overview | What the construction combines and for which use (e.g. TLS 1.3 key share, X.509 composite keys) |
| Slots | Components it combines, with type, role and required capabilities |
| Encodings | A byte-layout diagram per algorithm (generated, below): one column per component in wire order, one row per value, each part with its content, length and byte range, and each row's total, with the **pqhybrid-defined** values marked. Then, hand-written: the encoding of each component part with a reference to its standard; how variable-length parts are delimited; any fixed framing; the wire-order rule; how the components are combined |
| Input validation | Checks performed on each input (lengths, point validation, all-zero shared secrets, …) and the behaviour on failure (error, implicit rejection) |
| Encoding capacities | External formats the encodings correspond to (e.g. TLS key shares, the payload of X.509 SubjectPublicKeyInfo), which are supported in this version, and which are not (DER/PEM, seed/expanded conversion) |
| Combiner | Exact derivation of the shared secret or message representative (formula) |
| Per-algorithm parameters | Parameters each algorithm carries (label, prehash, …) and their role |
| Defining new algorithms | Whether `algorithms.yml` may define algorithms for it, and which fields a definition must give |
| Security notes | Properties and caveats (e.g. concatenated secrets must go through a KDF outside TLS; non-separability; implicit rejection behaviour) |
| Deviations and limitations | Anything not implemented, or implemented differently from the spec |
| Testing | Vector sources, negative tests, experimental status |
| Algorithms | Generated table of the algorithms the source tree ships (merged across the builds, §19.2): name, components, sizes, standard or defined |

Two parts sit between generated-content markers, both merged across one build per PQ backend (§19.2): the **Algorithms** section, filled from `pqh_info --construction <name>`, and the byte-layout diagrams in **Encodings**, which `scripts/check_constructions.py` draws from `pqh_info --layouts <name>`, the parts each construction reports through `pqh_<construction>_layout()` (§6.1). A new algorithm in `algorithms.yml` therefore gets its row and its diagram by running `scripts/update_docs.py`. Everything else is hand-written.

The key combiners (§6.4) are not a construction but carry the same kind of definitions and security arguments, so they have a document too, `docs/constructions/kem/key_combiners.md`, required while `src/kem/key_combiners/` exists. It has the template's sections that apply to a combiner, in the template's order: Specification, Overview, Combiner, Per-algorithm parameters, Input validation, Security notes, Deviations and limitations, Testing. It has no generated parts. The documents of the raw-secret constructions point to it from their Combiner sections.

### 19.2 Catalogue

`docs/ALGORITHMS.md` is generated entirely, from `pqh_info --markdown` (`tools/pqh_info.c`), so that every size comes from the compiled constants. No single build enables every algorithm, since each PQ backend lacks some (§9.1: HQC, NTRU-HPS, FrodoKEM and the round 3 signatures only through liboqs; seed key generation for ML-DSA, which RFC 10073 needs, only through OpenSSL), so `scripts/update_docs.py` builds `pqh_info` once per PQ backend (the values CMake offers for `PQH_PQ_BACKEND`, so a new backend is included without changing the script), and `scripts/check_constructions.py` merges what they print, algorithm by algorithm: each algorithm comes from the first build that has it, and two builds printing one differently are an error. The construction documents' generated parts are merged the same way (§19.1). It lists:

- every construction available: name, specification and pinned version, status, KEM or signature, link to its construction document;
- per construction, every algorithm shipped: name, components, public key / secret key / ciphertext or signature / shared secret sizes, standard or defined, experimental flag;
- per algorithm, the backends able to provide its components: the `PQH_PQ_BACKEND` values it is built with (the PQ role is the only one with a choice of backend), from the build each `pqh_info` comes from (`PQH_INFO_PQ_BACKEND`, `tools/CMakeLists.txt`).

`README.md` links to it.

### 19.3 Backends

`docs/BACKENDS.md` lists, for each role, every backend available and what it provides. Its tables are generated from the backends' `.def` files and `components.def`; each backend also has a hand-written notes section.

| Section | Content |
|---|---|
| Overview | Roles and their configuration options (`PQH_CLASSICAL_BACKEND`, `PQH_PQ_BACKEND`, `PQH_SYMMETRIC_BACKEND`, `PQH_RAND_SOURCE`), defaults, and the strict-restriction rule (§9.1) |
| Classical role | Table: classical components × backends, with the flags each backend supports for each component |
| PQ role | Same table for PQ components, noting where availability depends on the backend's build (e.g. liboqs built with a subset of algorithms) |
| Symmetric role | Table: symmetric primitives × backends |
| Random sources | The `PQH_RAND_SOURCE` values each backend allows (§10.2) |
| Backend notes | Per backend, hand-written: minimum version and why, how it is found (`find_package`), library context or other isolation, process-wide state pqhybrid leaves untouched, known limitations |

### 19.4 Enforcement

CI fails if:

- a construction folder has no construction document, or the document lacks a section of the template; or `src/kem/key_combiners/` has no `docs/constructions/kem/key_combiners.md` with its sections (§19.1) (`scripts/check_constructions.py`, which also checks and with `--fix` rewrites the generated parts: the Algorithms sections, from `pqh_info --construction <name>`, the byte-layout diagrams, from `pqh_info --layouts <name>`, and `docs/ALGORITHMS.md`, from `pqh_info --markdown`, each merged across one build per PQ backend; `scripts/update_docs.py --check` runs it on those builds);
- the generated sections of construction documents, `docs/ALGORITHMS.md` or `docs/BACKENDS.md` differ from what the current tree produces;
- a backend has no notes section in `docs/BACKENDS.md`.

## 20. Extension procedures

- **Ship an algorithm the construction's spec defines**: add its name to `algorithms.yml`, import vectors if published, run `scripts/generate.py`.
- **Define a new algorithm for an existing construction**: add a definition to `algorithms.yml` (name, components, per-algorithm parameters), run `scripts/generate.py`.
- **New construction**: write `<construction>.{h,c}`, `construction.def` (slots, parameters, definition policy, spec table) and `docs/constructions/<type>/<construction>.md`; add it to `algorithms.yml`; regenerate.
- **New component**: add one line to `components.def` and an implementation entry in the backend file that serves it. In a backend with a uniform API (liboqs) the entry is a few lines; a new family in a backend whose code differs per family (OpenSSL classical) gets a new file.
- **New backend**: §9.4.
- **Any of these, or a change to an algorithm's outputs**: regenerate pqhybrid's known answers with `scripts/update_kats.py` (one build per PQ backend, §15.2), and say in the pull request why the values changed.

## 21. Initial scope and plan

### 21.1 v1 variants

| Construction | Variants |
|---|---|
| Composite ML-DSA (`rfc10073`, RFC 10073) | MLDSA44-Ed25519-SHA512, MLDSA44-ECDSA-P256-SHA256, MLDSA65-ECDSA-P256-SHA512, MLDSA65-ECDSA-P384-SHA512, MLDSA65-Ed25519-SHA512, MLDSA87-ECDSA-P384-SHA512 (the spec's algorithms whose components pqhybrid has; with `PQH_PQ_BACKEND=openssl`, §7.3.2) |
| LAMPS composite KEM (`lamps_composite_kem`, -24) | MLKEM768-ECDH-P256-SHA3-256, MLKEM1024-ECDH-P384-SHA3-256, MLKEM768-X25519-SHA3-256, MLKEM768-ECDH-P384-SHA3-256, MLKEM1024-X448-SHA3-256 (the spec's algorithms whose components pqhybrid has) |
| X-Wing (`xwing`) | X-Wing |
| RFC 10024 (`rfc10024`) | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 |
| TLS ML-KEM/X448 (`tls_mlkem_x448_04`) | MLKEM1024X448, MLKEM768X448 |
| TLS HQC-KEM (`tls_hqckem_03`) | HQCKEM192X25519, HQCKEM256X448, HQCKEM192MLKEM768, HQCKEM256MLKEM1024, HQCKEM192MLKEM768X25519, HQCKEM256MLKEM1024X448 (experimental) |
| CFRG hybrid KEMs (`cfrg_hybrid_kems_12`) | `<PQ>-<group>-<UG\|CG>` for MLKEM768 and HQC3 with X25519 and P256, MLKEM1024 and HQC5 with X448 and P384: 16 pqhybrid-defined algorithms (the draft defines none) |
| Composite signatures in parallel (`composite_parallel_rfc9955`, §6.5) | MLDSA65-<P3>-SHA512-PAR and MLDSA87-<P5>-SHA512-PAR, without and with an ECDSA-P384- prefix, and ECDSA-P384-<P3>-SHA512-PAR and ECDSA-P384-<P5>-SHA512-PAR, where <P3> and <P5> are the category 3 and 5 parameter sets of each round 3 signature in the table of §6.5 (MAYO, SNOVA, UOV, QR-UOV, SQIsign, FAEST, MQOM, SDitH): 48 pqhybrid-defined algorithms (with `PQH_PQ_BACKEND=liboqs`) |
| Composite signatures with strong nesting (`composite_nested_rfc9955`, §6.5) | ECDSA-P384-MLDSA65-SHA512-NEST and ECDSA-P384-MLDSA87-SHA512-NEST; MLDSA65-<P3>-SHA512-NEST and MLDSA87-<P5>-SHA512-NEST, without and with an ECDSA-P384- prefix, and ECDSA-P384-<P3>-SHA512-NEST and ECDSA-P384-<P5>-SHA512-NEST, for the parameter sets of §6.5: 50 pqhybrid-defined algorithms (with `PQH_PQ_BACKEND=liboqs`) |
| RFC 9954 combinations (`rfc9954`) | X25519NTRUHPS2048677, SecP256r1NTRUHPS2048677, X25519FrodoKEM976AES, SecP256r1FrodoKEM976AES, X448NTRUHPS4096821, SecP384r1NTRUHPS4096821, X448FrodoKEM1344AES, SecP384r1FrodoKEM1344AES; MLKEM768NTRUHPS2048677, MLKEM768FrodoKEM976AES, MLKEM1024NTRUHPS4096821, MLKEM1024FrodoKEM1344AES; SecP256r1MLKEM768NTRUHPS2048677, SecP256r1MLKEM768FrodoKEM976AES, SecP384r1MLKEM1024NTRUHPS4096821, SecP384r1MLKEM1024FrodoKEM1344AES: 16 pqhybrid-defined algorithms (components outside NIST's standards; no code points) |
| oqs-provider hybrids (`oqsprovider`, KEM and signature) | x25519_mlkem512, p384_mlkem768, x448_mlkem768, p256_hqc1, x25519_hqc1, p384_hqc3, x448_hqc3, p384_frodo976aes, x448_frodo976aes; p384_mldsa65, p384_mayo3, p384_snova3k, p384_qruov3q31l10shake, p384_sqisignp50027 (oqs-provider's hybrids whose components pqhybrid has, under its names) |

Public names are the spec identifiers (for LAMPS, without the ASN.1 `id-` prefix) of the latest version of each spec at implementation time. All algorithms listed in `algorithms.yml` are enabled by default.

### 21.2 Pull request sequence

1. Skeleton: CMake, common layer (including logging, §13.1), generator, CI, this document, `docs/TODO.md`, construction document template, `docs/ALGORITHMS.md` and `docs/BACKENDS.md` generation.
2. OpenSSL classical components and symmetric primitives; component KATs and Wycheproof; OpenSSL error translation into log records (§13.1).
3. liboqs PQ components; OpenSSL 3.5 as alternative PQ backend; ACVP vectors; interop tests; liboqs error translation into log records (§13.1).
4. Composite ML-DSA (RFC 10073, formerly the LAMPS composite signatures draft) with the spec's vectors, construction document and byte layouts for signature algorithms.
5. LAMPS composite KEM, X-Wing, RFC 10024, TLS ML-KEM/X448 and TLS HQC-KEM, each with its construction document; key combiners (§6.4).
6. CFRG hybrid KEMs (draft-irtf-cfrg-hybrid-kems-12, UG and CG frameworks), with the generator's `CHOICE` parameters, `SUFFIX_FREE` labels and parameter-implied flags, and the `C2PRI` component flag.
7. RFC 9954 combinations of PQ KEMs outside NIST's standards (NTRU-HPS, FrodoKEM-AES) with EC groups, with ML-KEM, and with both, with the NTRU-HPS and FrodoKEM components and their NIST KAT vectors.
8. The round 3 candidates of NIST's additional signatures as liboqs components (MAYO, SNOVA, UOV, QR-UOV, SQIsign, FAEST, MQOM, SDitH at categories 3 and 5), with their known answers.
9. Composite signatures in parallel (pqhybrid-defined, §6.5): PQ-PQ (ML-DSA with each round 3 signature), EC-PQ (ECDSA P-384 with each round 3 signature) and EC-PQ-PQ, at categories 3 and 5; the design of both composite constructions, the shared message representative, length-prefixed signatures (`LENGTH_PREFIXED`), prefix-free labels, and components as a list in the definition's order (`PQH_SLOT_LIST`).
10. Composite signatures with strong nesting (pqhybrid-defined, §6.5): EC-PQ (ML-DSA), PQ-PQ and EC-PQ-PQ, at categories 3 and 5, over the same component list as item 9.
11. Benchmarks and user documentation.
12. oqs-provider's hybrid KEMs and signatures (`oqsprovider`), in oqs-provider's encodings: the length-prefixed keys and signatures, the ECPrivateKey with the public key, construction names shared by a KEM and a signature construction, `CTX_FROM_PQ`, and vectors written by oqs-provider.

### 21.3 Deferred work

1. `reference` backend in portable C, removing the need for an external library for the classical and symmetric roles:
   - classical: X25519/X448, ECDH P-256/384/521, ECDSA, Ed25519/Ed448, RSA; constant-time, from verified or audited sources (e.g. fiat-crypto field arithmetic);
   - symmetric: SHA-2/SHA-3 imported from liboqs's portable code (MIT, attributed in `NOTICE`), HMAC/HKDF/KMAC on top.
2. Done: bit-exact key generation, encapsulation and signing against known answers, by replaying their randomness through the test random source (§10.3, §15.2); X-Wing's published ones give it.
3. Prepared-key API, if benchmarks justify it.
4. DER/PEM encodings with OIDs.
5. Algorithm definitions from an additional file outside the repository (`PQH_EXTRA_ALGORITHMS`, mandatory name prefix).
6. liboqs as a symmetric backend (SHA-2/SHA-3).
7. Optional OpenSSL library-context setter (`pqhybrid/backend/openssl.h`) for callers using their own FIPS provider.
8. Additional backends (e.g. AWS-LC).
9. Windows/MSVC support, including a `system` random source (`BCryptGenRandom`).
10. Benchmarks in CI with regression tracking.
11. Fuzzing of decoding and length-checking paths.
12. HQC variants: re-check names and sizes after FIPS 207 publication; add vectors when available.
13. Give HMAC its own API (`symmetric/kdf/hmac.{h,c}` or a `symmetric/mac/` group) if a construction needs it directly.
14. Key combiners binding encapsulation keys (`SHA3-256-CT-EK`, `HKDF-SHA256-CT-EK`, `KMAC256-CT-EK`), as allowed by SP 800-227 §4.6.3: they bind the derived key to the recipient's public keys, which matters when a classical DH component is used and the surrounding protocol does not bind keys itself. They require a new component capability, derivation of the public key from the secret key at decapsulation (free for ML-KEM; one scalar multiplication for X25519/ECDH; to be checked for HQC).
15. Key combiners from published generic hybrid-KEM specifications (CFRG), once stable.
16. Per-algorithm hooks (hand-written code in an algorithm's folder), only if a spec ever requires behaviour that neither a construction parameter nor a component can express.
17. HQC: once FIPS 207 is published, confirm the 32-byte seed as the canonical private-key format and re-evaluate `SEED_KEYGEN` for HQC components (requires a backend implementing seed key generation; liboqs 0.17.0 does not).
18. cSHAKE128/256 in the symmetric layer, if a construction needs it: OpenSSL provides `CSHAKE-128`/`CSHAKE-256` from 4.0, so the OpenSSL implementation is compiled only against OpenSSL >= 4.0 (`OPENSSL_VERSION_NUMBER >= 0x40000000L`). This needs version-dependent symmetric primitives in the backend declarations, so that algorithms using cSHAKE are disabled (§11.2, step 3) when building against OpenSSL 3.x.
19. ML-DSA (and SLH-DSA) seed key generation through liboqs, once its public API offers it (liboqs 0.17.0 exports only `OQS_SIG_ml_dsa_*_keypair`; mldsa-native's seeded `keypair_internal` is not part of the API). Until then, they have `SEED_KEYGEN` only with the OpenSSL PQ backend. When it lands: declare `SEED_KEYGEN` as depending on the installation in `liboqs.def`, detect the function in `cmake/backends/liboqs.cmake`, and set `keypair_from_seed` under the resulting macro (§7.3.2); the ACVP key-generation vectors then run against liboqs.
20. Done: the deterministic test mode (§10.3) and the known answers built on it (§15.2).
21. HQC-KEM encapsulation key checks (draft-preussmattsson-tls-hqckem requires those FIPS 207 specifies, if any): once FIPS 207 is published, confirm which checks it specifies, that the HQC backend performs them in its encapsulation (§7.4), and add rejection tests.
22. CFRG hybrid KEMs (draft-irtf-cfrg-hybrid-kems): the UK and CK frameworks, over a classical KEM rather than a group; the seed key format for HQC once item 17 gives HQC `SEED_KEYGEN`; and, once the CFRG or another document fixes instances and a RandomScalar for each group, those in place of pqhybrid's own (docs/constructions/kem/cfrg_hybrid_kems_12.md, Deviations).
23. RFC 9954 combinations of NTRU-HPS and FrodoKEM: use registered code-point names if any of them gets one, and add vectors if any are published; NTRU-HPS and FrodoKEM through the OpenSSL backend if it ever provides them.
24. SP 800-227 compliance notes for every hybrid KEM: which algorithms qualify through SP 800-133 concatenation (all components approved) or through an SP 800-56C KDF (at least one approved, the approved secret first), and whether each key combiner is exactly an SP 800-56C encoding (the 32-bit counter of the one-step KDF in `SHA3-256-CT`, `KMAC256-CT`'s key and data layout).
25. RFC 10073 algorithms needing components pqhybrid lacks: RSASSA-PKCS1-v1_5 and RSASSA-PSS (2048, 3072, 4096), ECDSA on brainpoolP256r1 and brainpoolP384r1, ECDSA P-521 and Ed448. Each needs its component (OpenSSL classical), its tradSK encoding in `rfc10073.{h,c}` (RSA: RSAPrivateKey, DER, variable length; brainpool and P-521: ECPrivateKey) and the slot's size macros extended; the spec's vectors are already imported and skipped until then.
26. Round 3 additional signatures: follow the round 3 tweaks (NIST lets the submitters update their specifications) as liboqs imports them, with new sizes and KATs; other parameter sets if a construction needs them; re-check SQIsign's non-canonical encoding (§7.1) in later liboqs releases.
27. GHP18's blockcipher-chain key combiner (eprint 2018/024, Section 4), W = F(π_Kₙ(… π_K₁(0) …), c₁ ‖ … ‖ cₙ), the authors' preferred instance (SHA-256 for F, AES for π): a split-key PRF with F a random oracle and π a pseudorandom permutation, or F a PRF and π an ideal cipher (Lemma 5). It needs AES in the symmetric layer, which nothing else uses yet, and secrets of the block cipher's key length (a 56-byte X448 secret is not one).
