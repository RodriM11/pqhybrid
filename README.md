<!-- SPDX-License-Identifier: Apache-2.0 -->

# pqhybrid

A C library of hybrid KEMs and hybrid signatures: algorithms combining two or more independent
components, classical and/or post-quantum, according to published constructions (LAMPS
composite KEM and signatures, X-Wing, the TLS hybrid groups, …).

- Crypto-agile API: algorithms are selected by name at runtime; no identifier in the API names
  an algorithm.
- Components come from interchangeable backends (OpenSSL, liboqs), one per role, selected at
  build time.
- Every algorithm has a known-answer file: its specification's vectors where they are
  published, pqhybrid's otherwise.

## Backends

Each role is served by one backend, chosen at configure time.

| Role | Option | OpenSSL (3.5 or later) | liboqs (0.17.0 or later) |
|---|---|---|---|
| Classical components | `PQH_CLASSICAL_BACKEND` | yes (only) | — |
| PQ components | `PQH_PQ_BACKEND` | yes | yes (default) |
| Symmetric primitives (SHA-2, SHA-3, SHAKE, HMAC, HKDF, KMAC) | `PQH_SYMMETRIC_BACKEND` | yes (only) | — |
| pqhybrid's own random bytes | `PQH_RAND_SOURCE` | `openssl` (default) | — |

OpenSSL is always required. liboqs is needed only with the default PQ backend; with
`-DPQH_PQ_BACKEND=openssl` it is not used. `-DPQH_RAND_SOURCE=system` takes pqhybrid's own random
bytes from the operating system instead of OpenSSL.

## Components

The PQ backend decides which PQ components, and so which algorithms, a build has.

| Component | OpenSSL | liboqs |
|---|---|---|
| X25519, X448, ECDH P-256, ECDH P-384 | yes | — |
| Ed25519, ECDSA P-256 (SHA-256), ECDSA P-384 (SHA-384) | yes | — |
| ML-KEM-512, -768, -1024 | yes | yes |
| HQC-1, -3, -5 | — | yes |
| NTRU-HPS-2048-677, NTRU-HPS-4096-821 | — | yes |
| FrodoKEM-976-AES, FrodoKEM-1344-AES | — | yes |
| ML-DSA-44, -65, -87 | yes, with seed key generation | yes, without seed key generation |
| SLH-DSA, the 12 pure parameter sets (SHA2 and SHAKE, 128/192/256, s/f) | yes, with seed key generation | yes, without seed key generation |
| NIST additional signatures, round 3, at categories 3 and 5: MAYO, SNOVA, UOV, QR-UOV, SQIsign, FAEST, MQOM, SDitH | — | yes |

ML-DSA seed key generation matters for RFC 10073, whose private keys are ML-DSA seeds: liboqs
0.17.0 does not offer it. [docs/BACKENDS.md](docs/BACKENDS.md) lists every component, its
capabilities and the backend notes.

## Hybrid KEMs

The PQ backend column gives the values of `PQH_PQ_BACKEND` with which an algorithm is built.

| Construction | Specification | Algorithms | PQ backend |
|---|---|---|---|
| [X-Wing](docs/constructions/kem/xwing.md) | draft-connolly-cfrg-xwing-kem-11 | X-Wing | OpenSSL, liboqs |
| [LAMPS composite ML-KEM](docs/constructions/kem/lamps_composite_kem.md) | draft-ietf-lamps-pq-composite-kem-24 | MLKEM768-X25519-SHA3-256, MLKEM768-ECDH-P256-SHA3-256, MLKEM768-ECDH-P384-SHA3-256, MLKEM1024-ECDH-P384-SHA3-256, MLKEM1024-X448-SHA3-256 | OpenSSL, liboqs |
| [ML-KEM groups for TLS 1.3](docs/constructions/kem/rfc10024.md) | RFC 10024 | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | OpenSSL, liboqs |
| [ML-KEM with X448 for TLS 1.3](docs/constructions/kem/tls_mlkem_x448_04.md) | draft-preussmattsson-tls-mlkem1024-x448-04 | MLKEM768X448, MLKEM1024X448 | OpenSSL, liboqs |
| [HQC groups for TLS 1.3](docs/constructions/kem/tls_hqckem_03.md) | draft-preussmattsson-tls-hqckem-03 | HQCKEM192X25519, HQCKEM256X448, HQCKEM192MLKEM768, HQCKEM256MLKEM1024, HQCKEM192MLKEM768X25519, HQCKEM256MLKEM1024X448 | liboqs |
| [Generic CFRG hybrid KEMs](docs/constructions/kem/cfrg_hybrid_kems_12.md) | draft-irtf-cfrg-hybrid-kems-12 | {MLKEM768, HQC3}-{X25519, P256}-{UG, CG}, {MLKEM1024, HQC5}-{X448, P384}-{UG, CG} (16) | OpenSSL, liboqs for the ML-KEM ones; liboqs for the HQC ones |
| [Concatenation KEMs](docs/constructions/kem/rfc9954.md) | RFC 9954 | NTRU-HPS or FrodoKEM-AES with an EC group, ML-KEM, or both (16, listed below) | liboqs |
| [oqs-provider hybrids](docs/constructions/kem/oqsprovider.md) | oqs-provider 0.13.0-dev (9850e3e) | x25519_mlkem512, p384_mlkem768, x448_mlkem768 | OpenSSL, liboqs |
| | | p256_hqc1, x25519_hqc1, p384_hqc3, x448_hqc3, p384_frodo976aes, x448_frodo976aes | liboqs |

The RFC 9954 algorithms:

| Category | With an EC group | With ML-KEM | With an EC group and ML-KEM |
|---|---|---|---|
| 3 | X25519NTRUHPS2048677, SecP256r1NTRUHPS2048677, X25519FrodoKEM976AES, SecP256r1FrodoKEM976AES | MLKEM768NTRUHPS2048677, MLKEM768FrodoKEM976AES | SecP256r1MLKEM768NTRUHPS2048677, SecP256r1MLKEM768FrodoKEM976AES |
| 5 | X448NTRUHPS4096821, SecP384r1NTRUHPS4096821, X448FrodoKEM1344AES, SecP384r1FrodoKEM1344AES | MLKEM1024NTRUHPS4096821, MLKEM1024FrodoKEM1344AES | SecP384r1MLKEM1024NTRUHPS4096821, SecP384r1MLKEM1024FrodoKEM1344AES |

**Configurations.**

- **Key combiners.** The algorithms of RFC 10024, the two TLS drafts, RFC 9954 and oqs-provider
  return the raw concatenation of their components' secrets, as TLS 1.3 expects.
  `PQH_KEM_new_with_combiner()` gives the same algorithm with one of six
  [key combiners](docs/constructions/kem/key_combiners.md) applied to the secrets and the
  ciphertext, and an optional domain separator:
  - SP 800-56C: `SHA3-256-CT`, `HKDF-SHA256-CT`, `KMAC256-CT`;
  - PRF-then-XOR: `KMAC256-PRF-XOR-CT`, `HMAC-SHA256-PRF-XOR-CT`, `HMAC-SHA256-PRF-XOR-CT-OTHERS`.

  X-Wing, LAMPS and the CFRG KEMs have their own combiner and take none.
- **CFRG: UG or CG.** `-UG` uses the draft's universal combiner, `-CG` its C2PRI combiner.
- **CFRG: key format.** The ML-KEM algorithms store a 64-byte seed as the secret key. The HQC
  ones store the expanded keys, since HQC has no seed key generation.
- **oqs-provider: wire order.** x25519_mlkem512 and x448_mlkem768 put the PQ part first, as
  oqs-provider does; the others put the classical part first.

## Hybrid signatures

| Construction | Specification | Algorithms | PQ backend |
|---|---|---|---|
| [Composite ML-DSA](docs/constructions/sig/rfc10073.md) | RFC 10073 | MLDSA44-Ed25519-SHA512, MLDSA44-ECDSA-P256-SHA256, MLDSA65-ECDSA-P256-SHA512, MLDSA65-ECDSA-P384-SHA512, MLDSA65-Ed25519-SHA512, MLDSA87-ECDSA-P384-SHA512 | OpenSSL |
| [oqs-provider hybrids](docs/constructions/sig/oqsprovider.md) | oqs-provider 0.13.0-dev (9850e3e) | p384_mldsa65 | OpenSSL, liboqs |
| | | p384_mayo3, p384_snova3k, p384_qruov3q31l10shake, p384_sqisignp50027 | liboqs |
| [Parallel composites](docs/constructions/sig/composite_parallel_rfc9955.md) | pqhybrid v1 (RFC 9955 composition) | 48, listed below, ending in `-SHA512-PAR` | liboqs |
| [Nested composites](docs/constructions/sig/composite_nested_rfc9955.md) | pqhybrid v1 (RFC 9955 composition) | ECDSA-P384-MLDSA65-SHA512-NEST, ECDSA-P384-MLDSA87-SHA512-NEST | OpenSSL, liboqs |
| | | 48, listed below, ending in `-SHA512-NEST` | liboqs |

The parallel and nested composites combine one round 3 signature with ML-DSA, with ECDSA P-384,
or with both, at the same category. Each name is the components in order, then `-SHA512-PAR`
or `-SHA512-NEST`, e.g. `ECDSA-P384-MLDSA65-MAYO-3-SHA512-NEST`:

| Category | Combined with | Round 3 signature |
|---|---|---|
| 3 | `MLDSA65-`, `ECDSA-P384-MLDSA65-`, `ECDSA-P384-` | MAYO-3, SNOVA_III_K, OV-III-pkc-skc, QRUOV-3q31L10-shake, SQIsign-p500-27, FAEST-EM-192S, mqom3_cat3_gf2_shorter_ct, SDitH3-L3-gf2-short |
| 5 | `MLDSA87-`, `ECDSA-P384-MLDSA87-`, `ECDSA-P384-` | MAYO-5, SNOVA_V_K, OV-V-pkc-skc, QRUOV-5q31L10-shake, SQIsign-p664-17, FAEST-EM-256S, mqom3_cat5_gf2_shorter_ct, SDitH3-L5-gf2-short |

**Configurations.**

- **Context strings.** Every algorithm takes a context string of up to 255 bytes, except the
  oqs-provider ones with a round 3 PQ scheme, which take none.
- **Parallel or nested.** In a parallel composite every component signs the same message,
  independently. In a nested one each component also signs the signatures of the components
  before it, so no component signature can be replaced on its own.

[docs/ALGORITHMS.md](docs/ALGORITHMS.md) gives every algorithm's sizes and whether it is
standard.

## Documentation

- [Design](docs/DESIGN.md): architecture and design requirements
- [Algorithms](docs/ALGORITHMS.md): every construction and algorithm available, with sizes
- [Backends](docs/BACKENDS.md): every backend and what it provides for each role
- [TODO](docs/TODO.md): deferred work
- [Contributing](CONTRIBUTING.md)

## Building

Requirements: CMake 3.22 or later, a C11 compiler (GCC or Clang), OpenSSL 3.5 or later (set
`OPENSSL_ROOT_DIR` if it is not the system's), liboqs 0.17.0 or later for the default PQ backend
(set `liboqs_ROOT` or `CMAKE_PREFIX_PATH`; not needed with `-DPQH_PQ_BACKEND=openssl`), and
Python 3 with PyYAML for the code generator and its tests.

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
cmake --install build --prefix /usr/local
```

Consumers use `find_package(pqhybrid)` and link `pqhybrid::pqhybrid`, or pkg-config `pqhybrid`.

## Licence

Apache License 2.0; see [LICENSE](LICENSE).
