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

A build uses one backend for each role: classical components, PQ components, symmetric
primitives, and pqhybrid's own random bytes. The PQ backend decides which PQ components, and so
which algorithms, the build has. [docs/BACKENDS.md](docs/BACKENDS.md) has the full tables and
each backend's notes.

### OpenSSL

- **Version:** 3.5 or later. Always required.
- **Roles:**
  - classical components: the only backend;
  - symmetric primitives: the only backend;
  - pqhybrid's own random bytes: the default (`-DPQH_RAND_SOURCE=system` takes them from the
    operating system instead);
  - PQ components: with `-DPQH_PQ_BACKEND=openssl`.
- **Classical components:** X25519, X448, ECDH P-256 and P-384, Ed25519, ECDSA P-256 and P-384.
- **PQ components:** ML-KEM, ML-DSA and SLH-DSA, all three with key generation from a seed.
- **Symmetric primitives:** SHA-256, SHA-384, SHA-512, SHA3-256, SHA3-384, SHA3-512, SHAKE128,
  SHAKE256, HMAC, HKDF, KMAC128, KMAC256.

### liboqs

- **Version:** 0.17.0 or later. Needed only when it is the PQ backend.
- **Roles:** PQ components, the default (`-DPQH_PQ_BACKEND=liboqs`).
- **PQ components:** ML-KEM (with key generation from a seed), HQC, NTRU-HPS, FrodoKEM-AES,
  ML-DSA and SLH-DSA (without key generation from a seed), and the round 3 additional
  signatures.

## Components

Each component family below lists its parameter sets, the backends that provide it, and what it
offers to the constructions beyond its basic operations.

### X25519 and X448

- **Parameter sets:** X25519, X448.
- **Backends:** OpenSSL.
- **Capabilities:** public key from the private key; encapsulation from given randomness.

### ECDH

- **Parameter sets:** ECDH-P256, ECDH-P384.
- **Backends:** OpenSSL.
- **Capabilities:** public key from the private key; encapsulation from given randomness.

### Ed25519

- **Parameter sets:** Ed25519.
- **Backends:** OpenSSL.
- **Capabilities:** public key from the private key.

### ECDSA

- **Parameter sets:** ECDSA-P256-SHA256, ECDSA-P384-SHA384.
- **Backends:** OpenSSL.
- **Capabilities:** public key from the private key.

### ML-KEM

- **Parameter sets:** ML-KEM-512, ML-KEM-768, ML-KEM-1024.
- **Backends:** OpenSSL, liboqs.
- **Capabilities:** key generation from a seed, with both backends.

### HQC

- **Parameter sets:** HQC-1, HQC-3, HQC-5.
- **Backends:** liboqs.
- **Capabilities:** none.

### NTRU-HPS

- **Parameter sets:** NTRU-HPS-2048-677, NTRU-HPS-4096-821.
- **Backends:** liboqs.
- **Capabilities:** none.

### FrodoKEM

- **Parameter sets:** FrodoKEM-976-AES, FrodoKEM-1344-AES.
- **Backends:** liboqs.
- **Capabilities:** none.

### ML-DSA

- **Parameter sets:** ML-DSA-44, ML-DSA-65, ML-DSA-87.
- **Backends:** OpenSSL, liboqs.
- **Capabilities:** context strings, with both backends; key generation from a seed, with
  OpenSSL only.

### SLH-DSA

- **Parameter sets:** the twelve pure ones: SLH-DSA-SHA2-128s, -128f, -192s, -192f, -256s, -256f
  and SLH-DSA-SHAKE-128s, -128f, -192s, -192f, -256s, -256f.
- **Backends:** OpenSSL, liboqs.
- **Capabilities:** context strings, with both backends; key generation from a seed, with
  OpenSSL only.

### Round 3 additional signatures

- **Parameter sets:** MAYO-3, MAYO-5, SNOVA_III_K, SNOVA_V_K, OV-III-pkc-skc, OV-V-pkc-skc,
  QRUOV-3q31L10-shake, QRUOV-5q31L10-shake, SQIsign-p500-27, SQIsign-p664-17, FAEST-EM-192S,
  FAEST-EM-256S, mqom3_cat3_gf2_shorter_ct, mqom3_cat5_gf2_shorter_ct, SDitH3-L3-gf2-short,
  SDitH3-L5-gf2-short.
- **Backends:** liboqs.
- **Capabilities:** none.

## Hybrid KEMs

Each construction below gives its specification, the configurations it allows, and its
algorithms with their components and the PQ backends that build them.
[docs/ALGORITHMS.md](docs/ALGORITHMS.md) gives every algorithm's sizes.

### X-Wing

ML-KEM-768 and X25519 with X-Wing's SHA3-256 combiner.

- **Specification:** draft-connolly-cfrg-xwing-kem-11.
- **Details:** [xwing.md](docs/constructions/kem/xwing.md).
- **Configurations:** none.

| Algorithm | Components, in wire order | PQ backend |
|---|---|---|
| `X-Wing` | ML-KEM-768 + X25519 | OpenSSL, liboqs |

### LAMPS composite ML-KEM

ML-KEM with an X25519, X448 or ECDH key, and the draft's SHA3-256 combiner.

- **Specification:** draft-ietf-lamps-pq-composite-kem-24.
- **Details:** [lamps_composite_kem.md](docs/constructions/kem/lamps_composite_kem.md).
- **Configurations:** none.

| Algorithm | Components, in wire order | PQ backend |
|---|---|---|
| `MLKEM768-ECDH-P256-SHA3-256` | ML-KEM-768 + ECDH-P256 | OpenSSL, liboqs |
| `MLKEM1024-ECDH-P384-SHA3-256` | ML-KEM-1024 + ECDH-P384 | OpenSSL, liboqs |
| `MLKEM768-X25519-SHA3-256` | ML-KEM-768 + X25519 | OpenSSL, liboqs |
| `MLKEM768-ECDH-P384-SHA3-256` | ML-KEM-768 + ECDH-P384 | OpenSSL, liboqs |
| `MLKEM1024-X448-SHA3-256` | ML-KEM-1024 + X448 | OpenSSL, liboqs |

### ML-KEM groups for TLS 1.3

ML-KEM with X25519 or ECDH; the shared secret is the concatenation of the components' secrets.

- **Specification:** RFC 10024.
- **Details:** [rfc10024.md](docs/constructions/kem/rfc10024.md).
- **Configurations:** shared secret: the raw secret, or one of the six
  [key combiners](#key-combiners).

| Algorithm | Components, in wire order | PQ backend |
|---|---|---|
| `X25519MLKEM768` | ML-KEM-768 + X25519 | OpenSSL, liboqs |
| `SecP256r1MLKEM768` | ECDH-P256 + ML-KEM-768 | OpenSSL, liboqs |
| `SecP384r1MLKEM1024` | ECDH-P384 + ML-KEM-1024 | OpenSSL, liboqs |

### ML-KEM with X448 for TLS 1.3

ML-KEM with X448; the shared secret is the concatenation of the components' secrets.

- **Specification:** draft-preussmattsson-tls-mlkem1024-x448-04.
- **Details:** [tls_mlkem_x448_04.md](docs/constructions/kem/tls_mlkem_x448_04.md).
- **Configurations:** shared secret: the raw secret, or one of the six
  [key combiners](#key-combiners).

| Algorithm | Components, in wire order | PQ backend |
|---|---|---|
| `MLKEM1024X448` | ML-KEM-1024 + X448 | OpenSSL, liboqs |
| `MLKEM768X448` | ML-KEM-768 + X448 | OpenSSL, liboqs |

### HQC groups for TLS 1.3

HQC with X25519 or X448, with ML-KEM, or with both; the shared secret is the concatenation of the
components' secrets.

- **Specification:** draft-preussmattsson-tls-hqckem-03.
- **Details:** [tls_hqckem_03.md](docs/constructions/kem/tls_hqckem_03.md).
- **Configurations:** shared secret: the raw secret, or one of the six
  [key combiners](#key-combiners).

| Algorithm | Components, in wire order | PQ backend |
|---|---|---|
| `HQCKEM192X25519` | HQC-3 + X25519 | liboqs |
| `HQCKEM256X448` | HQC-5 + X448 | liboqs |
| `HQCKEM192MLKEM768` | HQC-3 + ML-KEM-768 | liboqs |
| `HQCKEM256MLKEM1024` | HQC-5 + ML-KEM-1024 | liboqs |
| `HQCKEM192MLKEM768X25519` | HQC-3 + ML-KEM-768 + X25519 | liboqs |
| `HQCKEM256MLKEM1024X448` | HQC-5 + ML-KEM-1024 + X448 | liboqs |

### Generic CFRG hybrid KEMs

ML-KEM or HQC with X25519, X448, P-256 or P-384, under the draft's generic frameworks.

- **Specification:** draft-irtf-cfrg-hybrid-kems-12.
- **Details:** [cfrg_hybrid_kems_12.md](docs/constructions/kem/cfrg_hybrid_kems_12.md).
- **Configurations:** combiner: `-UG` for the draft's universal combiner, `-CG` for its C2PRI
  combiner. Secret key: the 64-byte seed for the ML-KEM algorithms, the expanded component keys for
  the HQC ones (HQC has no seed key generation).

| Algorithm | Components, in wire order | PQ backend |
|---|---|---|
| `MLKEM768-X25519-UG` | ML-KEM-768 + X25519 | OpenSSL, liboqs |
| `MLKEM768-P256-UG` | ML-KEM-768 + ECDH-P256 | OpenSSL, liboqs |
| `HQC3-X25519-UG` | HQC-3 + X25519 | liboqs |
| `HQC3-P256-UG` | HQC-3 + ECDH-P256 | liboqs |
| `MLKEM1024-X448-UG` | ML-KEM-1024 + X448 | OpenSSL, liboqs |
| `MLKEM1024-P384-UG` | ML-KEM-1024 + ECDH-P384 | OpenSSL, liboqs |
| `HQC5-X448-UG` | HQC-5 + X448 | liboqs |
| `HQC5-P384-UG` | HQC-5 + ECDH-P384 | liboqs |
| `MLKEM768-X25519-CG` | ML-KEM-768 + X25519 | OpenSSL, liboqs |
| `MLKEM768-P256-CG` | ML-KEM-768 + ECDH-P256 | OpenSSL, liboqs |
| `HQC3-X25519-CG` | HQC-3 + X25519 | liboqs |
| `HQC3-P256-CG` | HQC-3 + ECDH-P256 | liboqs |
| `MLKEM1024-X448-CG` | ML-KEM-1024 + X448 | OpenSSL, liboqs |
| `MLKEM1024-P384-CG` | ML-KEM-1024 + ECDH-P384 | OpenSSL, liboqs |
| `HQC5-X448-CG` | HQC-5 + X448 | liboqs |
| `HQC5-P384-CG` | HQC-5 + ECDH-P384 | liboqs |

### Concatenation KEMs

NTRU-HPS or FrodoKEM-AES with an EC group, with ML-KEM, or with both; the shared secret is the
concatenation of the components' secrets.

- **Specification:** RFC 9954.
- **Details:** [rfc9954.md](docs/constructions/kem/rfc9954.md).
- **Configurations:** shared secret: the raw secret, or one of the six
  [key combiners](#key-combiners).

| Algorithm | Components, in wire order | PQ backend |
|---|---|---|
| `X25519NTRUHPS2048677` | X25519 + NTRU-HPS-2048-677 | liboqs |
| `SecP256r1NTRUHPS2048677` | ECDH-P256 + NTRU-HPS-2048-677 | liboqs |
| `X25519FrodoKEM976AES` | X25519 + FrodoKEM-976-AES | liboqs |
| `SecP256r1FrodoKEM976AES` | ECDH-P256 + FrodoKEM-976-AES | liboqs |
| `X448NTRUHPS4096821` | X448 + NTRU-HPS-4096-821 | liboqs |
| `SecP384r1NTRUHPS4096821` | ECDH-P384 + NTRU-HPS-4096-821 | liboqs |
| `X448FrodoKEM1344AES` | X448 + FrodoKEM-1344-AES | liboqs |
| `SecP384r1FrodoKEM1344AES` | ECDH-P384 + FrodoKEM-1344-AES | liboqs |
| `MLKEM768NTRUHPS2048677` | ML-KEM-768 + NTRU-HPS-2048-677 | liboqs |
| `MLKEM768FrodoKEM976AES` | ML-KEM-768 + FrodoKEM-976-AES | liboqs |
| `MLKEM1024NTRUHPS4096821` | ML-KEM-1024 + NTRU-HPS-4096-821 | liboqs |
| `MLKEM1024FrodoKEM1344AES` | ML-KEM-1024 + FrodoKEM-1344-AES | liboqs |
| `SecP256r1MLKEM768NTRUHPS2048677` | ECDH-P256 + ML-KEM-768 + NTRU-HPS-2048-677 | liboqs |
| `SecP256r1MLKEM768FrodoKEM976AES` | ECDH-P256 + ML-KEM-768 + FrodoKEM-976-AES | liboqs |
| `SecP384r1MLKEM1024NTRUHPS4096821` | ECDH-P384 + ML-KEM-1024 + NTRU-HPS-4096-821 | liboqs |
| `SecP384r1MLKEM1024FrodoKEM1344AES` | ECDH-P384 + ML-KEM-1024 + FrodoKEM-1344-AES | liboqs |

### oqs-provider hybrid KEMs

The hybrid KEMs of oqs-provider, in its default encodings: the public and secret keys start with the
4-byte length of the classical part.

- **Specification:** oqs-provider 0.13.0-dev (commit 9850e3e).
- **Details:** [oqsprovider.md](docs/constructions/kem/oqsprovider.md).
- **Configurations:** shared secret: the raw secret, or one of the six
  [key combiners](#key-combiners). Wire order: PQ first for x25519_mlkem512 and x448_mlkem768, as
  oqs-provider does, classical first for the others.

| Algorithm | Components, in wire order | PQ backend |
|---|---|---|
| `x25519_mlkem512` | ML-KEM-512 + X25519 | OpenSSL, liboqs |
| `p384_mlkem768` | ECDH-P384 + ML-KEM-768 | OpenSSL, liboqs |
| `x448_mlkem768` | ML-KEM-768 + X448 | OpenSSL, liboqs |
| `p256_hqc1` | ECDH-P256 + HQC-1 | liboqs |
| `x25519_hqc1` | X25519 + HQC-1 | liboqs |
| `p384_hqc3` | ECDH-P384 + HQC-3 | liboqs |
| `x448_hqc3` | X448 + HQC-3 | liboqs |
| `p384_frodo976aes` | ECDH-P384 + FrodoKEM-976-AES | liboqs |
| `x448_frodo976aes` | X448 + FrodoKEM-976-AES | liboqs |

## Key combiners

The KEMs of RFC 10024, the two TLS drafts, RFC 9954 and oqs-provider return the concatenation of
their components' secrets, as TLS 1.3 expects. `PQH_KEM_new_with_combiner()` gives the same
algorithm with one of the combiners below applied, which outputs a 32-byte key instead. X-Wing,
LAMPS and the CFRG KEMs have their own combiner and take none.

Each combiner below gives its family, what it computes, and its security: the assumption under
which the combined KEM is IND-CCA as soon as one of its components is, with the result of GHP18
that shows it (F. Giacon, F. Heuer and B. Poettering, "KEM Combiners", PKC 2018,
[eprint 2018/024](https://eprint.iacr.org/2018/024)). In the formulas:

- K = K₁ ‖ … ‖ Kₙ is the concatenation of the components' secrets, and Kᵢ is component i's;
- c is the algorithm's ciphertext;
- domain_sep is the domain separator: by default `pqhybrid:<algorithm>:<combiner>`, or the one
  given to `PQH_KEM_new_with_combiner()`, which may be empty.

The combiners are defined by pqhybrid, from the key derivation of NIST SP 800-227 and SP 800-56C
and the PRF-then-XOR core functions of GHP18; see
[key_combiners.md](docs/constructions/kem/key_combiners.md).

### SHA3-256-CT

- **Family:** SP 800-56C, one-step.
- **Computes:** `SHA3-256(K ‖ c ‖ domain_sep)`.
- **Security:** IND-CCA with SHA3-256 as a random oracle (GHP18, Lemma 6 and Theorem 1).

### HKDF-SHA256-CT

- **Family:** SP 800-56C, two-step.
- **Computes:** `HKDF-Expand(HKDF-Extract(salt = empty, K), info = c ‖ domain_sep, 32)`.
- **Security:** IND-CCA with HMAC as a random oracle (GHP18, Lemma 6 and Theorem 1).

### KMAC256-CT

- **Family:** SP 800-56C, one-step.
- **Computes:** `KMAC256(key = K, data = c, L = 256, S = domain_sep)`.
- **Security:** IND-CCA with KMAC as a random oracle (GHP18, Lemma 6 and Theorem 1).

### KMAC256-PRF-XOR-CT

- **Family:** PRF-then-XOR (GHP18, section 5).
- **Computes:** `⊕ᵢ KMAC256(key = Kᵢ, data = c, L = 256, S = domain_sep)`.
- **Security:** IND-CCA if KMAC256 is a PRF (GHP18, Lemma 8 and Theorem 1).

### HMAC-SHA256-PRF-XOR-CT

- **Family:** PRF-then-XOR (GHP18, section 5).
- **Computes:** `⊕ᵢ HMAC-SHA256(Kᵢ, c ‖ domain_sep)`.
- **Security:** IND-CCA if HMAC-SHA256 is a PRF (GHP18, Lemma 8 and Theorem 1).

### HMAC-SHA256-PRF-XOR-CT-OTHERS

- **Family:** improved PRF-then-XOR (GHP18, section 5): the i-th PRF takes the other components'
  ciphertexts, not cᵢ.
- **Computes:** `⊕ᵢ HMAC-SHA256(Kᵢ, c₁ ‖ … ‖ cᵢ₋₁ ‖ cᵢ₊₁ ‖ … ‖ cₙ ‖ domain_sep)`.
- **Security:** IND-CCA if HMAC-SHA256 is a PRF, with a factor 2 in the bound (GHP18, Theorem 3).

## Hybrid signatures

Each construction below gives its specification, the configurations it allows, and its
algorithms with their components and the PQ backends that build them.
[docs/ALGORITHMS.md](docs/ALGORITHMS.md) gives every algorithm's sizes.

### Composite ML-DSA

ML-DSA with Ed25519 or ECDSA. The secret key holds the ML-DSA seed, so these algorithms need ML-DSA
seed key generation, which only the OpenSSL backend offers.

- **Specification:** RFC 10073.
- **Details:** [rfc10073.md](docs/constructions/sig/rfc10073.md).
- **Configurations:** context string: up to 255 bytes.

| Algorithm | Components, in wire order | PQ backend |
|---|---|---|
| `MLDSA44-Ed25519-SHA512` | ML-DSA-44 + Ed25519 | OpenSSL |
| `MLDSA44-ECDSA-P256-SHA256` | ML-DSA-44 + ECDSA-P256-SHA256 | OpenSSL |
| `MLDSA65-ECDSA-P256-SHA512` | ML-DSA-65 + ECDSA-P256-SHA256 | OpenSSL |
| `MLDSA65-ECDSA-P384-SHA512` | ML-DSA-65 + ECDSA-P384-SHA384 | OpenSSL |
| `MLDSA65-Ed25519-SHA512` | ML-DSA-65 + Ed25519 | OpenSSL |
| `MLDSA87-ECDSA-P384-SHA512` | ML-DSA-87 + ECDSA-P384-SHA384 | OpenSSL |

### oqs-provider hybrid signatures

The hybrid signatures of oqs-provider with ECDSA P-384, in its default encodings: the public key,
the secret key and the signature start with the 4-byte length of the classical part.

- **Specification:** oqs-provider 0.13.0-dev (commit 9850e3e).
- **Details:** [oqsprovider.md](docs/constructions/sig/oqsprovider.md).
- **Configurations:** context string: up to 255 bytes with ML-DSA, none with the other schemes.

| Algorithm | Components, in wire order | PQ backend |
|---|---|---|
| `p384_mldsa65` | ECDSA-P384-SHA384 + ML-DSA-65 | OpenSSL, liboqs |
| `p384_mayo3` | ECDSA-P384-SHA384 + MAYO-3 | liboqs |
| `p384_snova3k` | ECDSA-P384-SHA384 + SNOVA_III_K | liboqs |
| `p384_qruov3q31l10shake` | ECDSA-P384-SHA384 + QRUOV-3q31L10-shake | liboqs |
| `p384_sqisignp50027` | ECDSA-P384-SHA384 + SQIsign-p500-27 | liboqs |

### Parallel composites

A round 3 additional signature with ML-DSA, with ECDSA P-384, or with both. Every component signs
the same message, independently.

- **Specification:** none: defined by pqhybrid (version 1), the parallel combiner of RFC 9955's
  hybrid signature spectrums.
- **Details:** [composite_parallel_rfc9955.md](docs/constructions/sig/composite_parallel_rfc9955.md).
- **Configurations:** context string: up to 255 bytes.

| Algorithm | Components, in wire order | PQ backend |
|---|---|---|
| `MLDSA65-MAYO-3-SHA512-PAR` | ML-DSA-65 + MAYO-3 | liboqs |
| `MLDSA65-SNOVA_III_K-SHA512-PAR` | ML-DSA-65 + SNOVA_III_K | liboqs |
| `MLDSA65-OV-III-pkc-skc-SHA512-PAR` | ML-DSA-65 + OV-III-pkc-skc | liboqs |
| `MLDSA65-QRUOV-3q31L10-shake-SHA512-PAR` | ML-DSA-65 + QRUOV-3q31L10-shake | liboqs |
| `MLDSA65-SQIsign-p500-27-SHA512-PAR` | ML-DSA-65 + SQIsign-p500-27 | liboqs |
| `MLDSA65-FAEST-EM-192S-SHA512-PAR` | ML-DSA-65 + FAEST-EM-192S | liboqs |
| `MLDSA65-mqom3_cat3_gf2_shorter_ct-SHA512-PAR` | ML-DSA-65 + mqom3_cat3_gf2_shorter_ct | liboqs |
| `MLDSA65-SDitH3-L3-gf2-short-SHA512-PAR` | ML-DSA-65 + SDitH3-L3-gf2-short | liboqs |
| `MLDSA87-MAYO-5-SHA512-PAR` | ML-DSA-87 + MAYO-5 | liboqs |
| `MLDSA87-SNOVA_V_K-SHA512-PAR` | ML-DSA-87 + SNOVA_V_K | liboqs |
| `MLDSA87-OV-V-pkc-skc-SHA512-PAR` | ML-DSA-87 + OV-V-pkc-skc | liboqs |
| `MLDSA87-QRUOV-5q31L10-shake-SHA512-PAR` | ML-DSA-87 + QRUOV-5q31L10-shake | liboqs |
| `MLDSA87-SQIsign-p664-17-SHA512-PAR` | ML-DSA-87 + SQIsign-p664-17 | liboqs |
| `MLDSA87-FAEST-EM-256S-SHA512-PAR` | ML-DSA-87 + FAEST-EM-256S | liboqs |
| `MLDSA87-mqom3_cat5_gf2_shorter_ct-SHA512-PAR` | ML-DSA-87 + mqom3_cat5_gf2_shorter_ct | liboqs |
| `MLDSA87-SDitH3-L5-gf2-short-SHA512-PAR` | ML-DSA-87 + SDitH3-L5-gf2-short | liboqs |
| `ECDSA-P384-MLDSA65-MAYO-3-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-65 + MAYO-3 | liboqs |
| `ECDSA-P384-MLDSA65-SNOVA_III_K-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-65 + SNOVA_III_K | liboqs |
| `ECDSA-P384-MLDSA65-OV-III-pkc-skc-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-65 + OV-III-pkc-skc | liboqs |
| `ECDSA-P384-MLDSA65-QRUOV-3q31L10-shake-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-65 + QRUOV-3q31L10-shake | liboqs |
| `ECDSA-P384-MLDSA65-SQIsign-p500-27-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-65 + SQIsign-p500-27 | liboqs |
| `ECDSA-P384-MLDSA65-FAEST-EM-192S-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-65 + FAEST-EM-192S | liboqs |
| `ECDSA-P384-MLDSA65-mqom3_cat3_gf2_shorter_ct-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-65 + mqom3_cat3_gf2_shorter_ct | liboqs |
| `ECDSA-P384-MLDSA65-SDitH3-L3-gf2-short-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-65 + SDitH3-L3-gf2-short | liboqs |
| `ECDSA-P384-MLDSA87-MAYO-5-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-87 + MAYO-5 | liboqs |
| `ECDSA-P384-MLDSA87-SNOVA_V_K-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-87 + SNOVA_V_K | liboqs |
| `ECDSA-P384-MLDSA87-OV-V-pkc-skc-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-87 + OV-V-pkc-skc | liboqs |
| `ECDSA-P384-MLDSA87-QRUOV-5q31L10-shake-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-87 + QRUOV-5q31L10-shake | liboqs |
| `ECDSA-P384-MLDSA87-SQIsign-p664-17-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-87 + SQIsign-p664-17 | liboqs |
| `ECDSA-P384-MLDSA87-FAEST-EM-256S-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-87 + FAEST-EM-256S | liboqs |
| `ECDSA-P384-MLDSA87-mqom3_cat5_gf2_shorter_ct-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-87 + mqom3_cat5_gf2_shorter_ct | liboqs |
| `ECDSA-P384-MLDSA87-SDitH3-L5-gf2-short-SHA512-PAR` | ECDSA-P384-SHA384 + ML-DSA-87 + SDitH3-L5-gf2-short | liboqs |
| `ECDSA-P384-MAYO-3-SHA512-PAR` | ECDSA-P384-SHA384 + MAYO-3 | liboqs |
| `ECDSA-P384-SNOVA_III_K-SHA512-PAR` | ECDSA-P384-SHA384 + SNOVA_III_K | liboqs |
| `ECDSA-P384-OV-III-pkc-skc-SHA512-PAR` | ECDSA-P384-SHA384 + OV-III-pkc-skc | liboqs |
| `ECDSA-P384-QRUOV-3q31L10-shake-SHA512-PAR` | ECDSA-P384-SHA384 + QRUOV-3q31L10-shake | liboqs |
| `ECDSA-P384-SQIsign-p500-27-SHA512-PAR` | ECDSA-P384-SHA384 + SQIsign-p500-27 | liboqs |
| `ECDSA-P384-FAEST-EM-192S-SHA512-PAR` | ECDSA-P384-SHA384 + FAEST-EM-192S | liboqs |
| `ECDSA-P384-mqom3_cat3_gf2_shorter_ct-SHA512-PAR` | ECDSA-P384-SHA384 + mqom3_cat3_gf2_shorter_ct | liboqs |
| `ECDSA-P384-SDitH3-L3-gf2-short-SHA512-PAR` | ECDSA-P384-SHA384 + SDitH3-L3-gf2-short | liboqs |
| `ECDSA-P384-MAYO-5-SHA512-PAR` | ECDSA-P384-SHA384 + MAYO-5 | liboqs |
| `ECDSA-P384-SNOVA_V_K-SHA512-PAR` | ECDSA-P384-SHA384 + SNOVA_V_K | liboqs |
| `ECDSA-P384-OV-V-pkc-skc-SHA512-PAR` | ECDSA-P384-SHA384 + OV-V-pkc-skc | liboqs |
| `ECDSA-P384-QRUOV-5q31L10-shake-SHA512-PAR` | ECDSA-P384-SHA384 + QRUOV-5q31L10-shake | liboqs |
| `ECDSA-P384-SQIsign-p664-17-SHA512-PAR` | ECDSA-P384-SHA384 + SQIsign-p664-17 | liboqs |
| `ECDSA-P384-FAEST-EM-256S-SHA512-PAR` | ECDSA-P384-SHA384 + FAEST-EM-256S | liboqs |
| `ECDSA-P384-mqom3_cat5_gf2_shorter_ct-SHA512-PAR` | ECDSA-P384-SHA384 + mqom3_cat5_gf2_shorter_ct | liboqs |
| `ECDSA-P384-SDitH3-L5-gf2-short-SHA512-PAR` | ECDSA-P384-SHA384 + SDitH3-L5-gf2-short | liboqs |

### Nested composites

ML-DSA with ECDSA P-384, or a round 3 additional signature with ML-DSA, with ECDSA P-384, or with
both. Each component also signs the signatures of the components before it, so no component
signature can be replaced on its own.

- **Specification:** none: defined by pqhybrid (version 1), the strong-nesting combiner of RFC
  9955's hybrid signature spectrums.
- **Details:** [composite_nested_rfc9955.md](docs/constructions/sig/composite_nested_rfc9955.md).
- **Configurations:** context string: up to 255 bytes.

| Algorithm | Components, in wire order | PQ backend |
|---|---|---|
| `ECDSA-P384-MLDSA65-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-65 | OpenSSL, liboqs |
| `ECDSA-P384-MLDSA87-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-87 | OpenSSL, liboqs |
| `MLDSA65-MAYO-3-SHA512-NEST` | ML-DSA-65 + MAYO-3 | liboqs |
| `MLDSA65-SNOVA_III_K-SHA512-NEST` | ML-DSA-65 + SNOVA_III_K | liboqs |
| `MLDSA65-OV-III-pkc-skc-SHA512-NEST` | ML-DSA-65 + OV-III-pkc-skc | liboqs |
| `MLDSA65-QRUOV-3q31L10-shake-SHA512-NEST` | ML-DSA-65 + QRUOV-3q31L10-shake | liboqs |
| `MLDSA65-SQIsign-p500-27-SHA512-NEST` | ML-DSA-65 + SQIsign-p500-27 | liboqs |
| `MLDSA65-FAEST-EM-192S-SHA512-NEST` | ML-DSA-65 + FAEST-EM-192S | liboqs |
| `MLDSA65-mqom3_cat3_gf2_shorter_ct-SHA512-NEST` | ML-DSA-65 + mqom3_cat3_gf2_shorter_ct | liboqs |
| `MLDSA65-SDitH3-L3-gf2-short-SHA512-NEST` | ML-DSA-65 + SDitH3-L3-gf2-short | liboqs |
| `MLDSA87-MAYO-5-SHA512-NEST` | ML-DSA-87 + MAYO-5 | liboqs |
| `MLDSA87-SNOVA_V_K-SHA512-NEST` | ML-DSA-87 + SNOVA_V_K | liboqs |
| `MLDSA87-OV-V-pkc-skc-SHA512-NEST` | ML-DSA-87 + OV-V-pkc-skc | liboqs |
| `MLDSA87-QRUOV-5q31L10-shake-SHA512-NEST` | ML-DSA-87 + QRUOV-5q31L10-shake | liboqs |
| `MLDSA87-SQIsign-p664-17-SHA512-NEST` | ML-DSA-87 + SQIsign-p664-17 | liboqs |
| `MLDSA87-FAEST-EM-256S-SHA512-NEST` | ML-DSA-87 + FAEST-EM-256S | liboqs |
| `MLDSA87-mqom3_cat5_gf2_shorter_ct-SHA512-NEST` | ML-DSA-87 + mqom3_cat5_gf2_shorter_ct | liboqs |
| `MLDSA87-SDitH3-L5-gf2-short-SHA512-NEST` | ML-DSA-87 + SDitH3-L5-gf2-short | liboqs |
| `ECDSA-P384-MLDSA65-MAYO-3-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-65 + MAYO-3 | liboqs |
| `ECDSA-P384-MLDSA65-SNOVA_III_K-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-65 + SNOVA_III_K | liboqs |
| `ECDSA-P384-MLDSA65-OV-III-pkc-skc-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-65 + OV-III-pkc-skc | liboqs |
| `ECDSA-P384-MLDSA65-QRUOV-3q31L10-shake-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-65 + QRUOV-3q31L10-shake | liboqs |
| `ECDSA-P384-MLDSA65-SQIsign-p500-27-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-65 + SQIsign-p500-27 | liboqs |
| `ECDSA-P384-MLDSA65-FAEST-EM-192S-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-65 + FAEST-EM-192S | liboqs |
| `ECDSA-P384-MLDSA65-mqom3_cat3_gf2_shorter_ct-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-65 + mqom3_cat3_gf2_shorter_ct | liboqs |
| `ECDSA-P384-MLDSA65-SDitH3-L3-gf2-short-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-65 + SDitH3-L3-gf2-short | liboqs |
| `ECDSA-P384-MLDSA87-MAYO-5-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-87 + MAYO-5 | liboqs |
| `ECDSA-P384-MLDSA87-SNOVA_V_K-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-87 + SNOVA_V_K | liboqs |
| `ECDSA-P384-MLDSA87-OV-V-pkc-skc-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-87 + OV-V-pkc-skc | liboqs |
| `ECDSA-P384-MLDSA87-QRUOV-5q31L10-shake-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-87 + QRUOV-5q31L10-shake | liboqs |
| `ECDSA-P384-MLDSA87-SQIsign-p664-17-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-87 + SQIsign-p664-17 | liboqs |
| `ECDSA-P384-MLDSA87-FAEST-EM-256S-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-87 + FAEST-EM-256S | liboqs |
| `ECDSA-P384-MLDSA87-mqom3_cat5_gf2_shorter_ct-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-87 + mqom3_cat5_gf2_shorter_ct | liboqs |
| `ECDSA-P384-MLDSA87-SDitH3-L5-gf2-short-SHA512-NEST` | ECDSA-P384-SHA384 + ML-DSA-87 + SDitH3-L5-gf2-short | liboqs |
| `ECDSA-P384-MAYO-3-SHA512-NEST` | ECDSA-P384-SHA384 + MAYO-3 | liboqs |
| `ECDSA-P384-SNOVA_III_K-SHA512-NEST` | ECDSA-P384-SHA384 + SNOVA_III_K | liboqs |
| `ECDSA-P384-OV-III-pkc-skc-SHA512-NEST` | ECDSA-P384-SHA384 + OV-III-pkc-skc | liboqs |
| `ECDSA-P384-QRUOV-3q31L10-shake-SHA512-NEST` | ECDSA-P384-SHA384 + QRUOV-3q31L10-shake | liboqs |
| `ECDSA-P384-SQIsign-p500-27-SHA512-NEST` | ECDSA-P384-SHA384 + SQIsign-p500-27 | liboqs |
| `ECDSA-P384-FAEST-EM-192S-SHA512-NEST` | ECDSA-P384-SHA384 + FAEST-EM-192S | liboqs |
| `ECDSA-P384-mqom3_cat3_gf2_shorter_ct-SHA512-NEST` | ECDSA-P384-SHA384 + mqom3_cat3_gf2_shorter_ct | liboqs |
| `ECDSA-P384-SDitH3-L3-gf2-short-SHA512-NEST` | ECDSA-P384-SHA384 + SDitH3-L3-gf2-short | liboqs |
| `ECDSA-P384-MAYO-5-SHA512-NEST` | ECDSA-P384-SHA384 + MAYO-5 | liboqs |
| `ECDSA-P384-SNOVA_V_K-SHA512-NEST` | ECDSA-P384-SHA384 + SNOVA_V_K | liboqs |
| `ECDSA-P384-OV-V-pkc-skc-SHA512-NEST` | ECDSA-P384-SHA384 + OV-V-pkc-skc | liboqs |
| `ECDSA-P384-QRUOV-5q31L10-shake-SHA512-NEST` | ECDSA-P384-SHA384 + QRUOV-5q31L10-shake | liboqs |
| `ECDSA-P384-SQIsign-p664-17-SHA512-NEST` | ECDSA-P384-SHA384 + SQIsign-p664-17 | liboqs |
| `ECDSA-P384-FAEST-EM-256S-SHA512-NEST` | ECDSA-P384-SHA384 + FAEST-EM-256S | liboqs |
| `ECDSA-P384-mqom3_cat5_gf2_shorter_ct-SHA512-NEST` | ECDSA-P384-SHA384 + mqom3_cat5_gf2_shorter_ct | liboqs |
| `ECDSA-P384-SDitH3-L5-gf2-short-SHA512-NEST` | ECDSA-P384-SHA384 + SDitH3-L5-gf2-short | liboqs |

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
