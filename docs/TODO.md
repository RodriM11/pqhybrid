<!-- SPDX-License-Identifier: Apache-2.0 -->

# TODO

Work deferred beyond v1, from docs/DESIGN.md, section 21.3. Items move to GitHub issues as they are picked up.

1. `reference` backend in portable C, removing the need for an external library for the classical and symmetric roles:
   - classical: X25519/X448, ECDH P-256/384/521, ECDSA, Ed25519/Ed448, RSA; constant-time, from verified or audited sources (e.g. fiat-crypto field arithmetic);
   - symmetric: SHA-2/SHA-3 imported from liboqs's portable code (MIT, attributed in `NOTICE`), HMAC/HKDF/KMAC on top.
2. Bit-exact keygen/encaps/sign KATs against external vectors through the test DRBG, where randomness consumption can be matched.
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
20. Deterministic test mode (§10.3) and the regression KATs built on it (§15.2): per-variant output hashes of key generation, encapsulation and signing, and per (algorithm, key combiner). Until then, hybrid variants are checked with the specs' vectors, wire-order checks and round trips.
21. HQC-KEM encapsulation key checks (draft-preussmattsson-tls-hqckem requires those FIPS 207 specifies, if any): once FIPS 207 is published, confirm which checks it specifies, that the HQC backend performs them in its encapsulation (DESIGN.md, §7.4), and add rejection tests.
22. CFRG hybrid KEMs (draft-irtf-cfrg-hybrid-kems): the UK and CK frameworks, over a classical KEM rather than a group; the seed key format for HQC once item 17 gives HQC `SEED_KEYGEN`; and, once the CFRG or another document fixes instances and a RandomScalar for each group, those in place of pqhybrid's own (docs/constructions/kem/cfrg_hybrid_kems_12.md, Deviations).
23. RFC 9954 combinations of NTRU-HPS and FrodoKEM: use registered code-point names if any of them gets one, and add vectors if any are published; NTRU-HPS and FrodoKEM through the OpenSSL backend if it ever provides them.
24. SP 800-227 compliance notes for every hybrid KEM: which algorithms qualify through SP 800-133 concatenation (all components approved) or through an SP 800-56C KDF (at least one approved, the approved secret first), and whether each key combiner is exactly an SP 800-56C encoding (the 32-bit counter of the one-step KDF in `SHA3-256-CT`, `KMAC256-CT`'s key and data layout).
25. RFC 10073 algorithms needing components pqhybrid lacks: RSASSA-PKCS1-v1_5 and RSASSA-PSS (2048, 3072, 4096), ECDSA on brainpoolP256r1 and brainpoolP384r1, ECDSA P-521 and Ed448. Each needs its component (OpenSSL classical), its tradSK encoding in `rfc10073.{h,c}` (RSA: RSAPrivateKey, DER, variable length; brainpool and P-521: ECPrivateKey) and the slot's size macros extended; the spec's vectors are already imported and skipped until then.
26. Round 3 additional signatures: follow the round 3 tweaks (NIST lets the submitters update their specifications) as liboqs imports them, with new sizes and KATs; other parameter sets if a construction needs them; re-check SQIsign's non-canonical encoding (§7.1) in later liboqs releases.
27. GHP18's blockcipher-chain key combiner (eprint 2018/024, Section 4), W = F(π_Kₙ(… π_K₁(0) …), c₁ ‖ … ‖ cₙ), the authors' preferred instance (SHA-256 for F, AES for π): a split-key PRF with F a random oracle and π a pseudorandom permutation, or F a PRF and π an ideal cipher (Lemma 5). It needs AES in the symmetric layer, which nothing else uses yet, and secrets of the block cipher's key length (a 56-byte X448 secret is not one).
