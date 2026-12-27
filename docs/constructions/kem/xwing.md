<!-- SPDX-License-Identifier: Apache-2.0 -->

# X-Wing (`xwing`)

## Specification

[draft-connolly-cfrg-xwing-kem-11](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/),
*X-Wing: general-purpose hybrid post-quantum KEM*, individual Internet-Draft (CFRG, Independent
Submission stream), September 2026.

## Overview

A general-purpose PQ/T hybrid KEM of ML-KEM-768 and X25519, with a 32-byte secret key and a
32-byte shared secret, usable directly, e.g. in HPKE.

## Slots

| Slot | Type | Role | Family | Required flags | Presence |
|---|---|---|---|---|---|
| `pq` | KEM | PQ | MLKEM (ML-KEM-768) | `SEED_KEYGEN` | required |
| `classical` | KEM | classical | XDH (X25519) | `PK_FROM_SK` | required |

## Encodings

All values are defined by the spec. The public key and ciphertext are the two components' values
concatenated, ML-KEM-768 first. The secret key is a single seed and the shared secret a single
hash, so they have no component columns. Each diagram has one column per component, in wire order, and one row per value. Every part shows
its length and its byte range [first–last] within the value; the total is on the right.

<!-- BEGIN GENERATED LAYOUTS -->
```text
X-Wing
               ┌─ ML-KEM-768 ────────────┬─ X25519 ──────────────────────┐
public key     │ pk_M  1184 B  [0–1183]  │ pk_X  32 B  [1184–1215]       │ = 1216 B
ciphertext     │ ct_M  1088 B  [0–1087]  │ ct_X  32 B  [1088–1119]       │ = 1120 B
shared secret  │ ss (SHA3-256 combiner)  32 B  [0–31]                    │ = 32 B
secret key     │ seed (expanded into both component keys)  32 B  [0–31]  │ = 32 B
               └─────────────────────────┴───────────────────────────────┘
```
<!-- END GENERATED LAYOUTS -->

The components are encoded as FIPS 203 for ML-KEM-768 and RFC 7748 for X25519. The Combiner
section shows how the seed becomes both component keys and how the shared secret is derived.

## Combiner

The secret key is expanded into both component keys (expandDecapsulationKey):

```text
seed (32 B) ─► SHAKE256(seed, 96) ─┬─ [0–63]   d ‖ z ─► ML-KEM-768.KeyGen_internal(d, z) ─► pk_M, dk_M
                                   └─ [64–95]  sk_X  ─► X25519(sk_X, 9)                  ─► pk_X
```

Each component runs on its own column, and the results are combined with SHA3-256:

```text
encapsulation:  (ss_M, ct_M) = ML-KEM-768.Encaps(pk_M)
                ct_X = X25519(e, 9),  ss_X = X25519(e, pk_X)       e: ephemeral private key
decapsulation:  ss_M = ML-KEM-768.Decaps(dk_M, ct_M)
                ss_X = X25519(sk_X, ct_X),  pk_X recomputed from the seed

ss_M        ML-KEM-768 shared secret            32 B ─┐
ss_X        X25519 shared secret                32 B ─┤
ct_X        X25519 column of the ciphertext     32 B ─┼─► SHA3-256 ─► ss (32 B)
pk_X        X25519 column of the public key     32 B ─┤
XWingLabel  5c2e2f2f5e5c ("\./" "/^\")           6 B ─┘
```

Only the X25519 column's ciphertext and public key are hashed. The spec does not mix in ct_M: for
ML-KEM-768 its security analysis shows this is unnecessary.

## Per-algorithm parameters

None: X-Wing is a single algorithm.

## Defining new algorithms

Not allowed.

## Input validation

- **Encapsulation.** The ML-KEM encapsulation key check (FIPS 203, section 7.2) runs, as the
  spec requires (`PQH_ERROR` on failure). An X25519 public key giving an all-zero secret is also
  rejected, see Deviations.
- **Decapsulation.** ML-KEM rejects implicitly. An X25519 ciphertext giving an all-zero secret is
  rejected (`PQH_ERROR`), see Deviations. Lengths are those of the algorithm object.

## Encoding capacities

The public key and the seed are the values the draft maps to X.509 structures (section 5.8,
SubjectPublicKeyInfo and the private key). DER/PEM wrapping is not provided.

## Security notes

The combiner binds the X25519 ciphertext and public key; the ML-KEM ciphertext is not hashed in,
which the draft's security analysis covers (sections 1.5 and 6). Every decapsulation re-expands the
seed, which costs one ML-KEM key generation and one X25519 scalar multiplication.

## Deviations and limitations

- **All-zero X25519 output (deliberate).** The spec computes ss_X = X25519(sk_X, ct_X) (and,
  at encapsulation, X25519(sk_E, pk_X)) without checking the result, and combines it even when
  it is all zero. That happens only for a small-order `ct_X` or `pk_X`. pqhybrid returns
  `PQH_ERROR` instead (DESIGN.md, section 7.2; RFC 7748, section 6.1).
  - Interoperability: unaffected for honestly generated keys and ciphertexts, which never
    produce an all-zero output. All the spec's test vectors pass.
  - Difference: for a small-order `ct_X`, a spec-following implementation returns a shared
    secret derived with ss_X = 0 and pqhybrid returns an error. For a small-order `pk_X`,
    encapsulation fails instead of succeeding.
  - Security: the check depends only on the public `ct_X` or `pk_X`, so the error reveals
    nothing about sk_X or the ML-KEM key. ML-KEM's implicit rejection does not change. The spec
    does not rely on the check, since the combiner also hashes ss_M; pqhybrid keeps it so that
    its X25519 component behaves the same in every construction.
- There is no derandomised encapsulation (eseed), so the vectors' ciphertexts cannot be
  reproduced, only decapsulated.

## Testing

The draft's test vectors (appendix C, `spec/test-vectors.json` of the draft's repository) are
imported by `scripts/vectors/hybrid_kem.py`. `tests/hybrid/test_kem_vectors.c` runs them:
decapsulating each vector's ciphertext with its seed must give the vector's shared secret, and a
fresh encapsulation to the vector's public key must decapsulate with the seed. Sizes, tampering
and the ML-KEM key check are covered by `tests/hybrid/test_kem_algs.c`.

Every algorithm also has regression known answers (`tests/hybrid/test_regression_kats.c`,
docs/DESIGN.md, section 15.2): its outputs from the deterministic test mode, committed in
`tests/kat_regression/kem/xwing.rsp`. The test checks that the committed ciphertext decapsulates to the committed shared secret,
and that the committed seed gives the same outputs again.

## Algorithms

<!-- BEGIN GENERATED ALGORITHMS -->
Algorithms of this construction shipped by pqhybrid 0.1.0 (sizes in bytes):

| Algorithm | Standard | Public key | Secret key | Ciphertext | Shared secret | Raw secret |
|---|---|---|---|---|---|---|
| X-Wing | yes | 1216 | 32 | 1120 | 32 | no |
<!-- END GENERATED ALGORITHMS -->
