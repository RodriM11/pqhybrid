<!-- SPDX-License-Identifier: Apache-2.0 -->

# Composite ML-KEM (`lamps_composite_kem`)

## Specification

[draft-ietf-lamps-pq-composite-kem-24](https://datatracker.ietf.org/doc/draft-ietf-lamps-pq-composite-kem/24/),
*Composite ML-KEM for use in X.509 Public Key Infrastructure*, IETF LAMPS working-group draft,
December 2026, in the RFC Editor queue.

## Overview

ML-KEM combined with a traditional KEM (ECDH, X25519, X448 or RSA-OAEP) for X.509 and CMS. The
result is a single KEM with a 32-byte shared secret, a drop-in replacement for ML-KEM.

## Slots

| Slot | Type | Role | Family | Required flags | Presence |
|---|---|---|---|---|---|
| `pq` | KEM | PQ | MLKEM | `SEED_KEYGEN` | required |
| `classical` | KEM | classical | any | `PK_FROM_SK` | required |

The classical slot needs the public key of a private key, so that decapsulation can recompute
the traditional public key (see Combiner). X25519, X448 and ECDH P-256/P-384 provide it.

## Encodings

All values are defined by the spec (section 4). Wire order: ML-KEM first.

| Value | Layout |
|---|---|
| Public key | ML-KEM ek (1184 / 1568) ‖ tradPK |
| Secret key | mlkemSeed d ‖ z (64) ‖ tradSK |
| Ciphertext | ML-KEM ct (1088 / 1568) ‖ tradCT |
| Shared secret | 32 bytes, see Combiner |

The traditional values are encoded as follows:

| Component | tradPK and tradCT | tradSK |
|---|---|---|
| X25519 | 32 bytes, RFC 7748 | 32 bytes, raw |
| X448 | 56 bytes, RFC 7748 | 56 bytes, raw |
| ECDH P-256 | 65 bytes, uncompressed point | 51 bytes: ECPrivateKey (RFC 5915, DER) with version 1, the 32-byte scalar, `parameters` = prime256v1 and no `publicKey` |
| ECDH P-384 | 97 bytes, uncompressed point | 64 bytes: the same, with the 48-byte scalar and secp384r1 |

The ECPrivateKey framing is fixed for a given curve, so every length is fixed.

## Combiner

ss = SHA3-256(mlkemSS ‖ tradSS ‖ tradCT ‖ tradPK ‖ Label), with the algorithm's Label (section
3.4). The private key does not carry tradPK. Decapsulation recomputes it from tradSK (for ECDH, Q = d·G;
for XDH, the X25519 or X448 function of tradSK and the base point), and expands the ML-KEM seed with
ML-KEM.KeyGen_internal.

## Per-algorithm parameters

`label` (bytes, unique across all algorithms of the construction): the KEM combiner label of
section 6. Examples are "MLKEM768-P256", "MLKEM1024-P384", "MLKEM1024-X448", and hex
`5c2e2f2f5e5c` for MLKEM768-X25519.

## Defining new algorithms

Allowed: a definition gives `name`, `components` (an ML-KEM component with seed key generation
and a classical one, in any order) and a `label` that no other algorithm uses. Defined algorithms
have `standard = 0`. The tradSK encoding of a new classical component must be added to
`lamps_composite_kem.{h,c}` first.

## Input validation

- **Encapsulation.** The ML-KEM encapsulation key check (FIPS 203, section 7.2) runs. The
  traditional public key is validated: an EC point uncompressed and on the curve; an
  X25519/X448 key not giving an all-zero secret. Each failure returns `PQH_ERROR`, as section
  3.5 requires (errors are forwarded).
- **Decapsulation.** The private key is rejected (`PQH_ERROR`) if its ECPrivateKey framing is not
  exactly the encoding above, or if the scalar is 0 or ≥ n. The traditional ciphertext is
  validated as at encapsulation. ML-KEM rejects implicitly.

## Encoding capacities

The public key, private key and ciphertext are the raw values the spec carries in
SubjectPublicKeyInfo, OneAsymmetricKey and CMS. The DER wrapping with OIDs is not provided
(docs/DESIGN.md, section 21.3).

## Security notes

The combiner binds the traditional ciphertext and public key and a per-algorithm label. The
ML-KEM ciphertext is not hashed in; the spec relies on ML-KEM's ciphertext binding. Every
decapsulation expands the ML-KEM seed and recomputes the traditional public key.

## Deviations and limitations

- Algorithms with RSA-OAEP, brainpool curves or P-521 are in the spec table but cannot be
  selected: pqhybrid has no such components yet.
- **All-zero X25519/X448 output (deliberate).** The spec does not check the result of
  X25519/X448, and would combine an all-zero tradSS. That happens only for a small-order tradCT
  (decapsulation) or tradPK (encapsulation). pqhybrid returns `PQH_ERROR` instead, as for all
  XDH uses (DESIGN.md, section 7.2; RFC 7748, section 6.1).
  - Interoperability: unaffected for honestly generated keys and ciphertexts, which never
    produce an all-zero output. All the spec's test vectors pass.
  - Difference: where a spec-following implementation returns a shared secret derived with
    tradSS = 0, pqhybrid returns an error.
  - Security: the check depends only on the public tradCT or tradPK, so the error reveals
    nothing about tradSK or the ML-KEM key, and ML-KEM's implicit rejection does not change.
  - ECDH components are not affected: an invalid point never reaches the computation, because
    point validation rejects it (see Input validation).
- There is no derandomised encapsulation, so the vectors' ciphertexts cannot be reproduced, only
  decapsulated.

## Testing

The spec's test vectors (appendix G, `src/testvectors.json` of the draft's repository) are
imported by `scripts/vectors/hybrid_kem.py`, one file per composite algorithm.
`tests/hybrid/test_kem_vectors.c` runs those whose components exist: decapsulating the vector's
ciphertext with its private key must give the vector's shared secret, and a fresh encapsulation
to its public key must decapsulate. `tests/hybrid/test_kem_algs.c` checks sizes, tampering, the
ML-KEM key check and the rejection of a malformed ECPrivateKey.

## Algorithms

<!-- BEGIN GENERATED ALGORITHMS -->
Algorithms of this construction shipped by pqhybrid 0.1.0 (sizes in bytes):

| Algorithm | Standard | Public key | Secret key | Ciphertext | Shared secret | Raw secret |
|---|---|---|---|---|---|---|
| MLKEM768-ECDH-P256-SHA3-256 | yes | 1249 | 115 | 1153 | 32 | no |
| MLKEM1024-ECDH-P384-SHA3-256 | yes | 1665 | 128 | 1665 | 32 | no |
| MLKEM768-X25519-SHA3-256 | yes | 1216 | 96 | 1120 | 32 | no |
| MLKEM768-ECDH-P384-SHA3-256 | yes | 1281 | 128 | 1185 | 32 | no |
| MLKEM1024-X448-SHA3-256 | yes | 1624 | 120 | 1624 | 32 | no |
<!-- END GENERATED ALGORITHMS -->
