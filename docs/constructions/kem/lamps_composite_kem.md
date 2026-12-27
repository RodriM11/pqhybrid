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

All values are defined by the spec (section 4). The public key, ciphertext and secret key are the
two components' values concatenated, ML-KEM first; the shared secret is a single hash. Each diagram has one column per component, in wire order, and one row per value. Every part shows
its length and its byte range [first–last] within the value; the total is on the right.

<!-- BEGIN GENERATED LAYOUTS -->
```text
MLKEM768-ECDH-P256-SHA3-256
               ┌─ ML-KEM-768 ────────────────────┬─ ECDH-P256 ────────────────────────────┐
public key     │ mlkemPK  1184 B  [0–1183]       │ tradPK  65 B  [1184–1248]              │ = 1249 B
ciphertext     │ mlkemCT  1088 B  [0–1087]       │ tradCT  65 B  [1088–1152]              │ = 1153 B
shared secret  │ ss (SHA3-256 combiner)  32 B  [0–31]                                     │ = 32 B
secret key     │ mlkemSeed d || z  64 B  [0–63]  │ tradSK (ECPrivateKey)  51 B  [64–114]  │ = 115 B
               └─────────────────────────────────┴────────────────────────────────────────┘

MLKEM1024-ECDH-P384-SHA3-256
               ┌─ ML-KEM-1024 ───────────────────┬─ ECDH-P384 ────────────────────────────┐
public key     │ mlkemPK  1568 B  [0–1567]       │ tradPK  97 B  [1568–1664]              │ = 1665 B
ciphertext     │ mlkemCT  1568 B  [0–1567]       │ tradCT  97 B  [1568–1664]              │ = 1665 B
shared secret  │ ss (SHA3-256 combiner)  32 B  [0–31]                                     │ = 32 B
secret key     │ mlkemSeed d || z  64 B  [0–63]  │ tradSK (ECPrivateKey)  64 B  [64–127]  │ = 128 B
               └─────────────────────────────────┴────────────────────────────────────────┘

MLKEM768-X25519-SHA3-256
               ┌─ ML-KEM-768 ────────────────────┬─ X25519 ───────────────────┐
public key     │ mlkemPK  1184 B  [0–1183]       │ tradPK  32 B  [1184–1215]  │ = 1216 B
ciphertext     │ mlkemCT  1088 B  [0–1087]       │ tradCT  32 B  [1088–1119]  │ = 1120 B
shared secret  │ ss (SHA3-256 combiner)  32 B  [0–31]                         │ = 32 B
secret key     │ mlkemSeed d || z  64 B  [0–63]  │ tradSK  32 B  [64–95]      │ = 96 B
               └─────────────────────────────────┴────────────────────────────┘

MLKEM768-ECDH-P384-SHA3-256
               ┌─ ML-KEM-768 ────────────────────┬─ ECDH-P384 ────────────────────────────┐
public key     │ mlkemPK  1184 B  [0–1183]       │ tradPK  97 B  [1184–1280]              │ = 1281 B
ciphertext     │ mlkemCT  1088 B  [0–1087]       │ tradCT  97 B  [1088–1184]              │ = 1185 B
shared secret  │ ss (SHA3-256 combiner)  32 B  [0–31]                                     │ = 32 B
secret key     │ mlkemSeed d || z  64 B  [0–63]  │ tradSK (ECPrivateKey)  64 B  [64–127]  │ = 128 B
               └─────────────────────────────────┴────────────────────────────────────────┘

MLKEM1024-X448-SHA3-256
               ┌─ ML-KEM-1024 ───────────────────┬─ X448 ─────────────────────┐
public key     │ mlkemPK  1568 B  [0–1567]       │ tradPK  56 B  [1568–1623]  │ = 1624 B
ciphertext     │ mlkemCT  1568 B  [0–1567]       │ tradCT  56 B  [1568–1623]  │ = 1624 B
shared secret  │ ss (SHA3-256 combiner)  32 B  [0–31]                         │ = 32 B
secret key     │ mlkemSeed d || z  64 B  [0–63]  │ tradSK  56 B  [64–119]     │ = 120 B
               └─────────────────────────────────┴────────────────────────────┘
```
<!-- END GENERATED LAYOUTS -->

The traditional values are encoded as follows:

| Component | tradPK and tradCT | tradSK |
|---|---|---|
| X25519 | 32 bytes, RFC 7748 | 32 bytes, raw |
| X448 | 56 bytes, RFC 7748 | 56 bytes, raw |
| ECDH P-256 | 65 bytes, uncompressed point | 51 bytes, ECPrivateKey (RFC 5915, DER) |
| ECDH P-384 | 97 bytes, uncompressed point | 64 bytes, ECPrivateKey (RFC 5915, DER) |

For ECDH, tradSK is an ECPrivateKey with version 1, the scalar d as a fixed-length OCTET STRING,
the curve's OID as `parameters` and no `publicKey`. Everything around d is fixed for a curve:

```text
tradSK, ECDH P-256 (51 B)
┌─ prefix ─────────────────────┬─ d ────────────┬─ suffix: [0] prime256v1 ───────────────┐
│ 30 31 02 01 01 04 20         │ 32 B  [7–38]   │ a0 0a 06 08 2a 86 48 ce 3d 03 01 07    │
│ 7 B  [0–6]                   │                │ 12 B  [39–50]                          │
└──────────────────────────────┴────────────────┴────────────────────────────────────────┘
tradSK, ECDH P-384 (64 B)
┌─ prefix ─────────────────────┬─ d ────────────┬─ suffix: [0] secp384r1 ────────────────┐
│ 30 3e 02 01 01 04 30         │ 48 B  [7–54]   │ a0 07 06 05 2b 81 04 00 22             │
│ 7 B  [0–6]                   │                │ 9 B  [55–63]                           │
└──────────────────────────────┴────────────────┴────────────────────────────────────────┘
```

The prefix is SEQUENCE, INTEGER 1 and the OCTET STRING header; the suffix is the `[0]` field
holding the curve's OID. Every length is fixed.

## Combiner

The secret key does not carry tradPK, which the combiner needs, nor the expanded ML-KEM key. Both
are recomputed from the secret key's columns at decapsulation:

```text
mlkemSeed d ‖ z (64 B) ─► ML-KEM.KeyGen_internal(d, z) ─► mlkemDK (expanded)
tradSK ─► [ECDH: check and remove the ECPrivateKey framing] ─► private key ─► public key ─► tradPK
                                                    (ECDH: Q = d·G; X25519/X448: X(sk, base point))
```

Each component runs on its own column, and the results are combined with SHA3-256 (section 3.4):

```text
encapsulation:  (mlkemSS, mlkemCT) = ML-KEM.Encaps(mlkemPK)
                (tradSS, tradCT) = the traditional KEM's encapsulation to tradPK
decapsulation:  mlkemSS = ML-KEM.Decaps(mlkemDK, mlkemCT)
                tradSS = the traditional KEM's decapsulation of tradCT

mlkemSS  ML-KEM shared secret                   32 B ─┐
tradSS   traditional shared secret                   ─┤
tradCT   traditional column of the ciphertext        ─┼─► SHA3-256 ─► ss (32 B)
tradPK   traditional column of the public key        ─┤
Label    the algorithm's label (see below)           ─┘
```

Only the traditional column's ciphertext and public key are hashed. Following X-Wing's analysis,
the spec omits mlkemCT and mlkemPK, relying on ML-KEM's Fujisaki-Okamoto transform; its security
considerations note that this protects against algorithmic attacks on ML-KEM but not against
implementation errors in its ciphertext check.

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
- The draft's vectors give no randomness, so their keys and ciphertexts cannot be reproduced,
  only decapsulated; pqhybrid's own known answers cover key generation and encapsulation.

## Testing

The spec's test vectors (appendix G, `src/testvectors.json` of the draft's repository) are
imported by `scripts/vectors/hybrid_kem.py`, one file per composite algorithm.
`tests/hybrid/test_kem_vectors.c` runs those whose components exist: decapsulating the vector's
ciphertext with its private key must give the vector's shared secret, a fresh encapsulation
to its public key must decapsulate, and the private key must give the public key (the ML-KEM key
pair of mlkemSeed, the traditional public key of tradSK). The vectors give no randomness, so
these checks stand in for replaying key generation and encapsulation. `tests/hybrid/test_kem_algs.c` checks sizes, tampering, the
ML-KEM key check and the rejection of a malformed ECPrivateKey.

Every algorithm also has a known answer built by pqhybrid
(`tests/vectors/kem/lamps_composite_kem/<name>-pqhybrid.rsp`, docs/DESIGN.md, section 15.2): the randomness
of each operation and its outputs. `tests/hybrid/test_kem_vectors.c` replays key generation and encapsulation
on that randomness in the deterministic test mode, compares every output, then
decapsulates.
The specification's published vectors, which give no randomness, are checked by
decapsulation in the same runner.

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
