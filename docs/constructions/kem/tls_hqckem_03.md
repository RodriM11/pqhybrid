<!-- SPDX-License-Identifier: Apache-2.0 -->

# HQC-KEM key agreement for TLS 1.3 (`tls_hqckem_03`)

## Specification

[draft-preussmattsson-tls-hqckem-03](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-hqckem/03/),
*HQC-KEM Key Agreement for TLS 1.3*, individual Internet-Draft, October 2026. It follows the
hybrid design of RFC 9954. **Experimental**: the draft is based on the HQC specification of
12 October 2026, and FIPS 207 is not published yet. Parameter names, sizes and the decapsulation
key format may change.

## Overview

Nine TLS 1.3 groups (code points to be assigned):
- HQC-KEM alone: HQCKEM128, HQCKEM192, HQCKEM256.
- HQC with X25519 or X448: HQCKEM192X25519, HQCKEM256X448.
- HQC with ML-KEM: HQCKEM192MLKEM768, HQCKEM256MLKEM1024.
- HQC with ML-KEM and X25519 or X448: HQCKEM192MLKEM768X25519, HQCKEM256MLKEM1024X448.

The construction implements all nine. pqhybrid ships the six hybrids; the standalone groups are
in the spec table and can be selected in `algorithms.yml`.

## Slots

| Slot | Type | Role | Family | Required flags | Presence |
|---|---|---|---|---|---|
| `hqc` | KEM | PQ | HQC | — | required |
| `mlkem` | KEM | PQ | MLKEM | — | optional |
| `classical` | KEM | classical | XDH | — | optional |

## Encodings

Every value is the components' values concatenated, with no framing. Wire order: as in the group
name, HQC, then ML-KEM, then X25519/X448, in every value; an empty optional slot has no column.
The public key and ciphertext are the client's and server's TLS `key_exchange` values and the
shared secret is the TLS input, as the draft defines; the secret key (*) is
**pqhybrid-defined**. Each diagram has one column per component, in wire order, and one row per value. Every part shows
its length and its byte range [first–last] within the value; the total is on the right. The shipped algorithms:

<!-- BEGIN GENERATED LAYOUTS -->
```text
HQCKEM192X25519
               ┌─ HQC-3 ───────────────┬─ X25519 ─────────────────────────┐
public key     │ ek  4514 B  [0–4513]  │ pk  32 B  [4514–4545]            │ = 4546 B
ciphertext     │ ct  8978 B  [0–8977]  │ ephemeral pk  32 B  [8978–9009]  │ = 9010 B
shared secret  │ ss  32 B  [0–31]      │ ss  32 B  [32–63]                │ = 64 B
secret key *   │ dk  32 B  [0–31]      │ sk  32 B  [32–63]                │ = 64 B
               └───────────────────────┴──────────────────────────────────┘

HQCKEM256X448
               ┌─ HQC-5 ─────────────────┬─ X448 ─────────────────────────────┐
public key     │ ek  7237 B  [0–7236]    │ pk  56 B  [7237–7292]              │ = 7293 B
ciphertext     │ ct  14421 B  [0–14420]  │ ephemeral pk  56 B  [14421–14476]  │ = 14477 B
shared secret  │ ss  32 B  [0–31]        │ ss  56 B  [32–87]                  │ = 88 B
secret key *   │ dk  32 B  [0–31]        │ sk  56 B  [32–87]                  │ = 88 B
               └─────────────────────────┴────────────────────────────────────┘

HQCKEM192MLKEM768
               ┌─ HQC-3 ───────────────┬─ ML-KEM-768 ──────────────┐
public key     │ ek  4514 B  [0–4513]  │ ek  1184 B  [4514–5697]   │ = 5698 B
ciphertext     │ ct  8978 B  [0–8977]  │ ct  1088 B  [8978–10065]  │ = 10066 B
shared secret  │ ss  32 B  [0–31]      │ ss  32 B  [32–63]         │ = 64 B
secret key *   │ dk  32 B  [0–31]      │ dk  2400 B  [32–2431]     │ = 2432 B
               └───────────────────────┴───────────────────────────┘

HQCKEM256MLKEM1024
               ┌─ HQC-5 ─────────────────┬─ ML-KEM-1024 ──────────────┐
public key     │ ek  7237 B  [0–7236]    │ ek  1568 B  [7237–8804]    │ = 8805 B
ciphertext     │ ct  14421 B  [0–14420]  │ ct  1568 B  [14421–15988]  │ = 15989 B
shared secret  │ ss  32 B  [0–31]        │ ss  32 B  [32–63]          │ = 64 B
secret key *   │ dk  32 B  [0–31]        │ dk  3168 B  [32–3199]      │ = 3200 B
               └─────────────────────────┴────────────────────────────┘

HQCKEM192MLKEM768X25519
               ┌─ HQC-3 ───────────────┬─ ML-KEM-768 ──────────────┬─ X25519 ───────────────────────────┐
public key     │ ek  4514 B  [0–4513]  │ ek  1184 B  [4514–5697]   │ pk  32 B  [5698–5729]              │ = 5730 B
ciphertext     │ ct  8978 B  [0–8977]  │ ct  1088 B  [8978–10065]  │ ephemeral pk  32 B  [10066–10097]  │ = 10098 B
shared secret  │ ss  32 B  [0–31]      │ ss  32 B  [32–63]         │ ss  32 B  [64–95]                  │ = 96 B
secret key *   │ dk  32 B  [0–31]      │ dk  2400 B  [32–2431]     │ sk  32 B  [2432–2463]              │ = 2464 B
               └───────────────────────┴───────────────────────────┴────────────────────────────────────┘

HQCKEM256MLKEM1024X448
               ┌─ HQC-5 ─────────────────┬─ ML-KEM-1024 ──────────────┬─ X448 ─────────────────────────────┐
public key     │ ek  7237 B  [0–7236]    │ ek  1568 B  [7237–8804]    │ pk  56 B  [8805–8860]              │ = 8861 B
ciphertext     │ ct  14421 B  [0–14420]  │ ct  1568 B  [14421–15988]  │ ephemeral pk  56 B  [15989–16044]  │ = 16045 B
shared secret  │ ss  32 B  [0–31]        │ ss  32 B  [32–63]          │ ss  56 B  [64–119]                 │ = 120 B
secret key *   │ dk  32 B  [0–31]        │ dk  3168 B  [32–3199]      │ sk  56 B  [3200–3255]              │ = 3256 B
               └─────────────────────────┴────────────────────────────┴────────────────────────────────────┘
* pqhybrid-defined
```
<!-- END GENERATED LAYOUTS -->

The standalone groups (HQCKEM128, HQCKEM192, HQCKEM256) have the single HQC column.

The components are not mixed: encapsulation runs each component on its column of the public key
and writes its ciphertext and shared secret into the same column, and decapsulation does the same
with the secret key and the ciphertext. The TLS 1.3 key schedule combines the secrets.

The HQC encodings are those of liboqs 0.17.0, the HQC component's only backend; its decapsulation
key is the 32-byte seed form. The ML-KEM and X25519/X448 encodings are as in
[rfc10024](rfc10024.md) and [tls_mlkem_x448_04](tls_mlkem_x448_04.md). All lengths are fixed.

## Combiner

None. The shared secret is the concatenation above, for the TLS 1.3 key schedule;
`raw_shared_secret` is 1. Outside TLS, use `PQH_KEM_new_with_combiner()` with one of the key
combiners of [key_combiners](key_combiners.md).

## Per-algorithm parameters

None.

## Defining new algorithms

Not allowed.

## Input validation

- **Encapsulation.** The ML-KEM encapsulation key check (FIPS 203, section 7.2) runs on the
  ML-KEM part, and an X25519/X448 key giving an all-zero secret is rejected (`PQH_ERROR`).
- **Decapsulation.** An all-zero X25519/X448 secret is rejected (`PQH_ERROR`). HQC and ML-KEM
  reject implicitly. Lengths are those of the algorithm object.

## Encoding capacities

The public key and ciphertext are the TLS `key_exchange` values; the secret key is
pqhybrid-defined and meant for ephemeral use.

## Security notes

As for RFC 10024, the raw concatenation must go through a key schedule or KDF that also binds
the ciphertexts. HQC is experimental here, see the Specification section.

## Deviations and limitations

- HQC encapsulation key checks: the draft requires those FIPS 207 specifies, if any, and FIPS
  207 is not published yet. liboqs 0.17.0's HQC performs none. Such checks belong to the
  backend's HQC implementation, so pqhybrid adds none on top (DESIGN.md, section 7.4; TODO item
  21).
- The HQC component is available only with the liboqs PQ backend. With
  `PQH_PQ_BACKEND=openssl`, these algorithms are disabled at configure time.

## Testing

The draft publishes no test vectors. `tests/hybrid/test_kem_algs.c` checks every algorithm
against the draft's size table and wire order: each component, run on its slices, gives its
part of the shared secret. It also checks that tampering with one component changes only its
part, and that an invalid ML-KEM key is rejected. HQC has no ACVP vectors; its component tests
are round trips and tampering.

Every algorithm has a known answer generated by pqhybrid, since the draft publishes none:
`tests/vectors/kem/tls_hqckem_03/<name>.rsp` (`scripts/update_kats.py`, docs/DESIGN.md, section 15.3),
one key pair with an encapsulation. `tests/hybrid/test_kem_vectors.c` decapsulates its
ciphertext with its secret key, which must give its shared secret, and checks that a fresh
encapsulation to its public key decapsulates with its secret key to the same secret.

## Algorithms

<!-- BEGIN GENERATED ALGORITHMS -->
Algorithms of this construction shipped by pqhybrid 0.1.0 (sizes in bytes):

| Algorithm | Standard | Public key | Secret key | Ciphertext | Shared secret | Raw secret |
|---|---|---|---|---|---|---|
| HQCKEM192X25519 | yes | 4546 | 64 | 9010 | 64 | yes |
| HQCKEM256X448 | yes | 7293 | 88 | 14477 | 88 | yes |
| HQCKEM192MLKEM768 | yes | 5698 | 2432 | 10066 | 64 | yes |
| HQCKEM256MLKEM1024 | yes | 8805 | 3200 | 15989 | 64 | yes |
| HQCKEM192MLKEM768X25519 | yes | 5730 | 2464 | 10098 | 96 | yes |
| HQCKEM256MLKEM1024X448 | yes | 8861 | 3256 | 16045 | 120 | yes |
<!-- END GENERATED ALGORITHMS -->
