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

Wire order: as in the group name, HQC, then ML-KEM, then X25519/X448, for every value. Each
value is the components' values concatenated:

| Value | Layout | Defined by |
|---|---|---|
| Public key (client share) | HQC ek ‖ [ML-KEM ek] ‖ [X25519/X448 public key] | spec |
| Ciphertext (server share) | HQC ct ‖ [ML-KEM ct] ‖ [X25519/X448 ephemeral key] | spec |
| Shared secret | HQC ss (32) ‖ [ML-KEM ss (32)] ‖ [X25519 ss (32) / X448 ss (56)] | spec |
| Secret key | HQC dk ‖ [ML-KEM dk, expanded] ‖ [X25519/X448 private key] | **pqhybrid-defined** |

The component sizes are:
- HQC-3: ek 4514, ct 8978, dk 32 bytes.
- HQC-5: ek 7237, ct 14421, dk 32 bytes.

The HQC encodings are those of liboqs 0.17.0, the HQC component's only backend. The ML-KEM and
X25519/X448 encodings are as in [rfc10024](rfc10024.md) and
[tls_mlkem_x448_04](tls_mlkem_x448_04.md).

## Combiner

None. The shared secret is the concatenation above, for the TLS 1.3 key schedule;
`raw_shared_secret` is 1. Outside TLS, use `PQH_KEM_new_with_combiner()` (docs/DESIGN.md,
section 6.4).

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
