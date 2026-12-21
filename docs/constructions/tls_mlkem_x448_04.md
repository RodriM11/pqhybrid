<!-- SPDX-License-Identifier: Apache-2.0 -->

# ML-KEM/X448 hybrid key agreement for TLS 1.3 (`tls_mlkem_x448_04`)

## Specification

[draft-preussmattsson-tls-mlkem1024-x448-04](https://datatracker.ietf.org/doc/draft-preussmattsson-tls-mlkem1024-x448/04/),
*Post-Quantum Hybrid ML-KEM-1024/X448 Key Agreement for TLS 1.3*, individual Internet-Draft,
December 2026. It applies the hybrid design of RFC 9954.

## Overview

The TLS 1.3 supported groups MLKEM1024X448 (code point 4591) and MLKEM768X448 (code point to be
assigned): ML-KEM with X448, side by side in the key shares. The public key is the client's
`key_exchange` value, the ciphertext the server's, and the shared secret the TLS 1.3 input.

## Slots

| Slot | Type | Role | Family | Required flags | Presence |
|---|---|---|---|---|---|
| `pq` | KEM | PQ | MLKEM | — | required |
| `classical` | KEM | classical | XDH (X448) | — | required |

## Encodings

Wire order: ML-KEM first, then X448, for every value.

| Value | Layout (MLKEM1024X448 / MLKEM768X448) | Defined by |
|---|---|---|
| Public key (client share) | ML-KEM ek (1568 / 1184) ‖ X448 public key (56) | spec |
| Ciphertext (server share) | ML-KEM ct (1568 / 1088) ‖ X448 ephemeral key (56) | spec |
| Shared secret | ML-KEM ss (32) ‖ X448 ss (56) | spec |
| Secret key | ML-KEM dk (3168 / 2400) ‖ X448 private key (56) | **pqhybrid-defined** |

The components are encoded as FIPS 203 for ML-KEM (expanded decapsulation key) and RFC 7748 for
X448. All lengths are fixed.

## Combiner

None. The shared secret is the concatenation above, for the TLS 1.3 key schedule;
`raw_shared_secret` is 1. Outside TLS, use `PQH_KEM_new_with_combiner()` (docs/DESIGN.md,
section 6.4).

## Per-algorithm parameters

None.

## Defining new algorithms

Not allowed.

## Input validation

- **Encapsulation.** The ML-KEM encapsulation key check (FIPS 203, section 7.2) runs, and an X448
  key giving an all-zero secret is rejected. Each failure returns `PQH_ERROR`; the draft has the
  server send `illegal_parameter`.
- **Decapsulation.** An all-zero X448 secret is rejected (`PQH_ERROR`); ML-KEM rejects
  implicitly. Lengths are those of the algorithm object.

## Encoding capacities

The public key and ciphertext are the TLS `key_exchange` values; the secret key is
pqhybrid-defined and meant for ephemeral use.

## Security notes

As for RFC 10024: the raw concatenation must go through a key schedule or KDF that also binds
the ciphertexts.

## Deviations and limitations

None. MLKEM768X448 has no code point yet.

## Testing

The draft publishes no test vectors. `tests/hybrid/test_kem_algs.c` checks sizes and wire order
against the draft's tables, per-component tampering, and rejection of an invalid ML-KEM key.
Components are tested with ACVP (ML-KEM), and with RFC 7748 and Wycheproof (X448).

## Algorithms

<!-- BEGIN GENERATED ALGORITHMS -->
Algorithms of this construction shipped by pqhybrid 0.1.0 (sizes in bytes):

| Algorithm | Standard | Public key | Secret key | Ciphertext | Shared secret | Raw secret |
|---|---|---|---|---|---|---|
| MLKEM1024X448 | yes | 1624 | 3224 | 1624 | 88 | yes |
| MLKEM768X448 | yes | 1240 | 2456 | 1144 | 88 | yes |
<!-- END GENERATED ALGORITHMS -->
