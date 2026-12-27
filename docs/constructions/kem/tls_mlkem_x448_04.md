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

Every value is the two components' values concatenated, with no framing. Wire order: ML-KEM
first, then X448, in every value. The public key and ciphertext are the client's and server's TLS
`key_exchange` values and the shared secret is the TLS input, as the draft defines; the secret
key (*) is **pqhybrid-defined**. Each diagram has one column per component, in wire order, and one row per value. Every part shows
its length and its byte range [first–last] within the value; the total is on the right.

<!-- BEGIN GENERATED LAYOUTS -->
```text
MLKEM1024X448
               ┌─ ML-KEM-1024 ─────────┬─ X448 ───────────────────────────┐
public key     │ ek  1568 B  [0–1567]  │ pk  56 B  [1568–1623]            │ = 1624 B
ciphertext     │ ct  1568 B  [0–1567]  │ ephemeral pk  56 B  [1568–1623]  │ = 1624 B
shared secret  │ ss  32 B  [0–31]      │ ss  56 B  [32–87]                │ = 88 B
secret key *   │ dk  3168 B  [0–3167]  │ sk  56 B  [3168–3223]            │ = 3224 B
               └───────────────────────┴──────────────────────────────────┘

MLKEM768X448
               ┌─ ML-KEM-768 ──────────┬─ X448 ───────────────────────────┐
public key     │ ek  1184 B  [0–1183]  │ pk  56 B  [1184–1239]            │ = 1240 B
ciphertext     │ ct  1088 B  [0–1087]  │ ephemeral pk  56 B  [1088–1143]  │ = 1144 B
shared secret  │ ss  32 B  [0–31]      │ ss  56 B  [32–87]                │ = 88 B
secret key *   │ dk  2400 B  [0–2399]  │ sk  56 B  [2400–2455]            │ = 2456 B
               └───────────────────────┴──────────────────────────────────┘
* pqhybrid-defined
```
<!-- END GENERATED LAYOUTS -->

The components are not mixed: encapsulation runs each component on its column of the public key
and writes its ciphertext and shared secret into the same column, and decapsulation does the same
with the secret key and the ciphertext. The TLS 1.3 key schedule combines the secrets.

The components are encoded as FIPS 203 for ML-KEM (dk in expanded form) and RFC 7748 for X448
(the ephemeral pk is the server's ephemeral public key). All lengths are fixed.

## Combiner

None. The shared secret is the concatenation above, for the TLS 1.3 key schedule;
`raw_shared_secret` is 1. Outside TLS, use `PQH_KEM_new_with_combiner()` with one of the key
combiners of [key_combiners](key_combiners.md).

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

Every algorithm also has regression known answers (`tests/hybrid/test_regression_kats.c`,
docs/DESIGN.md, section 15.2): its outputs from the deterministic test mode, committed in
`tests/kat_regression/kem/tls_mlkem_x448_04.rsp`. The test checks that the committed ciphertext decapsulates to the committed shared secret,
and that the committed seed gives the same outputs again.

## Algorithms

<!-- BEGIN GENERATED ALGORITHMS -->
Algorithms of this construction shipped by pqhybrid 0.1.0 (sizes in bytes):

| Algorithm | Standard | Public key | Secret key | Ciphertext | Shared secret | Raw secret |
|---|---|---|---|---|---|---|
| MLKEM1024X448 | yes | 1624 | 3224 | 1624 | 88 | yes |
| MLKEM768X448 | yes | 1240 | 2456 | 1144 | 88 | yes |
<!-- END GENERATED ALGORITHMS -->
