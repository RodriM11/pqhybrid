<!-- SPDX-License-Identifier: Apache-2.0 -->

# oqs-provider hybrid KEMs (`oqsprovider`)

## Specification

[oqs-provider](https://github.com/open-quantum-safe/oqs-provider), the Open Quantum Safe
provider for OpenSSL 3, version 0.13.0-dev at commit `9850e3e`. oqs-provider has no written
specification of its hybrid encodings; they are defined by its code, mainly
`oqsprov/oqsprov_keys.c` and `oqsprov/oqs_hyb_kem.c`, and by its algorithm list,
`oqs-template/generate.yml`. The encodings below were read from that code and checked against
keys and ciphertexts oqs-provider produces (Testing).

## Overview

oqs-provider's hybrid KEMs: an ECDH or XDH group and a PQ KEM, side by side, with the raw
concatenation of their shared secrets. The algorithms are the ones oqs-provider lists whose
components pqhybrid has, under oqs-provider's names. The public and secret keys are the ones
oqs-provider stores (`OSSL_PKEY_PARAM_PUB_KEY` and `OSSL_PKEY_PARAM_PRIV_KEY`); the ciphertext
and shared secret are those of its encapsulation and decapsulation, which are also its TLS key
shares and TLS shared secret.

## Slots

| Slot | Type | Role | Family | Required flags | Presence |
|---|---|---|---|---|---|
| `classical` | KEM | classical | XDH or ECDH | `PK_FROM_SK` | required |
| `pq` | KEM | PQ | any | — | required |

`PK_FROM_SK` lets decapsulation check the public key inside an ECDH secret key (Input
validation).

## Encodings

All values are oqs-provider's. Wire order: the classical component first, except for the
algorithms oqs-provider marks `reverse_share` (`x25519_mlkem512` and `x448_mlkem768` here),
which put the PQ component first, in every value. The public key and the secret key start with a
4-byte big-endian length field that holds the length of the **classical** part, whichever comes
first; the ciphertext and the shared secret have no length field. Each diagram has one column per
part, in wire order, and one row per value. Every part shows its length and its byte range
[first–last] within the value; the total is on the right.

<!-- BEGIN GENERATED LAYOUTS -->
```text
SecP256r1MLKEM512
               ┌─────────────────────────────────────┬─ ECDH-P256 ──────────────────────────────────────────────────┬─ ML-KEM-512 ───────────────┐
public key     │ length of classical pk  4 B  [0–3]  │ classical pk  65 B  [4–68]                                   │ PQ pk  800 B  [69–868]     │ = 869 B
ciphertext     │                                     │ classical ct (ephemeral pk)  65 B  [0–64]                    │ PQ ct  768 B  [65–832]     │ = 833 B
shared secret  │                                     │ classical ss  32 B  [0–31]                                   │ PQ ss  32 B  [32–63]       │ = 64 B
secret key     │ length of classical sk  4 B  [0–3]  │ classical sk (ECPrivateKey with public key)  121 B  [4–124]  │ PQ sk  1632 B  [125–1756]  │ = 1757 B
               └─────────────────────────────────────┴──────────────────────────────────────────────────────────────┴────────────────────────────┘

x25519_mlkem512
               ┌─────────────────────────────────────┬─ ML-KEM-512 ─────────────┬─ X25519 ──────────────────────────────────────┐
public key     │ length of classical pk  4 B  [0–3]  │ PQ pk  800 B  [4–803]    │ classical pk  32 B  [804–835]                 │ = 836 B
ciphertext     │                                     │ PQ ct  768 B  [0–767]    │ classical ct (ephemeral pk)  32 B  [768–799]  │ = 800 B
shared secret  │                                     │ PQ ss  32 B  [0–31]      │ classical ss  32 B  [32–63]                   │ = 64 B
secret key     │ length of classical sk  4 B  [0–3]  │ PQ sk  1632 B  [4–1635]  │ classical sk  32 B  [1636–1667]               │ = 1668 B
               └─────────────────────────────────────┴──────────────────────────┴───────────────────────────────────────────────┘

p384_mlkem768
               ┌─────────────────────────────────────┬─ ECDH-P384 ──────────────────────────────────────────────────┬─ ML-KEM-768 ───────────────┐
public key     │ length of classical pk  4 B  [0–3]  │ classical pk  97 B  [4–100]                                  │ PQ pk  1184 B  [101–1284]  │ = 1285 B
ciphertext     │                                     │ classical ct (ephemeral pk)  97 B  [0–96]                    │ PQ ct  1088 B  [97–1184]   │ = 1185 B
shared secret  │                                     │ classical ss  48 B  [0–47]                                   │ PQ ss  32 B  [48–79]       │ = 80 B
secret key     │ length of classical sk  4 B  [0–3]  │ classical sk (ECPrivateKey with public key)  167 B  [4–170]  │ PQ sk  2400 B  [171–2570]  │ = 2571 B
               └─────────────────────────────────────┴──────────────────────────────────────────────────────────────┴────────────────────────────┘

x448_mlkem768
               ┌─────────────────────────────────────┬─ ML-KEM-768 ─────────────┬─ X448 ──────────────────────────────────────────┐
public key     │ length of classical pk  4 B  [0–3]  │ PQ pk  1184 B  [4–1187]  │ classical pk  56 B  [1188–1243]                 │ = 1244 B
ciphertext     │                                     │ PQ ct  1088 B  [0–1087]  │ classical ct (ephemeral pk)  56 B  [1088–1143]  │ = 1144 B
shared secret  │                                     │ PQ ss  32 B  [0–31]      │ classical ss  56 B  [32–87]                     │ = 88 B
secret key     │ length of classical sk  4 B  [0–3]  │ PQ sk  2400 B  [4–2403]  │ classical sk  56 B  [2404–2459]                 │ = 2460 B
               └─────────────────────────────────────┴──────────────────────────┴─────────────────────────────────────────────────┘

p256_hqc1
               ┌─────────────────────────────────────┬─ ECDH-P256 ──────────────────────────────────────────────────┬─ HQC-1 ───────────────────┐
public key     │ length of classical pk  4 B  [0–3]  │ classical pk  65 B  [4–68]                                   │ PQ pk  2241 B  [69–2309]  │ = 2310 B
ciphertext     │                                     │ classical ct (ephemeral pk)  65 B  [0–64]                    │ PQ ct  4433 B  [65–4497]  │ = 4498 B
shared secret  │                                     │ classical ss  32 B  [0–31]                                   │ PQ ss  32 B  [32–63]      │ = 64 B
secret key     │ length of classical sk  4 B  [0–3]  │ classical sk (ECPrivateKey with public key)  121 B  [4–124]  │ PQ sk  32 B  [125–156]    │ = 157 B
               └─────────────────────────────────────┴──────────────────────────────────────────────────────────────┴───────────────────────────┘

x25519_hqc1
               ┌─────────────────────────────────────┬─ X25519 ───────────────────────────────────┬─ HQC-1 ───────────────────┐
public key     │ length of classical pk  4 B  [0–3]  │ classical pk  32 B  [4–35]                 │ PQ pk  2241 B  [36–2276]  │ = 2277 B
ciphertext     │                                     │ classical ct (ephemeral pk)  32 B  [0–31]  │ PQ ct  4433 B  [32–4464]  │ = 4465 B
shared secret  │                                     │ classical ss  32 B  [0–31]                 │ PQ ss  32 B  [32–63]      │ = 64 B
secret key     │ length of classical sk  4 B  [0–3]  │ classical sk  32 B  [4–35]                 │ PQ sk  32 B  [36–67]      │ = 68 B
               └─────────────────────────────────────┴────────────────────────────────────────────┴───────────────────────────┘

p384_hqc3
               ┌─────────────────────────────────────┬─ ECDH-P384 ──────────────────────────────────────────────────┬─ HQC-3 ────────────────────┐
public key     │ length of classical pk  4 B  [0–3]  │ classical pk  97 B  [4–100]                                  │ PQ pk  4514 B  [101–4614]  │ = 4615 B
ciphertext     │                                     │ classical ct (ephemeral pk)  97 B  [0–96]                    │ PQ ct  8978 B  [97–9074]   │ = 9075 B
shared secret  │                                     │ classical ss  48 B  [0–47]                                   │ PQ ss  32 B  [48–79]       │ = 80 B
secret key     │ length of classical sk  4 B  [0–3]  │ classical sk (ECPrivateKey with public key)  167 B  [4–170]  │ PQ sk  32 B  [171–202]     │ = 203 B
               └─────────────────────────────────────┴──────────────────────────────────────────────────────────────┴────────────────────────────┘

x448_hqc3
               ┌─────────────────────────────────────┬─ X448 ─────────────────────────────────────┬─ HQC-3 ───────────────────┐
public key     │ length of classical pk  4 B  [0–3]  │ classical pk  56 B  [4–59]                 │ PQ pk  4514 B  [60–4573]  │ = 4574 B
ciphertext     │                                     │ classical ct (ephemeral pk)  56 B  [0–55]  │ PQ ct  8978 B  [56–9033]  │ = 9034 B
shared secret  │                                     │ classical ss  56 B  [0–55]                 │ PQ ss  32 B  [56–87]      │ = 88 B
secret key     │ length of classical sk  4 B  [0–3]  │ classical sk  56 B  [4–59]                 │ PQ sk  32 B  [60–91]      │ = 92 B
               └─────────────────────────────────────┴────────────────────────────────────────────┴───────────────────────────┘

p384_frodo976aes
               ┌─────────────────────────────────────┬─ ECDH-P384 ──────────────────────────────────────────────────┬─ FrodoKEM-976-AES ───────────┐
public key     │ length of classical pk  4 B  [0–3]  │ classical pk  97 B  [4–100]                                  │ PQ pk  15632 B  [101–15732]  │ = 15733 B
ciphertext     │                                     │ classical ct (ephemeral pk)  97 B  [0–96]                    │ PQ ct  15792 B  [97–15888]   │ = 15889 B
shared secret  │                                     │ classical ss  48 B  [0–47]                                   │ PQ ss  24 B  [48–71]         │ = 72 B
secret key     │ length of classical sk  4 B  [0–3]  │ classical sk (ECPrivateKey with public key)  167 B  [4–170]  │ PQ sk  31296 B  [171–31466]  │ = 31467 B
               └─────────────────────────────────────┴──────────────────────────────────────────────────────────────┴──────────────────────────────┘

x448_frodo976aes
               ┌─────────────────────────────────────┬─ X448 ─────────────────────────────────────┬─ FrodoKEM-976-AES ──────────┐
public key     │ length of classical pk  4 B  [0–3]  │ classical pk  56 B  [4–59]                 │ PQ pk  15632 B  [60–15691]  │ = 15692 B
ciphertext     │                                     │ classical ct (ephemeral pk)  56 B  [0–55]  │ PQ ct  15792 B  [56–15847]  │ = 15848 B
shared secret  │                                     │ classical ss  56 B  [0–55]                 │ PQ ss  24 B  [56–79]        │ = 80 B
secret key     │ length of classical sk  4 B  [0–3]  │ classical sk  56 B  [4–59]                 │ PQ sk  31296 B  [60–31355]  │ = 31356 B
               └─────────────────────────────────────┴────────────────────────────────────────────┴─────────────────────────────┘
```
<!-- END GENERATED LAYOUTS -->

The parts are encoded as follows:
- Length field: 4 bytes, big-endian (`SIZE_OF_UINT32` and `ENCODE_UINT32` in
  `oqsprov/oqs_prov.h`).
- ECDH: the public key and the ciphertext (the ephemeral public key) are SEC 1 uncompressed
  points (`0x04` ‖ x ‖ y), 65 bytes for P-256 and 97 for P-384; the shared secret is the
  fixed-length x-coordinate. The secret key is an ECPrivateKey (RFC 5915, DER) as OpenSSL's
  `i2d_PrivateKey()` writes it: version 1, the scalar as a 32- or 48-byte OCTET STRING, the
  curve's OID in `[0]`, and the public key in `[1]` as a BIT STRING; 121 bytes for P-256 and 167
  for P-384. For P-384:

  ```text
  30 81 a4                       SEQUENCE, 164 bytes
     02 01 01                    INTEGER 1
     04 30 <d, 48 bytes>         OCTET STRING: the scalar
     a0 07 06 05 2b 81 04 00 22  [0] OID secp384r1
     a1 64 03 62 00 <point, 97>  [1] BIT STRING, no unused bits: the public key
  ```

  For P-256 the header is `30 77`, the OCTET STRING `04 20`, the OID `a0 0a 06 08 2a 86 48 ce 3d
  03 01 07` (prime256v1), and the BIT STRING `a1 44 03 42 00`.
- X25519 and X448: RFC 7748 byte strings, the secret key raw (32 and 56 bytes).
- ML-KEM: FIPS 203; the decapsulation key in expanded form, as liboqs stores it.
- HQC and FrodoKEM-976-AES: as in liboqs 0.17.0.

The length fields are fixed for each algorithm, since every classical part here has a fixed
length. oqs-provider also requires that: when it imports or decodes a hybrid KEM key, the length
field must equal the length in its table (`classic_lengths_fixed`, `oqsprov_keys.c`, lines
1406–1408 and 1446–1451). The components are not mixed: each runs on its parts.

oqs-provider has a second form of the public key, without the length field
(`OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY`, `oqsprov/oqs_kmgmt.c`, lines 480–496), used for the TLS
key share. This construction uses the stored form only (Encoding capacities).

## Combiner

None. The shared secret is the concatenation of the component secrets in wire order, unchanged,
as oqs-provider returns it to OpenSSL's TLS key schedule. `raw_shared_secret` is 1. Outside TLS,
use `PQH_KEM_new_with_combiner()` with one of the key combiners of
[key_combiners](key_combiners.md).

## Per-algorithm parameters

| Parameter | Type | Values | Role |
|---|---|---|---|
| `order` | CHOICE | `CLASSICAL_FIRST`, `PQ_FIRST` | Wire order: oqs-provider's `reverse_share` |

## Defining new algorithms

Not allowed. The algorithms are oqs-provider's.

## Input validation

- **Encapsulation.** The public key's length field must be the classical public key's length;
  otherwise `PQH_ERROR`. The ML-KEM encapsulation key check (FIPS 203, section 7.2) runs on the
  ML-KEM part. The ECDH point is validated (uncompressed, on the curve, not the point at
  infinity), and an X25519/X448 key giving an all-zero secret is rejected (`PQH_ERROR`).
- **Decapsulation.** The secret key's length field must be the classical secret key's length.
  For ECDH, the ECPrivateKey must have exactly the encoding above, and the public key inside it
  must be the scalar's: decapsulation computes the scalar's public key and compares. Otherwise
  `PQH_ERROR`. The ephemeral ECDH point is validated and an all-zero X25519/X448 secret is
  rejected (`PQH_ERROR`); the PQ KEMs reject implicitly. On failure the shared secret is
  cleansed.

## Encoding capacities

- The public key, the secret key, the ciphertext and the shared secret are those oqs-provider
  stores and computes: a key pair generated here can be imported into oqs-provider as
  `OSSL_PKEY_PARAM_PUB_KEY` and `OSSL_PKEY_PARAM_PRIV_KEY`, and the other way round.
- The TLS client key share is oqs-provider's encoded public key, which is this public key
  without its first 4 bytes. pqhybrid gives no conversion between the two forms; for TLS key
  shares, the `rfc9954` construction defines the same groups without length fields.
- Key files (SubjectPublicKeyInfo, PKCS#8) are not produced. oqs-provider writes them for a
  hybrid KEM only with `OQS_KEM_ENCODERS` and an OID for the algorithm; none of these algorithms
  produced one in the check below.

## Security notes

The raw concatenation is IND-CCA only inside a protocol that hashes it together with the
ciphertexts or a transcript, as TLS 1.3 does. Do not use it directly as a key elsewhere.

## Deviations and limitations

- oqs-provider's other hybrid KEMs use components pqhybrid does not have: P-521, the brainpool
  curves, BIKE, FrodoKEM-640, the SHAKE FrodoKEMs and eFrodoKEM.
- This construction accepts only the exact ECPrivateKey encoding above, the one OpenSSL writes;
  another DER encoding of the same key is rejected.

## Testing

- `tests/vectors/kem/oqsprovider/`: three key pairs per algorithm with one encapsulation each,
  written by oqs-provider itself (`scripts/vectors/oqsprovider.c`, oqs-provider 0.13.0-dev at
  `9850e3e` with liboqs 0.17.0 and OpenSSL 3.5). `tests/hybrid/test_kem_vectors.c` decapsulates
  each ciphertext with the secret key oqs-provider stored and checks the shared secret, and that
  the public key belongs to the secret key.
- `tests/hybrid/test_kem_algs.c` checks the sizes oqs-provider gives, the order of the
  ciphertext and shared secret, tampering and the ML-KEM key check.
  `tests/hybrid/test_oqsprovider.c` checks the framing: each component on its parts of the keys
  and the ciphertext, the ECPrivateKey (every framing byte, and OpenSSL's own encoding of a key),
  and the rejection of keys with other length fields, framing or embedded public key.
- The other direction was checked once by hand against the same oqs-provider build: 20 key pairs
  per algorithm generated here, imported into oqs-provider (which gave back the same bytes),
  oqs-provider's encapsulation decapsulated here, and this construction's encapsulation
  decapsulated by oqs-provider.

## Algorithms

<!-- BEGIN GENERATED ALGORITHMS -->
Algorithms of this construction shipped by pqhybrid 0.1.0 (sizes in bytes):

| Algorithm | Standard | Public key | Secret key | Ciphertext | Shared secret | Raw secret |
|---|---|---|---|---|---|---|
| SecP256r1MLKEM512 | yes | 869 | 1757 | 833 | 64 | yes |
| x25519_mlkem512 | yes | 836 | 1668 | 800 | 64 | yes |
| p384_mlkem768 | yes | 1285 | 2571 | 1185 | 80 | yes |
| x448_mlkem768 | yes | 1244 | 2460 | 1144 | 88 | yes |
| p256_hqc1 | yes | 2310 | 157 | 4498 | 64 | yes |
| x25519_hqc1 | yes | 2277 | 68 | 4465 | 64 | yes |
| p384_hqc3 | yes | 4615 | 203 | 9075 | 80 | yes |
| x448_hqc3 | yes | 4574 | 92 | 9034 | 88 | yes |
| p384_frodo976aes | yes | 15733 | 31467 | 15889 | 72 | yes |
| x448_frodo976aes | yes | 15692 | 31356 | 15848 | 80 | yes |
<!-- END GENERATED ALGORITHMS -->
