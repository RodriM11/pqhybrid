<!-- SPDX-License-Identifier: Apache-2.0 -->

# oqs-provider hybrid signatures (`oqsprovider`)

## Specification

[oqs-provider](https://github.com/open-quantum-safe/oqs-provider), the Open Quantum Safe
provider for OpenSSL 3, version 0.13.0-dev at commit `9850e3e`. oqs-provider has no written
specification of its hybrid encodings; they are defined by its code, mainly
`oqsprov/oqsprov_keys.c` and `oqsprov/oqs_sig.c`, and by its algorithm list,
`oqs-template/generate.yml`. The encodings below were read from that code and checked against
keys and signatures oqs-provider produces (Testing).

## Overview

oqs-provider's hybrid signatures: ECDSA and a PQ signature over the same message, side by side.
A signature is valid only if both component signatures are. The algorithms are the ones
oqs-provider lists whose components pqhybrid has, under oqs-provider's names. The public and
secret keys are the ones oqs-provider stores (`OSSL_PKEY_PARAM_PUB_KEY` and
`OSSL_PKEY_PARAM_PRIV_KEY`); the public key is also the subjectPublicKey of its X.509
SubjectPublicKeyInfo.

## Slots

| Slot | Type | Role | Family | Required flags | Presence |
|---|---|---|---|---|---|
| `classical` | SIG | classical | ECDSA | `PK_FROM_SK` | required |
| `pq` | SIG | PQ | any | — | required |

`PK_FROM_SK` lets signing check the public key inside the secret key (Input validation).

## Encodings

All values are oqs-provider's, classical first. Each value starts with a 4-byte big-endian
length field that holds the length of its classical part. The ECDSA signature is DER, so its
length varies, and the field is what delimits it; the PQ signature is the rest. Each diagram has
one column per part and one row per value. Every part shows its length and its byte range
[first–last] within the value, or its shortest and longest length; the total is on the right.

<!-- BEGIN GENERATED LAYOUTS -->
```text
p384_mldsa65
            ┌──────────────────────────────────────┬─ ECDSA-P384-SHA384 ──────────────────────────────────────────┬─ ML-DSA-65 ────────────────┐
public key  │ length of classical pk  4 B  [0–3]   │ classical pk  97 B  [4–100]                                  │ PQ pk  1952 B  [101–2052]  │ = 2053 B
secret key  │ length of classical sk  4 B  [0–3]   │ classical sk (ECPrivateKey with public key)  167 B  [4–170]  │ PQ sk  4032 B  [171–4202]  │ = 4203 B
signature   │ length of classical sig  4 B  [0–3]  │ classical sig (DER)  8–104 B  [4–…]                          │ PQ sig  3309 B  […]        │ = 3321–3417 B
            └──────────────────────────────────────┴──────────────────────────────────────────────────────────────┴────────────────────────────┘

p384_mayo3
            ┌──────────────────────────────────────┬─ ECDSA-P384-SHA384 ──────────────────────────────────────────┬─ MAYO-3 ───────────────────┐
public key  │ length of classical pk  4 B  [0–3]   │ classical pk  97 B  [4–100]                                  │ PQ pk  2986 B  [101–3086]  │ = 3087 B
secret key  │ length of classical sk  4 B  [0–3]   │ classical sk (ECPrivateKey with public key)  167 B  [4–170]  │ PQ sk  32 B  [171–202]     │ = 203 B
signature   │ length of classical sig  4 B  [0–3]  │ classical sig (DER)  8–104 B  [4–…]                          │ PQ sig  681 B  […]         │ = 693–789 B
            └──────────────────────────────────────┴──────────────────────────────────────────────────────────────┴────────────────────────────┘

p384_snova3k
            ┌──────────────────────────────────────┬─ ECDSA-P384-SHA384 ──────────────────────────────────────────┬─ SNOVA_III_K ─────────────┐
public key  │ length of classical pk  4 B  [0–3]   │ classical pk  97 B  [4–100]                                  │ PQ pk  912 B  [101–1012]  │ = 1013 B
secret key  │ length of classical sk  4 B  [0–3]   │ classical sk (ECPrivateKey with public key)  167 B  [4–170]  │ PQ sk  96 B  [171–266]    │ = 267 B
signature   │ length of classical sig  4 B  [0–3]  │ classical sig (DER)  8–104 B  [4–…]                          │ PQ sig  688 B  […]        │ = 700–796 B
            └──────────────────────────────────────┴──────────────────────────────────────────────────────────────┴───────────────────────────┘

p384_qruov3q31l10shake
            ┌──────────────────────────────────────┬─ ECDSA-P384-SHA384 ──────────────────────────────────────────┬─ QRUOV-3q31L10-shake ────────┐
public key  │ length of classical pk  4 B  [0–3]   │ classical pk  97 B  [4–100]                                  │ PQ pk  34391 B  [101–34491]  │ = 34492 B
secret key  │ length of classical sk  4 B  [0–3]   │ classical sk (ECPrivateKey with public key)  167 B  [4–170]  │ PQ sk  32 B  [171–202]       │ = 203 B
signature   │ length of classical sig  4 B  [0–3]  │ classical sig (DER)  8–104 B  [4–…]                          │ PQ sig  643 B  […]           │ = 655–751 B
            └──────────────────────────────────────┴──────────────────────────────────────────────────────────────┴──────────────────────────────┘

p384_sqisignp50027
            ┌──────────────────────────────────────┬─ ECDSA-P384-SHA384 ──────────────────────────────────────────┬─ SQIsign-p500-27 ────────┐
public key  │ length of classical pk  4 B  [0–3]   │ classical pk  97 B  [4–100]                                  │ PQ pk  129 B  [101–229]  │ = 230 B
secret key  │ length of classical sk  4 B  [0–3]   │ classical sk (ECPrivateKey with public key)  167 B  [4–170]  │ PQ sk  417 B  [171–587]  │ = 588 B
signature   │ length of classical sig  4 B  [0–3]  │ classical sig (DER)  8–104 B  [4–…]                          │ PQ sig  306 B  […]       │ = 318–414 B
            └──────────────────────────────────────┴──────────────────────────────────────────────────────────────┴──────────────────────────┘
```
<!-- END GENERATED LAYOUTS -->

The parts are encoded as follows:
- Length field: 4 bytes, big-endian (`SIZE_OF_UINT32` and `ENCODE_UINT32` in
  `oqsprov/oqs_prov.h`). In the signature it is the actual length of the ECDSA signature
  (`oqs_sig_sign_directly()`, `oqsprov/oqs_sig.c`).
- ECDSA public key: SEC 1 uncompressed point, 97 bytes for P-384.
- ECDSA secret key: an ECPrivateKey (RFC 5915, DER) with the curve's OID and the public key, as
  OpenSSL's `i2d_PrivateKey()` writes it, 167 bytes for P-384; the same encoding as for the
  [oqsprovider KEMs](../kem/oqsprovider.md).
- ECDSA signature: DER `Ecdsa-Sig-Value`, 8 to 104 bytes for P-384.
- ML-DSA: FIPS 204, the private key in expanded form, as liboqs stores it. The round 3
  signatures: as in liboqs 0.17.0.

The keys' length fields are fixed for each algorithm.

## Combiner

None: both components sign the message itself.

```text
message M, context ctx
  ECDSA:     sig_c = ECDSA-Sign(sk_c, Hash(M))   Hash: SHA-256 for a PQ scheme of NIST category 1,
                                                 SHA-384 for 2 and 3, SHA-512 for 4 and 5
  PQ scheme: sig_q = PQ-Sign(sk_q, M, ctx)
  sig = len(sig_c) (4 bytes) || sig_c || sig_q
```

oqs-provider chooses the ECDSA hash from the PQ scheme's claimed NIST category
(`oqs_sig_sign_directly()`, `oqsprov/oqs_sig.c`). Every PQ scheme here is of category 3, so
ECDSA P-384 hashes with SHA-384: the `ECDSA_P384_SHA384` component. The context string goes to
the PQ scheme only; ECDSA ignores it.

## Per-algorithm parameters

None: an algorithm is its two components. Its longest context string is the PQ scheme's: 255
bytes for ML-DSA, and none for the round 3 schemes (`length_ctx_str_max` 0, the construction
flag `CTX_FROM_PQ`).

## Defining new algorithms

Not allowed. The algorithms are oqs-provider's.

## Input validation

- **Signing.** The secret key's length field must be the ECPrivateKey's length, the
  ECPrivateKey must have exactly the encoding above, and the public key inside it must be the
  scalar's: signing computes the scalar's public key and compares. Otherwise `PQH_ERROR`.
- **Verification.** The public key's length field must be the ECDSA public key's length. The
  signature must be at least 4 bytes; its length field must be within the ECDSA signature's range
  (8 to 104 bytes for P-384) and leave a PQ signature of the PQ scheme's length. Otherwise
  `PQH_ERR_VERIFY`. Both components are then verified, whatever the other returns; the signature
  is valid only if both are.

## Encoding capacities

- The public key, the secret key and the signature are those oqs-provider stores and computes: a
  key pair generated here can be imported into oqs-provider as `OSSL_PKEY_PARAM_PUB_KEY` and
  `OSSL_PKEY_PARAM_PRIV_KEY`, and the other way round; each side verifies the other's
  signatures.
- The public key is the subjectPublicKey of oqs-provider's SubjectPublicKeyInfo, and the secret
  key the start of its PKCS#8 privateKey, which by default also holds the PQ public key after it.
  pqhybrid does not produce or read these structures.
- oqs-provider's `OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY` is the same as the public key for
  signatures.

## Security notes

Both components sign the message itself, and neither signature covers the other. So the ECDSA
part of one signature of a message and the PQ part of another signature of the same message
under the same key pair make a valid signature. The context string is bound only by the PQ
signature.

## Deviations and limitations

- oqs-provider applies a context string only when it is set after the signing or verification
  operation has started (`EVP_PKEY_CTX_set_params()`); parameters passed to its init functions
  are ignored (`oqs_sig_digest_sign_init()` and the other init functions, `oqsprov/oqs_sig.c`).
  To interoperate with a context, set it on oqs-provider that way.
- oqs-provider's other hybrid signatures use components pqhybrid does not have: P-521, RSA,
  Falcon, the category 1 and 5 parameter sets of the round 3 schemes, and other variants of
  SNOVA, FAEST, MQOM and SDitH. `p256_mldsa44` needs ECDSA P-256 with SHA-384, since ML-DSA-44 is
  of category 2; pqhybrid's P-256 component hashes with SHA-256.
- This construction accepts only the exact ECPrivateKey encoding above, the one OpenSSL writes.

## Testing

- `tests/vectors/sig/oqsprovider/`: two key pairs per algorithm, each signing a message with an
  empty context and, for ML-DSA, a 16-byte one, written by oqs-provider itself
  (`scripts/vectors/oqsprovider.c`, oqs-provider 0.13.0-dev at `9850e3e` with liboqs 0.17.0 and
  OpenSSL 3.5). `tests/hybrid/test_sig_vectors.c` verifies each signature, checks that it fails
  over another message (and with another context, for ML-DSA), and that a signature made here
  with oqs-provider's secret key verifies with its public key.
- `tests/hybrid/test_sig_algs.c` checks the sizes oqs-provider gives, the contexts, the structure
  (the signature split by its length field, each part verified with its component), and the
  rejections: another message or context, a changed byte in each part, the length field one more
  or one less, truncated and extended signatures, a part taken from another key pair's
  signature, keys with other length fields, framing or embedded public key.
- The other direction was checked once by hand against the same oqs-provider build: 5 key pairs
  per algorithm generated here, imported into oqs-provider (which gave back the same bytes),
  signatures made here verified by oqs-provider, and oqs-provider's signatures with the imported
  key verified here.

## Algorithms

<!-- BEGIN GENERATED ALGORITHMS -->
Algorithms of this construction shipped by pqhybrid 0.1.0 (sizes in bytes):

| Algorithm | Standard | Public key | Secret key | Signature (max) | Context string (max) |
|---|---|---|---|---|---|
| p384_mldsa65 | yes | 2053 | 4203 | 3417 | 255 |
| p384_mayo3 | yes | 3087 | 203 | 789 | 0 |
| p384_snova3k | yes | 1013 | 267 | 796 | 0 |
| p384_qruov3q31l10shake | yes | 34492 | 203 | 751 | 0 |
| p384_sqisignp50027 | yes | 230 | 588 | 414 | 0 |
<!-- END GENERATED ALGORITHMS -->
