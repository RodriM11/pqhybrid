<!-- SPDX-License-Identifier: Apache-2.0 -->

# Composite signatures in parallel (`composite_parallel_rfc9955`)

## Specification

None: the construction is **pqhybrid-defined** (docs/DESIGN.md, section 6.5), version v1. It is
the parallel combiner of the hybrid-signature literature:
[RFC 9955](https://www.rfc-editor.org/info/rfc9955), *Hybrid Signature Spectrums* (concatenation,
non-separability); Bindel, Herath, McKague and Stebila,
[eprint 2017/460](https://eprint.iacr.org/2017/460) (combiner C_∥); Bindel and Hale,
[eprint 2023/423](https://eprint.iacr.org/2023/423). Its message representative is the one of
[RFC 10073](https://www.rfc-editor.org/rfc/rfc10073), section 3.2, with a prefix of its own.

## Overview

Any number of signature components, at least two, at least one of them post-quantum, combined in
the order an algorithm's definition lists them. Every component signs the same message
representative, independently; a composite signature is valid only if every component signature
is. The result is one signature algorithm with a context string of up to 255 bytes. Nothing in
the construction depends on which schemes the components are.

The shipped algorithms combine the round 3 candidates of NIST's additional signatures (MAYO,
SNOVA, UOV, QR-UOV, SQIsign, FAEST, MQOM, SDitH) with ML-DSA, with ECDSA P-384, or with both. No
other implementation defines them, so they are not interoperable and have no OIDs; they are meant
for experimenting with the round 3 candidates. ECDSA with ML-DSA alone is RFC 10073's design
([rfc10073](rfc10073.md)) and is not shipped here.

## Slots

The construction has no slots, but one list of components (`PQH_SLOT_LIST`, docs/DESIGN.md,
section 12.2):

| List | Type | Role | Family | Required flags | Minimum | Needs |
|---|---|---|---|---|---|---|
| `components` | SIG | any | any | none | 2 | at least one PQ |

A definition lists its components in the order they take in every value; the generator checks
that there are at least two, that at least one is PQ and that none appears twice. Each
component's backend decides where an algorithm is available: the round 3 signatures are
implemented through liboqs only, so the shipped algorithms are built with
`PQH_PQ_BACKEND=liboqs`.

## Encodings

Every value is **pqhybrid-defined** (*). With components 1 to n in the definition's order:

- **Public key:** `pk₁ ‖ … ‖ pkₙ`, the components' public keys.
- **Private key:** `sk₁ ‖ … ‖ skₙ`, the components' private keys, each in its native form
  (ML-DSA's expanded, FIPS 204 `skEncode`, as liboqs provides it).
- **Signature:** `len₁ ‖ σ₁ ‖ … ‖ lenₙ ‖ σₙ`, each component signature preceded by its length,
  4 bytes big-endian.

The components sign in the same order. The shipped algorithms list the EC component first, then
ML-DSA, then the round 3 signature; that is a convention of their definitions, not a rule of the
construction.

Each diagram has one column per component and one row per value. Every part shows its length
and its byte range [first–last] within the value; the total is on the right. A signature part is
the length field and the component signature together. An ECDSA signature has a variable length,
shown as its range; the parts after it start at a variable offset, so their byte ranges are not
shown.

<!-- BEGIN GENERATED LAYOUTS -->
```text
MLDSA65-MAYO-3-SHA512-PAR
              ┌─ ML-DSA-65 ──────────────────────┬─ MAYO-3 ────────────────────────┐
public key *  │ pk  1952 B  [0–1951]             │ pk  2986 B  [1952–4937]         │ = 4938 B
secret key *  │ sk (expanded)  4032 B  [0–4031]  │ sk  32 B  [4032–4063]           │ = 4064 B
signature *   │ len || sig  3313 B  [0–3312]     │ len || sig  685 B  [3313–3997]  │ = 3998 B
              └──────────────────────────────────┴─────────────────────────────────┘

MLDSA65-SNOVA_III_K-SHA512-PAR
              ┌─ ML-DSA-65 ──────────────────────┬─ SNOVA_III_K ───────────────────┐
public key *  │ pk  1952 B  [0–1951]             │ pk  912 B  [1952–2863]          │ = 2864 B
secret key *  │ sk (expanded)  4032 B  [0–4031]  │ sk  96 B  [4032–4127]           │ = 4128 B
signature *   │ len || sig  3313 B  [0–3312]     │ len || sig  692 B  [3313–4004]  │ = 4005 B
              └──────────────────────────────────┴─────────────────────────────────┘

MLDSA65-OV-III-pkc-skc-SHA512-PAR
              ┌─ ML-DSA-65 ──────────────────────┬─ OV-III-pkc-skc ────────────────┐
public key *  │ pk  1952 B  [0–1951]             │ pk  189232 B  [1952–191183]     │ = 191184 B
secret key *  │ sk (expanded)  4032 B  [0–4031]  │ sk  32 B  [4032–4063]           │ = 4064 B
signature *   │ len || sig  3313 B  [0–3312]     │ len || sig  213 B  [3313–3525]  │ = 3526 B
              └──────────────────────────────────┴─────────────────────────────────┘

MLDSA65-QRUOV-3q31L10-shake-SHA512-PAR
              ┌─ ML-DSA-65 ──────────────────────┬─ QRUOV-3q31L10-shake ───────────┐
public key *  │ pk  1952 B  [0–1951]             │ pk  34391 B  [1952–36342]       │ = 36343 B
secret key *  │ sk (expanded)  4032 B  [0–4031]  │ sk  32 B  [4032–4063]           │ = 4064 B
signature *   │ len || sig  3313 B  [0–3312]     │ len || sig  647 B  [3313–3959]  │ = 3960 B
              └──────────────────────────────────┴─────────────────────────────────┘

MLDSA65-SQIsign-p500-27-SHA512-PAR
              ┌─ ML-DSA-65 ──────────────────────┬─ SQIsign-p500-27 ───────────────┐
public key *  │ pk  1952 B  [0–1951]             │ pk  129 B  [1952–2080]          │ = 2081 B
secret key *  │ sk (expanded)  4032 B  [0–4031]  │ sk  417 B  [4032–4448]          │ = 4449 B
signature *   │ len || sig  3313 B  [0–3312]     │ len || sig  310 B  [3313–3622]  │ = 3623 B
              └──────────────────────────────────┴─────────────────────────────────┘

MLDSA65-FAEST-EM-192S-SHA512-PAR
              ┌─ ML-DSA-65 ──────────────────────┬─ FAEST-EM-192S ───────────────────┐
public key *  │ pk  1952 B  [0–1951]             │ pk  48 B  [1952–1999]             │ = 2000 B
secret key *  │ sk (expanded)  4032 B  [0–4031]  │ sk  48 B  [4032–4079]             │ = 4080 B
signature *   │ len || sig  3313 B  [0–3312]     │ len || sig  7878 B  [3313–11190]  │ = 11191 B
              └──────────────────────────────────┴───────────────────────────────────┘

MLDSA65-mqom3_cat3_gf2_shorter_ct-SHA512-PAR
              ┌─ ML-DSA-65 ──────────────────────┬─ mqom3_cat3_gf2_shorter_ct ──────┐
public key *  │ pk  1952 B  [0–1951]             │ pk  78 B  [1952–2029]            │ = 2030 B
secret key *  │ sk (expanded)  4032 B  [0–4031]  │ sk  108 B  [4032–4139]           │ = 4140 B
signature *   │ len || sig  3313 B  [0–3312]     │ len || sig  5936 B  [3313–9248]  │ = 9249 B
              └──────────────────────────────────┴──────────────────────────────────┘

MLDSA65-SDitH3-L3-gf2-short-SHA512-PAR
              ┌─ ML-DSA-65 ──────────────────────┬─ SDitH3-L3-gf2-short ─────────────┐
public key *  │ pk  1952 B  [0–1951]             │ pk  98 B  [1952–2049]             │ = 2050 B
secret key *  │ sk (expanded)  4032 B  [0–4031]  │ sk  208 B  [4032–4239]            │ = 4240 B
signature *   │ len || sig  3313 B  [0–3312]     │ len || sig  8488 B  [3313–11800]  │ = 11801 B
              └──────────────────────────────────┴───────────────────────────────────┘

MLDSA87-MAYO-5-SHA512-PAR
              ┌─ ML-DSA-87 ──────────────────────┬─ MAYO-5 ────────────────────────┐
public key *  │ pk  2592 B  [0–2591]             │ pk  5554 B  [2592–8145]         │ = 8146 B
secret key *  │ sk (expanded)  4896 B  [0–4895]  │ sk  40 B  [4896–4935]           │ = 4936 B
signature *   │ len || sig  4631 B  [0–4630]     │ len || sig  968 B  [4631–5598]  │ = 5599 B
              └──────────────────────────────────┴─────────────────────────────────┘

MLDSA87-SNOVA_V_K-SHA512-PAR
              ┌─ ML-DSA-87 ──────────────────────┬─ SNOVA_V_K ─────────────────────┐
public key *  │ pk  2592 B  [0–2591]             │ pk  1216 B  [2592–3807]         │ = 3808 B
secret key *  │ sk (expanded)  4896 B  [0–4895]  │ sk  96 B  [4896–4991]           │ = 4992 B
signature *   │ len || sig  4631 B  [0–4630]     │ len || sig  900 B  [4631–5530]  │ = 5531 B
              └──────────────────────────────────┴─────────────────────────────────┘

MLDSA87-OV-V-pkc-skc-SHA512-PAR
              ┌─ ML-DSA-87 ──────────────────────┬─ OV-V-pkc-skc ──────────────────┐
public key *  │ pk  2592 B  [0–2591]             │ pk  446992 B  [2592–449583]     │ = 449584 B
secret key *  │ sk (expanded)  4896 B  [0–4895]  │ sk  32 B  [4896–4927]           │ = 4928 B
signature *   │ len || sig  4631 B  [0–4630]     │ len || sig  279 B  [4631–4909]  │ = 4910 B
              └──────────────────────────────────┴─────────────────────────────────┘

MLDSA87-QRUOV-5q31L10-shake-SHA512-PAR
              ┌─ ML-DSA-87 ──────────────────────┬─ QRUOV-5q31L10-shake ───────────┐
public key *  │ pk  2592 B  [0–2591]             │ pk  58516 B  [2592–61107]       │ = 61108 B
secret key *  │ sk (expanded)  4896 B  [0–4895]  │ sk  32 B  [4896–4927]           │ = 4928 B
signature *   │ len || sig  4631 B  [0–4630]     │ len || sig  811 B  [4631–5441]  │ = 5442 B
              └──────────────────────────────────┴─────────────────────────────────┘

MLDSA87-SQIsign-p664-17-SHA512-PAR
              ┌─ ML-DSA-87 ──────────────────────┬─ SQIsign-p664-17 ───────────────┐
public key *  │ pk  2592 B  [0–2591]             │ pk  169 B  [2592–2760]          │ = 2761 B
secret key *  │ sk (expanded)  4896 B  [0–4895]  │ sk  549 B  [4896–5444]          │ = 5445 B
signature *   │ len || sig  4631 B  [0–4630]     │ len || sig  410 B  [4631–5040]  │ = 5041 B
              └──────────────────────────────────┴─────────────────────────────────┘

MLDSA87-FAEST-EM-256S-SHA512-PAR
              ┌─ ML-DSA-87 ──────────────────────┬─ FAEST-EM-256S ────────────────────┐
public key *  │ pk  2592 B  [0–2591]             │ pk  64 B  [2592–2655]              │ = 2656 B
secret key *  │ sk (expanded)  4896 B  [0–4895]  │ sk  64 B  [4896–4959]              │ = 4960 B
signature *   │ len || sig  4631 B  [0–4630]     │ len || sig  14558 B  [4631–19188]  │ = 19189 B
              └──────────────────────────────────┴────────────────────────────────────┘

MLDSA87-mqom3_cat5_gf2_shorter_ct-SHA512-PAR
              ┌─ ML-DSA-87 ──────────────────────┬─ mqom3_cat5_gf2_shorter_ct ────────┐
public key *  │ pk  2592 B  [0–2591]             │ pk  104 B  [2592–2695]             │ = 2696 B
secret key *  │ sk (expanded)  4896 B  [0–4895]  │ sk  144 B  [4896–5039]             │ = 5040 B
signature *   │ len || sig  4631 B  [0–4630]     │ len || sig  10840 B  [4631–15470]  │ = 15471 B
              └──────────────────────────────────┴────────────────────────────────────┘

MLDSA87-SDitH3-L5-gf2-short-SHA512-PAR
              ┌─ ML-DSA-87 ──────────────────────┬─ SDitH3-L5-gf2-short ──────────────┐
public key *  │ pk  2592 B  [0–2591]             │ pk  132 B  [2592–2723]             │ = 2724 B
secret key *  │ sk (expanded)  4896 B  [0–4895]  │ sk  275 B  [4896–5170]             │ = 5171 B
signature *   │ len || sig  4631 B  [0–4630]     │ len || sig  15151 B  [4631–19781]  │ = 19782 B
              └──────────────────────────────────┴────────────────────────────────────┘

ECDSA-P384-MLDSA65-MAYO-3-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-65 ───────────────────────┬─ MAYO-3 ─────────────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  1952 B  [97–2048]             │ pk  2986 B  [2049–5034]  │ = 5035 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4032 B  [48–4079]  │ sk  32 B  [4080–4111]    │ = 4112 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  3313 B  […]           │ len || sig  685 B  […]   │ = 4010–4106 B
              └────────────────────────────────────┴───────────────────────────────────┴──────────────────────────┘

ECDSA-P384-MLDSA65-SNOVA_III_K-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-65 ───────────────────────┬─ SNOVA_III_K ───────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  1952 B  [97–2048]             │ pk  912 B  [2049–2960]  │ = 2961 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4032 B  [48–4079]  │ sk  96 B  [4080–4175]   │ = 4176 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  3313 B  […]           │ len || sig  692 B  […]  │ = 4017–4113 B
              └────────────────────────────────────┴───────────────────────────────────┴─────────────────────────┘

ECDSA-P384-MLDSA65-OV-III-pkc-skc-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-65 ───────────────────────┬─ OV-III-pkc-skc ─────────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  1952 B  [97–2048]             │ pk  189232 B  [2049–191280]  │ = 191281 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4032 B  [48–4079]  │ sk  32 B  [4080–4111]        │ = 4112 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  3313 B  […]           │ len || sig  213 B  […]       │ = 3538–3634 B
              └────────────────────────────────────┴───────────────────────────────────┴──────────────────────────────┘

ECDSA-P384-MLDSA65-QRUOV-3q31L10-shake-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-65 ───────────────────────┬─ QRUOV-3q31L10-shake ──────┐
public key *  │ pk  97 B  [0–96]                   │ pk  1952 B  [97–2048]             │ pk  34391 B  [2049–36439]  │ = 36440 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4032 B  [48–4079]  │ sk  32 B  [4080–4111]      │ = 4112 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  3313 B  […]           │ len || sig  647 B  […]     │ = 3972–4068 B
              └────────────────────────────────────┴───────────────────────────────────┴────────────────────────────┘

ECDSA-P384-MLDSA65-SQIsign-p500-27-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-65 ───────────────────────┬─ SQIsign-p500-27 ───────┐
public key *  │ pk  97 B  [0–96]                   │ pk  1952 B  [97–2048]             │ pk  129 B  [2049–2177]  │ = 2178 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4032 B  [48–4079]  │ sk  417 B  [4080–4496]  │ = 4497 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  3313 B  […]           │ len || sig  310 B  […]  │ = 3635–3731 B
              └────────────────────────────────────┴───────────────────────────────────┴─────────────────────────┘

ECDSA-P384-MLDSA65-FAEST-EM-192S-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-65 ───────────────────────┬─ FAEST-EM-192S ──────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  1952 B  [97–2048]             │ pk  48 B  [2049–2096]    │ = 2097 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4032 B  [48–4079]  │ sk  48 B  [4080–4127]    │ = 4128 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  3313 B  […]           │ len || sig  7878 B  […]  │ = 11203–11299 B
              └────────────────────────────────────┴───────────────────────────────────┴──────────────────────────┘

ECDSA-P384-MLDSA65-mqom3_cat3_gf2_shorter_ct-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-65 ───────────────────────┬─ mqom3_cat3_gf2_shorter_ct ┐
public key *  │ pk  97 B  [0–96]                   │ pk  1952 B  [97–2048]             │ pk  78 B  [2049–2126]      │ = 2127 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4032 B  [48–4079]  │ sk  108 B  [4080–4187]     │ = 4188 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  3313 B  […]           │ len || sig  5936 B  […]    │ = 9261–9357 B
              └────────────────────────────────────┴───────────────────────────────────┴────────────────────────────┘

ECDSA-P384-MLDSA65-SDitH3-L3-gf2-short-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-65 ───────────────────────┬─ SDitH3-L3-gf2-short ────┐
public key *  │ pk  97 B  [0–96]                   │ pk  1952 B  [97–2048]             │ pk  98 B  [2049–2146]    │ = 2147 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4032 B  [48–4079]  │ sk  208 B  [4080–4287]   │ = 4288 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  3313 B  […]           │ len || sig  8488 B  […]  │ = 11813–11909 B
              └────────────────────────────────────┴───────────────────────────────────┴──────────────────────────┘

ECDSA-P384-MLDSA87-MAYO-5-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-87 ───────────────────────┬─ MAYO-5 ─────────────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  2592 B  [97–2688]             │ pk  5554 B  [2689–8242]  │ = 8243 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4896 B  [48–4943]  │ sk  40 B  [4944–4983]    │ = 4984 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  4631 B  […]           │ len || sig  968 B  […]   │ = 5611–5707 B
              └────────────────────────────────────┴───────────────────────────────────┴──────────────────────────┘

ECDSA-P384-MLDSA87-SNOVA_V_K-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-87 ───────────────────────┬─ SNOVA_V_K ──────────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  2592 B  [97–2688]             │ pk  1216 B  [2689–3904]  │ = 3905 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4896 B  [48–4943]  │ sk  96 B  [4944–5039]    │ = 5040 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  4631 B  […]           │ len || sig  900 B  […]   │ = 5543–5639 B
              └────────────────────────────────────┴───────────────────────────────────┴──────────────────────────┘

ECDSA-P384-MLDSA87-OV-V-pkc-skc-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-87 ───────────────────────┬─ OV-V-pkc-skc ───────────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  2592 B  [97–2688]             │ pk  446992 B  [2689–449680]  │ = 449681 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4896 B  [48–4943]  │ sk  32 B  [4944–4975]        │ = 4976 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  4631 B  […]           │ len || sig  279 B  […]       │ = 4922–5018 B
              └────────────────────────────────────┴───────────────────────────────────┴──────────────────────────────┘

ECDSA-P384-MLDSA87-QRUOV-5q31L10-shake-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-87 ───────────────────────┬─ QRUOV-5q31L10-shake ──────┐
public key *  │ pk  97 B  [0–96]                   │ pk  2592 B  [97–2688]             │ pk  58516 B  [2689–61204]  │ = 61205 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4896 B  [48–4943]  │ sk  32 B  [4944–4975]      │ = 4976 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  4631 B  […]           │ len || sig  811 B  […]     │ = 5454–5550 B
              └────────────────────────────────────┴───────────────────────────────────┴────────────────────────────┘

ECDSA-P384-MLDSA87-SQIsign-p664-17-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-87 ───────────────────────┬─ SQIsign-p664-17 ───────┐
public key *  │ pk  97 B  [0–96]                   │ pk  2592 B  [97–2688]             │ pk  169 B  [2689–2857]  │ = 2858 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4896 B  [48–4943]  │ sk  549 B  [4944–5492]  │ = 5493 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  4631 B  […]           │ len || sig  410 B  […]  │ = 5053–5149 B
              └────────────────────────────────────┴───────────────────────────────────┴─────────────────────────┘

ECDSA-P384-MLDSA87-FAEST-EM-256S-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-87 ───────────────────────┬─ FAEST-EM-256S ───────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  2592 B  [97–2688]             │ pk  64 B  [2689–2752]     │ = 2753 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4896 B  [48–4943]  │ sk  64 B  [4944–5007]     │ = 5008 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  4631 B  […]           │ len || sig  14558 B  […]  │ = 19201–19297 B
              └────────────────────────────────────┴───────────────────────────────────┴───────────────────────────┘

ECDSA-P384-MLDSA87-mqom3_cat5_gf2_shorter_ct-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-87 ───────────────────────┬─ mqom3_cat5_gf2_shorter_ct ┐
public key *  │ pk  97 B  [0–96]                   │ pk  2592 B  [97–2688]             │ pk  104 B  [2689–2792]     │ = 2793 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4896 B  [48–4943]  │ sk  144 B  [4944–5087]     │ = 5088 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  4631 B  […]           │ len || sig  10840 B  […]   │ = 15483–15579 B
              └────────────────────────────────────┴───────────────────────────────────┴────────────────────────────┘

ECDSA-P384-MLDSA87-SDitH3-L5-gf2-short-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ ML-DSA-87 ───────────────────────┬─ SDitH3-L5-gf2-short ─────┐
public key *  │ pk  97 B  [0–96]                   │ pk  2592 B  [97–2688]             │ pk  132 B  [2689–2820]    │ = 2821 B
secret key *  │ sk  48 B  [0–47]                   │ sk (expanded)  4896 B  [48–4943]  │ sk  275 B  [4944–5218]    │ = 5219 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  4631 B  […]           │ len || sig  15151 B  […]  │ = 19794–19890 B
              └────────────────────────────────────┴───────────────────────────────────┴───────────────────────────┘

ECDSA-P384-MAYO-3-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ MAYO-3 ────────────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  2986 B  [97–3082]   │ = 3083 B
secret key *  │ sk  48 B  [0–47]                   │ sk  32 B  [48–79]       │ = 80 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  685 B  […]  │ = 697–793 B
              └────────────────────────────────────┴─────────────────────────┘

ECDSA-P384-SNOVA_III_K-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ SNOVA_III_K ───────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  912 B  [97–1008]    │ = 1009 B
secret key *  │ sk  48 B  [0–47]                   │ sk  96 B  [48–143]      │ = 144 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  692 B  […]  │ = 704–800 B
              └────────────────────────────────────┴─────────────────────────┘

ECDSA-P384-OV-III-pkc-skc-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ OV-III-pkc-skc ───────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  189232 B  [97–189328]  │ = 189329 B
secret key *  │ sk  48 B  [0–47]                   │ sk  32 B  [48–79]          │ = 80 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  213 B  […]     │ = 225–321 B
              └────────────────────────────────────┴────────────────────────────┘

ECDSA-P384-QRUOV-3q31L10-shake-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ QRUOV-3q31L10-shake ────┐
public key *  │ pk  97 B  [0–96]                   │ pk  34391 B  [97–34487]  │ = 34488 B
secret key *  │ sk  48 B  [0–47]                   │ sk  32 B  [48–79]        │ = 80 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  647 B  […]   │ = 659–755 B
              └────────────────────────────────────┴──────────────────────────┘

ECDSA-P384-SQIsign-p500-27-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ SQIsign-p500-27 ───────┐
public key *  │ pk  97 B  [0–96]                   │ pk  129 B  [97–225]     │ = 226 B
secret key *  │ sk  48 B  [0–47]                   │ sk  417 B  [48–464]     │ = 465 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  310 B  […]  │ = 322–418 B
              └────────────────────────────────────┴─────────────────────────┘

ECDSA-P384-FAEST-EM-192S-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ FAEST-EM-192S ──────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  48 B  [97–144]       │ = 145 B
secret key *  │ sk  48 B  [0–47]                   │ sk  48 B  [48–95]        │ = 96 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  7878 B  […]  │ = 7890–7986 B
              └────────────────────────────────────┴──────────────────────────┘

ECDSA-P384-mqom3_cat3_gf2_shorter_ct-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ mqom3_cat3_gf2_shorter_ct ┐
public key *  │ pk  97 B  [0–96]                   │ pk  78 B  [97–174]         │ = 175 B
secret key *  │ sk  48 B  [0–47]                   │ sk  108 B  [48–155]        │ = 156 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  5936 B  […]    │ = 5948–6044 B
              └────────────────────────────────────┴────────────────────────────┘

ECDSA-P384-SDitH3-L3-gf2-short-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ SDitH3-L3-gf2-short ────┐
public key *  │ pk  97 B  [0–96]                   │ pk  98 B  [97–194]       │ = 195 B
secret key *  │ sk  48 B  [0–47]                   │ sk  208 B  [48–255]      │ = 256 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  8488 B  […]  │ = 8500–8596 B
              └────────────────────────────────────┴──────────────────────────┘

ECDSA-P384-MAYO-5-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ MAYO-5 ────────────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  5554 B  [97–5650]   │ = 5651 B
secret key *  │ sk  48 B  [0–47]                   │ sk  40 B  [48–87]       │ = 88 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  968 B  […]  │ = 980–1076 B
              └────────────────────────────────────┴─────────────────────────┘

ECDSA-P384-SNOVA_V_K-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ SNOVA_V_K ─────────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  1216 B  [97–1312]   │ = 1313 B
secret key *  │ sk  48 B  [0–47]                   │ sk  96 B  [48–143]      │ = 144 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  900 B  […]  │ = 912–1008 B
              └────────────────────────────────────┴─────────────────────────┘

ECDSA-P384-OV-V-pkc-skc-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ OV-V-pkc-skc ─────────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  446992 B  [97–447088]  │ = 447089 B
secret key *  │ sk  48 B  [0–47]                   │ sk  32 B  [48–79]          │ = 80 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  279 B  […]     │ = 291–387 B
              └────────────────────────────────────┴────────────────────────────┘

ECDSA-P384-QRUOV-5q31L10-shake-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ QRUOV-5q31L10-shake ────┐
public key *  │ pk  97 B  [0–96]                   │ pk  58516 B  [97–58612]  │ = 58613 B
secret key *  │ sk  48 B  [0–47]                   │ sk  32 B  [48–79]        │ = 80 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  811 B  […]   │ = 823–919 B
              └────────────────────────────────────┴──────────────────────────┘

ECDSA-P384-SQIsign-p664-17-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ SQIsign-p664-17 ───────┐
public key *  │ pk  97 B  [0–96]                   │ pk  169 B  [97–265]     │ = 266 B
secret key *  │ sk  48 B  [0–47]                   │ sk  549 B  [48–596]     │ = 597 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  410 B  […]  │ = 422–518 B
              └────────────────────────────────────┴─────────────────────────┘

ECDSA-P384-FAEST-EM-256S-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ FAEST-EM-256S ───────────┐
public key *  │ pk  97 B  [0–96]                   │ pk  64 B  [97–160]        │ = 161 B
secret key *  │ sk  48 B  [0–47]                   │ sk  64 B  [48–111]        │ = 112 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  14558 B  […]  │ = 14570–14666 B
              └────────────────────────────────────┴───────────────────────────┘

ECDSA-P384-mqom3_cat5_gf2_shorter_ct-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ mqom3_cat5_gf2_shorter_ct ┐
public key *  │ pk  97 B  [0–96]                   │ pk  104 B  [97–200]        │ = 201 B
secret key *  │ sk  48 B  [0–47]                   │ sk  144 B  [48–191]        │ = 192 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  10840 B  […]   │ = 10852–10948 B
              └────────────────────────────────────┴────────────────────────────┘

ECDSA-P384-SDitH3-L5-gf2-short-SHA512-PAR
              ┌─ ECDSA-P384-SHA384 ────────────────┬─ SDitH3-L5-gf2-short ─────┐
public key *  │ pk  97 B  [0–96]                   │ pk  132 B  [97–228]       │ = 229 B
secret key *  │ sk  48 B  [0–47]                   │ sk  275 B  [48–322]       │ = 323 B
signature *   │ len || sig (DER)  12–108 B  [0–…]  │ len || sig  15151 B  […]  │ = 15163–15259 B
              └────────────────────────────────────┴───────────────────────────┘
* pqhybrid-defined
```
<!-- END GENERATED LAYOUTS -->

The components of the shipped algorithms are encoded by their standards:

| Component | Public key | Private key | Signature |
|---|---|---|---|
| ECDSA P-384, SHA-384 | 97 bytes, uncompressed point (SEC 1) | 48 bytes, the scalar d | Ecdsa-Sig-Value (DER), 8 to 104 bytes |
| ML-DSA-65 / ML-DSA-87 | 1952 / 2592 bytes (FIPS 204 `pkEncode`) | 4032 / 4896 bytes (FIPS 204 `skEncode`) | 3309 / 4627 bytes (FIPS 204 `sigEncode`) |
| Round 3 signatures | as in their submissions (liboqs 0.17.0) | idem | idem, fixed length |

The length fields delimit the component signatures, so any of them may have a variable length,
in any position. The keys need no length fields: every key length is fixed per component. The
components are not combined: each signs the same message representative.

## Combiner

Every component signs the message representative M′, built from the message M and the
application's context ctx as in RFC 10073, section 3.2:

```text
Prefix    "pqhybrid-composite-parallel-sigs" (ASCII)    32 B ─┐
Label     "PQHSIG-" and the algorithm's name                 ─┤
len(ctx)  length of ctx, one byte (ctx ≤ 255 B)          1 B ─┼─► M'
ctx       the application's context string          0–255 B ─┤
PH(M)     the message hashed with PH (SHA-512)          64 B ─┘

for each component i, in order:
    σᵢ = Signᵢ(skᵢ, M', ctx = Label)    if the component accepts a context (CTX_STR)
    σᵢ = Signᵢ(skᵢ, M')                 otherwise

signature = len(σ₁) ‖ σ₁ ‖ … ‖ len(σₙ) ‖ σₙ
```

For ECDSA-P384-MLDSA65-MAYO-3-SHA512-PAR: σ₁ is ECDSA P-384 over M′ (which hashes M′ with
SHA-384), σ₂ is ML-DSA-65 over M′ with the label as context (pure ML-DSA, hedged), σ₃ is MAYO-3
over M′. Of the v1 components, ML-DSA and SLH-DSA accept a context; an algorithm without either,
such as ECDSA P-384 with a round 3 signature, binds the label only through M′, which every
component signs.

Verification checks the length fields, rebuilds M′ and checks every component signature with
its public key, with the same context as for signing; the signature is valid only if all
succeed.

## Per-algorithm parameters

- `label` (bytes, `PREFIX_FREE`): "PQHSIG-" followed by the algorithm's name, e.g.
  "PQHSIG-ECDSA-P384-MLDSA65-MAYO-3-SHA512-PAR". It is part of M′, and the context of the
  components that accept one.
- `prehash` (hash): PH, the hash of the message in M′; SHA-512 for every shipped algorithm.

### What `PREFIX_FREE` means for the label

No label may be the beginning of another label of this construction, and no two labels may be
equal. For example, `PQHSIG-MLDSA65-MAYO-3` is refused, because the shipped label
`PQHSIG-MLDSA65-MAYO-3-SHA512-PAR` begins with it; `PQHSIG-MLDSA65-MAYO-3-SHA512-PAR-X` is refused
for the same reason the other way round.

Why: in M′, nothing marks where the label ends, and the byte after it is len(ctx), chosen by the
caller. Take two labels `AB` and `ABC`. The second has the letter `C`, the byte 67, where the
first has len(ctx). With a 67-byte context made of the byte 66 and then 66 more bytes, the first
algorithm signs

```text
Prefix ‖ A B ‖ 67 ‖ 66 ‖ (66 bytes) ‖ SHA-512(M)
```

which is exactly what the second signs with those 66 bytes as its context:

```text
Prefix ‖ A B C ‖ 66 ‖ (66 bytes) ‖ SHA-512(M)
```

The signatures of the components that take no context, inside a signature of the first
algorithm, would then also be valid inside a signature of the second (those that take the label
as context would not, since the labels differ). Requiring the labels to differ (`UNIQUE`) does not
stop this, since `AB` and `ABC` differ; `PREFIX_FREE` does.

`scripts/generate.py` compares every pair of labels of the construction and, for a label that
begins another, stops with an error such as:

```text
generate.py: error: algorithms.yml: composite_parallel_rfc9955: the label of 'MY-TEST'
("PQHSIG-MLDSA65-MAYO-3") is the beginning of the label of 'MLDSA65-MAYO-3-SHA512-PAR'
("PQHSIG-MLDSA65-MAYO-3-SHA512-PAR").
  composite_parallel_rfc9955 declares its label PREFIX_FREE: no label may be the beginning of
  another label of the construction. […]
  Choose a label for 'MY-TEST' that neither begins another label of composite_parallel_rfc9955
  nor begins with one (docs/DESIGN.md, section 12.2).
```

## Defining new algorithms

Allowed, and the only way to have algorithms: a definition gives `name`, `components` (at least
two signature components, at least one of them PQ, none twice, in the order they take in every
value), a `label` and a `prehash`. The name lists the components in order, then the prehash, then
`-PAR`; the label is "PQHSIG-" and the name. The label must not begin another label of the
construction, nor begin with one (see above); the generator checks it. A label that a component
takes as its context has at most 255 bytes (FIPS 204, FIPS 205); this is checked at run time,
where a longer label makes every signature and verification fail (`PQH_ERROR`).

## Input validation

- **Signing.** A context longer than 255 bytes is rejected (`PQH_ERR_INVALID_ARG`, by
  `PQH_SIG_sign`). The components sign in order; a failure of any returns `PQH_ERROR`, with the
  signature buffer cleansed.
- **Verification.** A context longer than 255 bytes is an error (`PQH_ERR_INVALID_ARG`). The
  length fields are checked strictly before any computation, and the signature fails
  (`PQH_ERR_VERIFY`) if a length field does not fit in what remains, a length is outside its
  component's signature lengths, or bytes follow the last component signature. Each component
  then checks its own part: ML-DSA and the round 3 signatures their encodings, ECDSA the DER
  encoding and the ranges of r and s. All components are always verified.

## Encoding capacities

The public key, private key and signature are flat byte strings. No ASN.1 structure, OID or
PKCS #8 form is defined for them.

## Security notes

- The composite is unforgeable (EUF-CMA) if at least one component is and PH is
  collision-resistant (C_∥, eprint 2017/460). It is not strongly unforgeable: ECDSA signatures
  are malleable, and a component signature of one composite signature can be paired with the
  others of another signature of the same message and context.
- Non-separability (RFC 9955): M′ starts with the construction's prefix and contains the label,
  and the components that accept a context sign with the label as context. A component signature
  therefore does not verify as a stand-alone signature of the message, nor within another
  algorithm, nor in a composite with fewer components. The prefix differs from RFC 10073's and
  from composite_nested_rfc9955's.
- The length fields are public and fixed by the component signatures; they add no secret, and
  allow variable-length components in any position.
- Component keys must never be reused outside the composite or in another composite; key
  generation always creates all of them.
- The round 3 signatures are candidates, not standards; their parameters may change (TODO item
  26).
- An algorithm whose only PQ components are round 3 candidates, such as ECDSA P-384 with a round
  3 signature, has no standardised PQ component: against a quantum adversary it is only as strong
  as those candidates, and it falls back to its classical components if they are broken.

## Deviations and limitations

- Not interoperable: no other implementation defines these algorithms.
- The shipped algorithms are not available with `PQH_PQ_BACKEND=openssl` (see Slots).
- Signing is randomised (hedged ML-DSA, random ECDSA nonces, and the round 3 schemes' own
  randomness), so there are no published known-answer vectors; pqhybrid's own regression known
  answers, outputs from the deterministic test mode committed for every algorithm, take their
  place (docs/DESIGN.md, section 15.2).

## Testing

No published vectors exist. `tests/hybrid/test_sig_algs.c` checks every algorithm against sizes
written from the components' specifications; round trips with contexts of 0, 16 and 255 bytes and
the rejection of 256; M′ rebuilt independently, the signature split independently by its length
fields, and each component signature verified on its own over M′ (ML-DSA with the label as context,
and not without it); rejection of another message or context, a changed byte in each component
signature, each length field one more or one less or with its highest byte changed, a truncated or
extended signature, a component signature taken from another key pair's signature, and two
component signatures swapped; that the first component signature taken from another signature of
the same message under the same key still verifies, which composite_nested_rfc9955 rejects; and the
byte layouts. `tests/hybrid/test_composite_parallel_rfc9955.c` runs the construction directly on
four components that no shipped algorithm has (ECDSA P-256, ECDSA P-384, Ed25519 and ML-DSA-65): a
round trip, the length fields, and a changed byte in each component signature rejected. With
`PQH_TEST_QUICK` (Valgrind), which checks the construction code rather than the components, one
algorithm runs per configuration: the same components' kinds in order (role, context string,
variable signature length, ML-DSA, ECDSA or another family), the first without FAEST, SQIsign,
MQOM or SDitH, which are slow (docs/DESIGN.md, section 15.4). The components themselves are tested
by their own vectors (docs/DESIGN.md, section 15.2).

Every algorithm also has regression known answers (`tests/hybrid/test_regression_kats.c`,
docs/DESIGN.md, section 15.2): its outputs from the deterministic test mode, committed in
`tests/kat_regression/sig/composite_parallel_rfc9955.rsp`. The test checks that the committed signature verifies, and not with a bit flipped,
and that the committed seed gives the same outputs again.

## Algorithms

<!-- BEGIN GENERATED ALGORITHMS -->
Algorithms of this construction shipped by pqhybrid 0.1.0 (sizes in bytes):

| Algorithm | Standard | Public key | Secret key | Signature (max) | Context string (max) |
|---|---|---|---|---|---|
| MLDSA65-MAYO-3-SHA512-PAR | no | 4938 | 4064 | 3998 | 255 |
| MLDSA65-SNOVA_III_K-SHA512-PAR | no | 2864 | 4128 | 4005 | 255 |
| MLDSA65-OV-III-pkc-skc-SHA512-PAR | no | 191184 | 4064 | 3526 | 255 |
| MLDSA65-QRUOV-3q31L10-shake-SHA512-PAR | no | 36343 | 4064 | 3960 | 255 |
| MLDSA65-SQIsign-p500-27-SHA512-PAR | no | 2081 | 4449 | 3623 | 255 |
| MLDSA65-FAEST-EM-192S-SHA512-PAR | no | 2000 | 4080 | 11191 | 255 |
| MLDSA65-mqom3_cat3_gf2_shorter_ct-SHA512-PAR | no | 2030 | 4140 | 9249 | 255 |
| MLDSA65-SDitH3-L3-gf2-short-SHA512-PAR | no | 2050 | 4240 | 11801 | 255 |
| MLDSA87-MAYO-5-SHA512-PAR | no | 8146 | 4936 | 5599 | 255 |
| MLDSA87-SNOVA_V_K-SHA512-PAR | no | 3808 | 4992 | 5531 | 255 |
| MLDSA87-OV-V-pkc-skc-SHA512-PAR | no | 449584 | 4928 | 4910 | 255 |
| MLDSA87-QRUOV-5q31L10-shake-SHA512-PAR | no | 61108 | 4928 | 5442 | 255 |
| MLDSA87-SQIsign-p664-17-SHA512-PAR | no | 2761 | 5445 | 5041 | 255 |
| MLDSA87-FAEST-EM-256S-SHA512-PAR | no | 2656 | 4960 | 19189 | 255 |
| MLDSA87-mqom3_cat5_gf2_shorter_ct-SHA512-PAR | no | 2696 | 5040 | 15471 | 255 |
| MLDSA87-SDitH3-L5-gf2-short-SHA512-PAR | no | 2724 | 5171 | 19782 | 255 |
| ECDSA-P384-MLDSA65-MAYO-3-SHA512-PAR | no | 5035 | 4112 | 4106 | 255 |
| ECDSA-P384-MLDSA65-SNOVA_III_K-SHA512-PAR | no | 2961 | 4176 | 4113 | 255 |
| ECDSA-P384-MLDSA65-OV-III-pkc-skc-SHA512-PAR | no | 191281 | 4112 | 3634 | 255 |
| ECDSA-P384-MLDSA65-QRUOV-3q31L10-shake-SHA512-PAR | no | 36440 | 4112 | 4068 | 255 |
| ECDSA-P384-MLDSA65-SQIsign-p500-27-SHA512-PAR | no | 2178 | 4497 | 3731 | 255 |
| ECDSA-P384-MLDSA65-FAEST-EM-192S-SHA512-PAR | no | 2097 | 4128 | 11299 | 255 |
| ECDSA-P384-MLDSA65-mqom3_cat3_gf2_shorter_ct-SHA512-PAR | no | 2127 | 4188 | 9357 | 255 |
| ECDSA-P384-MLDSA65-SDitH3-L3-gf2-short-SHA512-PAR | no | 2147 | 4288 | 11909 | 255 |
| ECDSA-P384-MLDSA87-MAYO-5-SHA512-PAR | no | 8243 | 4984 | 5707 | 255 |
| ECDSA-P384-MLDSA87-SNOVA_V_K-SHA512-PAR | no | 3905 | 5040 | 5639 | 255 |
| ECDSA-P384-MLDSA87-OV-V-pkc-skc-SHA512-PAR | no | 449681 | 4976 | 5018 | 255 |
| ECDSA-P384-MLDSA87-QRUOV-5q31L10-shake-SHA512-PAR | no | 61205 | 4976 | 5550 | 255 |
| ECDSA-P384-MLDSA87-SQIsign-p664-17-SHA512-PAR | no | 2858 | 5493 | 5149 | 255 |
| ECDSA-P384-MLDSA87-FAEST-EM-256S-SHA512-PAR | no | 2753 | 5008 | 19297 | 255 |
| ECDSA-P384-MLDSA87-mqom3_cat5_gf2_shorter_ct-SHA512-PAR | no | 2793 | 5088 | 15579 | 255 |
| ECDSA-P384-MLDSA87-SDitH3-L5-gf2-short-SHA512-PAR | no | 2821 | 5219 | 19890 | 255 |
| ECDSA-P384-MAYO-3-SHA512-PAR | no | 3083 | 80 | 793 | 255 |
| ECDSA-P384-SNOVA_III_K-SHA512-PAR | no | 1009 | 144 | 800 | 255 |
| ECDSA-P384-OV-III-pkc-skc-SHA512-PAR | no | 189329 | 80 | 321 | 255 |
| ECDSA-P384-QRUOV-3q31L10-shake-SHA512-PAR | no | 34488 | 80 | 755 | 255 |
| ECDSA-P384-SQIsign-p500-27-SHA512-PAR | no | 226 | 465 | 418 | 255 |
| ECDSA-P384-FAEST-EM-192S-SHA512-PAR | no | 145 | 96 | 7986 | 255 |
| ECDSA-P384-mqom3_cat3_gf2_shorter_ct-SHA512-PAR | no | 175 | 156 | 6044 | 255 |
| ECDSA-P384-SDitH3-L3-gf2-short-SHA512-PAR | no | 195 | 256 | 8596 | 255 |
| ECDSA-P384-MAYO-5-SHA512-PAR | no | 5651 | 88 | 1076 | 255 |
| ECDSA-P384-SNOVA_V_K-SHA512-PAR | no | 1313 | 144 | 1008 | 255 |
| ECDSA-P384-OV-V-pkc-skc-SHA512-PAR | no | 447089 | 80 | 387 | 255 |
| ECDSA-P384-QRUOV-5q31L10-shake-SHA512-PAR | no | 58613 | 80 | 919 | 255 |
| ECDSA-P384-SQIsign-p664-17-SHA512-PAR | no | 266 | 597 | 518 | 255 |
| ECDSA-P384-FAEST-EM-256S-SHA512-PAR | no | 161 | 112 | 14666 | 255 |
| ECDSA-P384-mqom3_cat5_gf2_shorter_ct-SHA512-PAR | no | 201 | 192 | 10948 | 255 |
| ECDSA-P384-SDitH3-L5-gf2-short-SHA512-PAR | no | 229 | 323 | 15259 | 255 |
<!-- END GENERATED ALGORITHMS -->
