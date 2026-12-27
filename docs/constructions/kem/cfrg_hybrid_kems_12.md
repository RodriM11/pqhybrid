<!-- SPDX-License-Identifier: Apache-2.0 -->

# CFRG hybrid KEMs (`cfrg_hybrid_kems_12`)

## Specification

[draft-irtf-cfrg-hybrid-kems-12](https://datatracker.ietf.org/doc/draft-irtf-cfrg-hybrid-kems/12/),
*Hybrid PQ/T Key Encapsulation Mechanisms*, CFRG research group Internet-Draft, July 2026.

## Overview

The draft defines generic PQ/T hybrid KEMs from a post-quantum KEM and a classical
Diffie-Hellman group. Of its four frameworks, this construction implements the two over a nominal
group: UG, with the universal combiner (section 5.3), and CG, with the C2PRI combiner (section
5.5). The draft defines no concrete instances. pqhybrid ships 16 algorithms: ML-KEM-768 or HQC-3
with X25519 or P-256, and ML-KEM-1024 or HQC-5 with X448 or P-384, each under UG and CG. Their
names are pqhybrid's: `<PQ>-<group>-<framework>`.

## Slots

| Slot | Type | Role | Family | Required flags | Presence |
|---|---|---|---|---|---|
| `pq` | KEM | PQ | any | `SEED_KEYGEN` with the seed format; `C2PRI` with the C2PRI combiner | required |
| `classical` | KEM | classical | XDH or ECDH (X25519, X448, P-256, P-384) | `PK_FROM_SK`, `ENCAPS_DERAND` | required |

## Encodings

The public key is ek_PQ ‖ ek_T and the ciphertext ct_PQ ‖ ct_T (section 5.2). The shared secret
is a single hash. The secret key depends on the key format:

- **Seed** (ML-KEM algorithms): the 64-byte seed, expanded into both component keys at every
  decapsulation. This is the draft's default format.
- **Expanded** (HQC algorithms): dk_PQ ‖ ek_PQ ‖ dk_T ‖ ek_T, the draft's alternative format
  (section 5.2). HQC in liboqs 0.17.0 has no key generation from a seed, so the seed format is not
  available for it.

Each diagram has one column per component, in wire order, and one row per value. Every part shows
its length and its byte range [first–last] within the value; the total is on the right.

<!-- BEGIN GENERATED LAYOUTS -->
```text
MLKEM768-X25519-UG
               ┌─ ML-KEM-768 ─────────────┬─ X25519 ─────────────────────┐
public key     │ ek_PQ  1184 B  [0–1183]  │ ek_T  32 B  [1184–1215]      │ = 1216 B
ciphertext     │ ct_PQ  1088 B  [0–1087]  │ ct_T  32 B  [1088–1119]      │ = 1120 B
shared secret  │ ss (SHA3-256, universal combiner)  32 B  [0–31]         │ = 32 B
secret key     │ seed (expanded into both component keys)  64 B  [0–63]  │ = 64 B
               └──────────────────────────┴──────────────────────────────┘

MLKEM768-P256-UG
               ┌─ ML-KEM-768 ─────────────┬─ ECDH-P256 ──────────────────┐
public key     │ ek_PQ  1184 B  [0–1183]  │ ek_T  65 B  [1184–1248]      │ = 1249 B
ciphertext     │ ct_PQ  1088 B  [0–1087]  │ ct_T  65 B  [1088–1152]      │ = 1153 B
shared secret  │ ss (SHA3-256, universal combiner)  32 B  [0–31]         │ = 32 B
secret key     │ seed (expanded into both component keys)  64 B  [0–63]  │ = 64 B
               └──────────────────────────┴──────────────────────────────┘

HQC3-X25519-UG
               ┌─ HQC-3 ───────────────────────────┬─ X25519 ─────────────────────────┐
public key     │ ek_PQ  4514 B  [0–4513]           │ ek_T  32 B  [4514–4545]          │ = 4546 B
ciphertext     │ ct_PQ  8978 B  [0–8977]           │ ct_T  32 B  [8978–9009]          │ = 9010 B
shared secret  │ ss (SHA3-256, universal combiner)  32 B  [0–31]                      │ = 32 B
secret key *   │ dk_PQ || ek_PQ  4546 B  [0–4545]  │ dk_T || ek_T  64 B  [4546–4609]  │ = 4610 B
               └───────────────────────────────────┴──────────────────────────────────┘

HQC3-P256-UG
               ┌─ HQC-3 ───────────────────────────┬─ ECDH-P256 ──────────────────────┐
public key     │ ek_PQ  4514 B  [0–4513]           │ ek_T  65 B  [4514–4578]          │ = 4579 B
ciphertext     │ ct_PQ  8978 B  [0–8977]           │ ct_T  65 B  [8978–9042]          │ = 9043 B
shared secret  │ ss (SHA3-256, universal combiner)  32 B  [0–31]                      │ = 32 B
secret key *   │ dk_PQ || ek_PQ  4546 B  [0–4545]  │ dk_T || ek_T  97 B  [4546–4642]  │ = 4643 B
               └───────────────────────────────────┴──────────────────────────────────┘

MLKEM1024-X448-UG
               ┌─ ML-KEM-1024 ────────────┬─ X448 ───────────────────────┐
public key     │ ek_PQ  1568 B  [0–1567]  │ ek_T  56 B  [1568–1623]      │ = 1624 B
ciphertext     │ ct_PQ  1568 B  [0–1567]  │ ct_T  56 B  [1568–1623]      │ = 1624 B
shared secret  │ ss (SHA3-256, universal combiner)  32 B  [0–31]         │ = 32 B
secret key     │ seed (expanded into both component keys)  64 B  [0–63]  │ = 64 B
               └──────────────────────────┴──────────────────────────────┘

MLKEM1024-P384-UG
               ┌─ ML-KEM-1024 ────────────┬─ ECDH-P384 ──────────────────┐
public key     │ ek_PQ  1568 B  [0–1567]  │ ek_T  97 B  [1568–1664]      │ = 1665 B
ciphertext     │ ct_PQ  1568 B  [0–1567]  │ ct_T  97 B  [1568–1664]      │ = 1665 B
shared secret  │ ss (SHA3-256, universal combiner)  32 B  [0–31]         │ = 32 B
secret key     │ seed (expanded into both component keys)  64 B  [0–63]  │ = 64 B
               └──────────────────────────┴──────────────────────────────┘

HQC5-X448-UG
               ┌─ HQC-5 ───────────────────────────┬─ X448 ────────────────────────────┐
public key     │ ek_PQ  7237 B  [0–7236]           │ ek_T  56 B  [7237–7292]           │ = 7293 B
ciphertext     │ ct_PQ  14421 B  [0–14420]         │ ct_T  56 B  [14421–14476]         │ = 14477 B
shared secret  │ ss (SHA3-256, universal combiner)  32 B  [0–31]                       │ = 32 B
secret key *   │ dk_PQ || ek_PQ  7269 B  [0–7268]  │ dk_T || ek_T  112 B  [7269–7380]  │ = 7381 B
               └───────────────────────────────────┴───────────────────────────────────┘

HQC5-P384-UG
               ┌─ HQC-5 ───────────────────────────┬─ ECDH-P384 ───────────────────────┐
public key     │ ek_PQ  7237 B  [0–7236]           │ ek_T  97 B  [7237–7333]           │ = 7334 B
ciphertext     │ ct_PQ  14421 B  [0–14420]         │ ct_T  97 B  [14421–14517]         │ = 14518 B
shared secret  │ ss (SHA3-256, universal combiner)  32 B  [0–31]                       │ = 32 B
secret key *   │ dk_PQ || ek_PQ  7269 B  [0–7268]  │ dk_T || ek_T  145 B  [7269–7413]  │ = 7414 B
               └───────────────────────────────────┴───────────────────────────────────┘

MLKEM768-X25519-CG
               ┌─ ML-KEM-768 ─────────────┬─ X25519 ─────────────────────┐
public key     │ ek_PQ  1184 B  [0–1183]  │ ek_T  32 B  [1184–1215]      │ = 1216 B
ciphertext     │ ct_PQ  1088 B  [0–1087]  │ ct_T  32 B  [1088–1119]      │ = 1120 B
shared secret  │ ss (SHA3-256, C2PRI combiner)  32 B  [0–31]             │ = 32 B
secret key     │ seed (expanded into both component keys)  64 B  [0–63]  │ = 64 B
               └──────────────────────────┴──────────────────────────────┘

MLKEM768-P256-CG
               ┌─ ML-KEM-768 ─────────────┬─ ECDH-P256 ──────────────────┐
public key     │ ek_PQ  1184 B  [0–1183]  │ ek_T  65 B  [1184–1248]      │ = 1249 B
ciphertext     │ ct_PQ  1088 B  [0–1087]  │ ct_T  65 B  [1088–1152]      │ = 1153 B
shared secret  │ ss (SHA3-256, C2PRI combiner)  32 B  [0–31]             │ = 32 B
secret key     │ seed (expanded into both component keys)  64 B  [0–63]  │ = 64 B
               └──────────────────────────┴──────────────────────────────┘

HQC3-X25519-CG
               ┌─ HQC-3 ───────────────────────────┬─ X25519 ─────────────────────────┐
public key     │ ek_PQ  4514 B  [0–4513]           │ ek_T  32 B  [4514–4545]          │ = 4546 B
ciphertext     │ ct_PQ  8978 B  [0–8977]           │ ct_T  32 B  [8978–9009]          │ = 9010 B
shared secret  │ ss (SHA3-256, C2PRI combiner)  32 B  [0–31]                          │ = 32 B
secret key *   │ dk_PQ || ek_PQ  4546 B  [0–4545]  │ dk_T || ek_T  64 B  [4546–4609]  │ = 4610 B
               └───────────────────────────────────┴──────────────────────────────────┘

HQC3-P256-CG
               ┌─ HQC-3 ───────────────────────────┬─ ECDH-P256 ──────────────────────┐
public key     │ ek_PQ  4514 B  [0–4513]           │ ek_T  65 B  [4514–4578]          │ = 4579 B
ciphertext     │ ct_PQ  8978 B  [0–8977]           │ ct_T  65 B  [8978–9042]          │ = 9043 B
shared secret  │ ss (SHA3-256, C2PRI combiner)  32 B  [0–31]                          │ = 32 B
secret key *   │ dk_PQ || ek_PQ  4546 B  [0–4545]  │ dk_T || ek_T  97 B  [4546–4642]  │ = 4643 B
               └───────────────────────────────────┴──────────────────────────────────┘

MLKEM1024-X448-CG
               ┌─ ML-KEM-1024 ────────────┬─ X448 ───────────────────────┐
public key     │ ek_PQ  1568 B  [0–1567]  │ ek_T  56 B  [1568–1623]      │ = 1624 B
ciphertext     │ ct_PQ  1568 B  [0–1567]  │ ct_T  56 B  [1568–1623]      │ = 1624 B
shared secret  │ ss (SHA3-256, C2PRI combiner)  32 B  [0–31]             │ = 32 B
secret key     │ seed (expanded into both component keys)  64 B  [0–63]  │ = 64 B
               └──────────────────────────┴──────────────────────────────┘

MLKEM1024-P384-CG
               ┌─ ML-KEM-1024 ────────────┬─ ECDH-P384 ──────────────────┐
public key     │ ek_PQ  1568 B  [0–1567]  │ ek_T  97 B  [1568–1664]      │ = 1665 B
ciphertext     │ ct_PQ  1568 B  [0–1567]  │ ct_T  97 B  [1568–1664]      │ = 1665 B
shared secret  │ ss (SHA3-256, C2PRI combiner)  32 B  [0–31]             │ = 32 B
secret key     │ seed (expanded into both component keys)  64 B  [0–63]  │ = 64 B
               └──────────────────────────┴──────────────────────────────┘

HQC5-X448-CG
               ┌─ HQC-5 ───────────────────────────┬─ X448 ────────────────────────────┐
public key     │ ek_PQ  7237 B  [0–7236]           │ ek_T  56 B  [7237–7292]           │ = 7293 B
ciphertext     │ ct_PQ  14421 B  [0–14420]         │ ct_T  56 B  [14421–14476]         │ = 14477 B
shared secret  │ ss (SHA3-256, C2PRI combiner)  32 B  [0–31]                           │ = 32 B
secret key *   │ dk_PQ || ek_PQ  7269 B  [0–7268]  │ dk_T || ek_T  112 B  [7269–7380]  │ = 7381 B
               └───────────────────────────────────┴───────────────────────────────────┘

HQC5-P384-CG
               ┌─ HQC-5 ───────────────────────────┬─ ECDH-P384 ───────────────────────┐
public key     │ ek_PQ  7237 B  [0–7236]           │ ek_T  97 B  [7237–7333]           │ = 7334 B
ciphertext     │ ct_PQ  14421 B  [0–14420]         │ ct_T  97 B  [14421–14517]         │ = 14518 B
shared secret  │ ss (SHA3-256, C2PRI combiner)  32 B  [0–31]                           │ = 32 B
secret key *   │ dk_PQ || ek_PQ  7269 B  [0–7268]  │ dk_T || ek_T  145 B  [7269–7413]  │ = 7414 B
               └───────────────────────────────────┴───────────────────────────────────┘
* pqhybrid-defined
```
<!-- END GENERATED LAYOUTS -->

ML-KEM keys and ciphertexts are encoded as in FIPS 203 and HQC ones as in liboqs 0.17.0. X25519
and X448 values are RFC 7748 strings. P-256 and P-384 public keys and ciphertexts are
uncompressed SEC 1 points, private keys big-endian scalars, and the shared secret is the
x-coordinate.

## Combiner

### PRG and KDF

The draft fixes neither (sections 4.3 and 4.4). pqhybrid uses SHA-3 for both, as X-Wing does:

- **PRG: SHAKE256**, with 96 bytes of output (PRG.Nout = KEM_PQ.Nseed + Group_T.Nseed = 64 + 32).
  The draft requires a secure pseudorandom generator and names XOFs such as SHAKE256 (sections 4.3
  and 6.1.6).
- **KDF: SHA3-256**, with 32 bytes of output (KDF.Nout = KEM_H.Nss = min(32, Group_T.Nss) = 32).
  The draft requires a KDF indifferentiable from a random oracle and collision resistant (section
  6.1.5). Sponge-based SHA-3 is indifferentiable, to 256 bits for SHA3-256 (capacity 512 bits).
  Every input has a fixed length within an algorithm except the label, which comes last, so the
  labels being suffix-free keeps the inputs of different algorithms apart (section 6.5.1).
- **Security level.** The draft says the KDF SHOULD be at least as strong as the strongest
  component (section 6.1.5). SHA3-256 gives 256-bit preimage resistance, enough for the level-5
  algorithms. Its collision resistance, like that of any 32-byte output, is 128 bits, which bounds
  the binding properties of every algorithm here at 128 bits. A higher bound would need a longer
  shared secret than the draft's Nss.

### The two combiners

The draft defines two combiners over the KDF (section 5.1.3). UG uses the first and CG the second:

```text
UniversalCombiner(ss_PQ, ss_T, ct_PQ, ct_T, ek_PQ, ek_T, label)
    = KDF(ss_PQ ‖ ss_T ‖ ct_PQ ‖ ct_T ‖ ek_PQ ‖ ek_T ‖ label)

C2PRICombiner(ss_PQ, ss_T, ct_T, ek_T, label)
    = KDF(ss_PQ ‖ ss_T ‖ ct_T ‖ ek_T ‖ label)
```

- **UniversalCombiner** hashes both components' ciphertexts and encapsulation keys, and asks
  nothing of the PQ KEM beyond IND-CCA. The hybrid is IND-CCA against a quantum attacker if
  KEM_PQ is IND-CCA, and against a classical attacker if SDH holds in the group (sections 6.2.1
  and 6.4.1), with the KDF modelled as a random oracle.
- **C2PRICombiner** leaves out ct_PQ and ek_PQ. Against a classical attacker, the hybrid's
  security then also needs KEM_PQ to be ciphertext second-preimage resistant (C2PRI, sections
  6.1.2 and 6.2.1), which is why CG requires the `C2PRI` flag. In exchange, every encapsulation
  and decapsulation hashes ct_PQ and ek_PQ less: 2272 bytes for ML-KEM-768, 21,658 for HQC-5.

### Key generation

Seed format: the seed is expanded into both component keys (expandDecapsKeyG, section 5.1.1):

```text
seed (64 B) ─► SHAKE256(seed, 96) ─┬─ [0–63]   seed_PQ ─► KEM_PQ.DeriveKeyPair(seed_PQ) ─► ek_PQ, dk_PQ
                                   └─ [64–95]  seed_T  ─► RandomScalar(seed_T)         ─► dk_T
                                                          ek_T = pk_from_sk(dk_T)
```

Expanded format: the PQ key pair comes from the PQ component's key generation (HQC has no
derivation from a given seed, see Encodings), and the group key pair from
RandomScalar(random(32)), as in the seed format but with a fresh seed_T.

RandomScalar(seed_T) is defined by pqhybrid (see Deviations). It reads Nsk-byte blocks from
SHAKE256("pqhybrid:RandomScalar:" ‖ component name ‖ seed_T), where the component name is
`X25519`, `X448`, `ECDH-P256` or `ECDH-P384`, and Nsk is 32, 56, 32 or 48:

- X25519, X448: the first block is the private key, as in X-Wing.
- P-256, P-384: the first block c, read as a big-endian integer, with 1 ≤ c < n. After 256
  blocks out of range the derivation fails (`PQH_ERROR`). For both curves that happens with
  probability below 2^-8000.

### Encapsulation and decapsulation

As in sections 5.1.1 (prepareEncapsG), 5.3 and 5.5:

```text
encapsulation:  (ss_PQ, ct_PQ) = KEM_PQ.Encaps(ek_PQ)
                sk_E = RandomScalar(random(32)),  ct_T = sk_E·G,  ss_T = sk_E·ek_T
decapsulation:  ss_PQ = KEM_PQ.Decaps(dk_PQ, ct_PQ)
                ss_T = dk_T·ct_T
```

ct_T and ss_T come from the classical component's derandomised encapsulation to ek_T, with
sk_E as its randomness (`encaps_derand`, which for XDH and ECDH takes the ephemeral private key
as its coins). RandomScalar draws only sk_E; the component computes ct_T.
The shared secret is the algorithm's combiner, SHA3-256 over these inputs in this order:

```text
                                   UG (universal)   CG (C2PRI)
ss_PQ    PQ shared secret                ✓              ✓
ss_T     group shared secret             ✓              ✓
ct_PQ    PQ ciphertext                   ✓              –
ct_T     group ciphertext                ✓              ✓        ─► SHA3-256 ─► ss (32 B)
ek_PQ    PQ encapsulation key            ✓              –
ek_T     group public key                ✓              ✓
label    "pqhybrid:cfrg-hybrid-kems-12:" ‖ algorithm name
```

## Per-algorithm parameters

- `label` (bytes, suffix-free across all algorithms of the construction): the combiner's label.
  The shipped algorithms use "pqhybrid:cfrg-hybrid-kems-12:" followed by the algorithm name.
- `combiner` (`UNIVERSAL` or `C2PRI`): UG or CG. `C2PRI` requires a PQ component with the `C2PRI`
  flag.
- `key_format` (`SEED` or `EXPANDED`): the secret key format. `SEED` requires a PQ component with
  `SEED_KEYGEN`.

## Defining new algorithms

Allowed: a definition gives `name`, `components` (a PQ KEM and one of X25519, X448, ECDH-P256 and
ECDH-P384, in that order), `label`, `combiner` and `key_format`. `scripts/generate.py` rejects a
label that is a suffix of another algorithm's label of the construction, or that has one as a
suffix (section 6.5.1), and a `combiner` or `key_format` the PQ component's flags do not allow.
Defined algorithms have `standard = 0`. A new group needs a RandomScalar definition in
`src/kem/cfrg_hybrid_kems_12/random_scalar.c` first.

## Input validation

- **Encapsulation.** The PQ component's encapsulation key check runs (FIPS 203, section 7.2, for
  ML-KEM; see DESIGN.md, section 7.4, for HQC). P-256 and P-384 public keys must be points on the
  curve, and an X25519 or X448 public key giving an all-zero secret is rejected (`PQH_ERROR`).
- **Decapsulation.** The PQ component rejects implicitly. A group ciphertext that is not a valid
  point, or gives an all-zero XDH secret, is rejected (`PQH_ERROR`). With the expanded format, the
  key parts are used as stored: ek_PQ and ek_T are not checked against dk_PQ and dk_T. Lengths are
  those of the algorithm object.

## Encoding capacities

The draft defines no X.509 or other encodings. DER/PEM wrapping is not provided.

## Security notes

- UG binds both ciphertexts and both public keys. CG leaves out ct_PQ and ek_PQ, which relies on
  the PQ KEM being ciphertext second-preimage resistant (C2PRI, section 6.1.2). That is shown for
  ML-KEM [XWING] and for HQC ([CHH_25], "Starfighters — on the general applicability of
  X-Wing").
- With the seed format the shared secret is MAL-BIND-P-Q. With the expanded format it is
  LEAK-BIND-P-Q (section 5.2): a malicious key holder can store an ek_PQ or ek_T that does not
  belong to its dk_PQ or dk_T.
- With the seed format, every decapsulation re-expands the seed. That costs one PQ key generation
  and one or more scalar multiplications.

## Deviations and limitations

- **RandomScalar (pqhybrid-defined).** The draft leaves RandomScalar to the group's definition
  (section 4.2) and names no instances, so the derivation above is pqhybrid's own. Other
  implementations of the draft will derive different keys from the same seed. Like the
  algorithms and their labels, it is not interoperable beyond pqhybrid until the CFRG or another
  document fixes instances.
- **Seed sizes.** The seed is 64 bytes, the recommended KEM_H.Nseed = max(64, Group_T.Nseed)
  (section 5). X-Wing's seed is 32 bytes. seed_T is 32 bytes for every group.
- **All-zero XDH output (deliberate).** An X25519 or X448 ciphertext or public key giving an
  all-zero shared secret is rejected, as everywhere in pqhybrid (DESIGN.md, section 7.2; RFC
  7748, section 6.1). The draft combines it. The check depends only on public values, and honestly
  generated keys and ciphertexts never trigger it.
- **No derandomised encapsulation.** Ciphertexts cannot be reproduced from randomness, only
  decapsulated (DESIGN.md, section 21.3, item 2).
- The UK and CK frameworks (a classical KEM rather than a group) are not implemented.

## Testing

The draft has no test vectors. `scripts/vectors/cfrg_hybrid_kems_12.py` computes known answers
from the draft's definitions, independently of the C code: ML-KEM with kyber-py (checked against
the NIST ACVP vectors), the groups with pyca/cryptography, SHAKE256 and SHA3-256 with hashlib.

- `tests/vectors/kem/cfrg_hybrid_kems_12/*.rsp` (the ML-KEM algorithms) are run by
  `tests/hybrid/test_kem_vectors.c`: decapsulating each vector's ciphertext with its seed must
  give its shared secret, and a fresh encapsulation to its public key must decapsulate.
- `tests/hybrid/test_cfrg_hybrid_kems_12.c` checks RandomScalar against
  `tests/vectors/random_scalar/random_scalar.rsp`. It also checks the rejection path with crafted
  blocks: 0, n and values above n are skipped, and 256 blocks out of range give `PQH_ERROR` with
  the private key cleansed. For all 16 algorithms, HQC included, it checks through the public API
  that the secret key holds the component keys of the public key, and that the shared secret is
  SHA3-256 over the combiner's inputs, computed from the components' own decapsulations.
- Sizes, layouts, tampering and the ML-KEM key check are covered by
  `tests/hybrid/test_kem_algs.c`.

Every algorithm also has regression known answers (`tests/hybrid/test_regression_kats.c`,
docs/DESIGN.md, section 15.2): its outputs from the deterministic test mode, committed in
`tests/kat_regression/kem/cfrg_hybrid_kems_12.rsp`. The test checks that the committed ciphertext decapsulates to the committed shared secret,
and that the committed seed gives the same outputs again.

## Algorithms

<!-- BEGIN GENERATED ALGORITHMS -->
Algorithms of this construction shipped by pqhybrid 0.1.0 (sizes in bytes):

| Algorithm | Standard | Public key | Secret key | Ciphertext | Shared secret | Raw secret |
|---|---|---|---|---|---|---|
| MLKEM768-X25519-UG | no | 1216 | 64 | 1120 | 32 | no |
| MLKEM768-P256-UG | no | 1249 | 64 | 1153 | 32 | no |
| HQC3-X25519-UG | no | 4546 | 4610 | 9010 | 32 | no |
| HQC3-P256-UG | no | 4579 | 4643 | 9043 | 32 | no |
| MLKEM1024-X448-UG | no | 1624 | 64 | 1624 | 32 | no |
| MLKEM1024-P384-UG | no | 1665 | 64 | 1665 | 32 | no |
| HQC5-X448-UG | no | 7293 | 7381 | 14477 | 32 | no |
| HQC5-P384-UG | no | 7334 | 7414 | 14518 | 32 | no |
| MLKEM768-X25519-CG | no | 1216 | 64 | 1120 | 32 | no |
| MLKEM768-P256-CG | no | 1249 | 64 | 1153 | 32 | no |
| HQC3-X25519-CG | no | 4546 | 4610 | 9010 | 32 | no |
| HQC3-P256-CG | no | 4579 | 4643 | 9043 | 32 | no |
| MLKEM1024-X448-CG | no | 1624 | 64 | 1624 | 32 | no |
| MLKEM1024-P384-CG | no | 1665 | 64 | 1665 | 32 | no |
| HQC5-X448-CG | no | 7293 | 7381 | 14477 | 32 | no |
| HQC5-P384-CG | no | 7334 | 7414 | 14518 | 32 | no |
<!-- END GENERATED ALGORITHMS -->
