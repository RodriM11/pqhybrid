<!-- SPDX-License-Identifier: Apache-2.0 -->

# Key combiners

## Specification

None: pqhybrid defines these combiners. Two families:

- **SP 800-56C key derivation** over the concatenated secrets: NIST SP 800-227 (final,
  September 2025), Section 4.6, with the key-derivation methods of NIST SP 800-56C Rev. 2.
  [SP 800-227](https://doi.org/10.6028/NIST.SP.800-227)
- **PRF-then-XOR**: the core functions of Section 5 of F. Giacon, F. Heuer and B. Poettering,
  "KEM Combiners", PKC 2018 (GHP18). [eprint 2018/024](https://eprint.iacr.org/2018/024)

Status: pqhybrid-defined. The exact encodings below are pqhybrid's instances of these, so they
interoperate only with implementations that adopt the same definitions.

## Overview

A raw-secret algorithm (`raw_shared_secret = 1`: rfc10024, tls_mlkem_x448_04, tls_hqckem_03,
rfc9954) returns the concatenation of its components' secrets, K₁ ‖ … ‖ Kₙ, as TLS 1.3 expects.
Outside TLS, that secret must go through a combiner. `PQH_KEM_new_with_combiner()` gives an
object whose `encaps` and `decaps` output the combined key instead (docs/DESIGN.md,
section 6.4).

Every combiner computes k = W(K₁, …, Kₙ, c), where c = c₁ ‖ … ‖ cₙ is the algorithm's
ciphertext and W is what GHP18 calls the core function. This is GHP18's parallel combiner. Their
Theorem 1: if W is a split-key PRF, the combined KEM is IND-CCA as soon as one component is. A
split-key PRF is one that is a PRF as soon as any one of K₁, …, Kₙ is uniform and secret,
whatever the others are.

A W over the secrets alone loses IND-CCA. With their XOR combiner, K₁ ⊕ … ⊕ Kₙ, an attacker
takes the challenge ciphertext, replaces one component's part with a ciphertext it encapsulated
itself, and asks for its decapsulation. The answer differs from the challenge key only by keys
the attacker knows, so it recovers the challenge key (their Lemma 2). So every combiner takes the ciphertexts, and none is offered without them.

| Combiner | Family | Security (GHP18) |
|---|---|---|
| `SHA3-256-CT` | SP 800-56C | IND-CCA in the random oracle model (Lemma 6, Theorem 1) |
| `HKDF-SHA256-CT` | SP 800-56C | IND-CCA with HMAC as a random oracle |
| `KMAC256-CT` | SP 800-56C | IND-CCA with KMAC as a random oracle |
| `KMAC256-PRF-XOR-CT` | PRF-then-XOR | IND-CCA if KMAC256 is a PRF (Lemma 8, Theorem 1) |
| `HMAC-SHA256-PRF-XOR-CT` | PRF-then-XOR | IND-CCA if HMAC-SHA256 is a PRF (Lemma 8, Theorem 1) |
| `HMAC-SHA256-PRF-XOR-CT-OTHERS` | improved PRF-then-XOR | IND-CCA if HMAC-SHA256 is a PRF (Theorem 3) |

Choose an SP 800-56C combiner where SP 800-227 approval matters, and a PRF-then-XOR combiner for
a proof in the standard model.

## Combiner

Kᵢ and cᵢ are component i's secret and ciphertext, in the algorithm's wire order. Their lengths
are fixed per algorithm, so the concatenations are unambiguous. domain_sep is the combiner's
domain separator (Per-algorithm parameters). Every output is 32 bytes.

**SP 800-56C family**, over K = K₁ ‖ … ‖ Kₙ:

```text
SHA3-256-CT     SHA3-256(K ‖ c ‖ domain_sep)                                  one-step
HKDF-SHA256-CT  PRK = HKDF-Extract(salt = empty, K)                           two-step
                HKDF-Expand(PRK, info = c ‖ domain_sep, 32)
KMAC256-CT      KMAC256(key = K, data = c, L = 256, S = domain_sep)           one-step
```

**PRF-then-XOR family**, one PRF per component, keyed with that component's secret alone; the
outputs are XORed:

```text
KMAC256-PRF-XOR-CT             ⊕ᵢ KMAC256(key = Kᵢ, data = c, L = 256, S = domain_sep)
HMAC-SHA256-PRF-XOR-CT         ⊕ᵢ HMAC-SHA256(Kᵢ, c ‖ domain_sep)
HMAC-SHA256-PRF-XOR-CT-OTHERS  ⊕ᵢ HMAC-SHA256(Kᵢ, c₁ ‖ … ‖ cᵢ₋₁ ‖ cᵢ₊₁ ‖ … ‖ cₙ ‖ domain_sep)
```

The `-OTHERS` combiner is GHP18's improved PRF-then-XOR: the i-th PRF takes the ciphertexts of
the other components, not cᵢ. An example, X25519MLKEM768, whose wire order is ML-KEM-768, then
X25519:

```text
k = HMAC-SHA256(K_ML-KEM, c_X25519 ‖ domain_sep) ⊕ HMAC-SHA256(K_X25519, c_ML-KEM ‖ domain_sep)
```

The ML-KEM term hashes 32 bytes of ciphertext instead of 1120. Each ciphertext still reaches the
key through the other component's term.

## Per-algorithm parameters

The domain separator defaults to `"pqhybrid:" ‖ algorithm name ‖ ":" ‖ combiner name`, for
example `pqhybrid:X25519MLKEM768:SHA3-256-CT`, so it differs for each pair of algorithm and
combiner. The caller may give another one, including an empty one, to `PQH_KEM_new_with_combiner()`.
Nothing else varies per algorithm: each Kᵢ and cᵢ length comes from the algorithm's secret and
ciphertext layouts.

## Input validation

- `PQH_KEM_new_with_combiner()` refuses an algorithm that is not raw-secret, since its
  specification defines a combiner (LAMPS composite KEM, X-Wing, the CFRG hybrid KEMs), an unknown
  combiner name, and a domain separator
  longer than the combiner accepts: 512 bytes for `KMAC256-CT` and `KMAC256-PRF-XOR-CT` (the
  KMAC customisation string), no limit for the others.
- It also refuses an algorithm whose layouts do not give one fixed-length secret part and one
  fixed-length ciphertext part per component, adding up to the secret and the ciphertext. Every
  shipped raw-secret algorithm has them.
- The combiners take the construction's outputs as they are. Decapsulation failures and the
  components' own checks (point validation, all-zero shared secrets, implicit rejection) are
  those of the algorithm's construction.

## Security notes

- **SP 800-56C family.** GHP18's hash-based core function, H(K₁ ‖ … ‖ Kₙ, c), is a split-key PRF
  when H is a random oracle (Lemma 6). That covers `SHA3-256-CT` directly, and `HKDF-SHA256-CT`
  and `KMAC256-CT` with HMAC and KMAC modelled as random oracles. It does not hold in the standard
  model: a PRF keyed with K₁ ‖ … ‖ Kₙ need not stay one when only part of its key is secret
  (Lemma 7 gives a counterexample).
- **PRF-then-XOR.** W = F(K₁, c) ⊕ … ⊕ F(Kₙ, c) is a split-key PRF in the standard model when F
  is a PRF (Lemma 8). The term of the IND-CCA component is pseudorandom, and XORing it with the
  other terms, even ones an attacker can compute, keeps it so. F needs a uniform key only for that
  component; the other secrets, such as a Diffie-Hellman x-coordinate, need not be uniform. GHP18
  allows the same F for every component, so no component index is added to the PRF's input. Two
  components with equal secrets would cancel out, which happens only with negligible probability,
  since an algorithm never lists a component twice.
- **Improved PRF-then-XOR.** Leaving cᵢ out of the i-th PRF makes W no longer a split-key PRF
  (Lemma 9). The combined KEM is still IND-CCA when one component is IND-CCA and F is a PRF
  (Theorem 3), with a factor 2 in the bound.
- **Key lengths.** A PRF-then-XOR term is at most as strong as its key: FrodoKEM-976's 24-byte
  secret gives a 192-bit KMAC256 or HMAC-SHA256 key, matching that parameter set's category 3.
- **NIST SP 800-227.** The SP 800-56C combiners over all the secrets are SP 800-227's multi-secret
  KDF (equation 14), approved when at least one secret comes from an approved scheme. Which
  algorithms have one is noted in their construction documents. The PRF-then-XOR combiners are
  not SP 800-56C methods, so no algorithm is approved with them.
- **Binding.** No combiner takes the public keys, so the result has no binding guarantees for
  them (docs/DESIGN.md, section 21.3, item 14).

## Deviations and limitations

- GHP18's other core functions are not offered. XOR-then-PRF, F(K₁ ⊕ … ⊕ Kₙ, c), is not a
  split-key PRF in general (Lemma 3). The blockcipher chain, F(π_Kₙ(… π_K₁(0) …), c), needs a
  block cipher, which the symmetric layer does not provide (docs/DESIGN.md, section 21.3,
  item 27).
- `HMAC-SHA256-PRF-XOR-CT-OTHERS` has no KMAC counterpart: the symmetric layer's KMAC is one-shot,
  so leaving cᵢ out would mean copying the ciphertext.
- Combiners binding the encapsulation keys (`-CT-EK`) are deferred (docs/DESIGN.md, section 21.3,
  item 14).

## Testing

Known answers: `tests/vectors/combiners/<combiner>.rsp`, one file per combiner, run by
`tests/hybrid/test_combiner_vectors.c`. Each record gives the combiner's inputs and output:

- `algorithm`, which fixes the component lengths the combiner frames its inputs with;
- `ds`, the domain separator (`"pqhybrid:test:combiner"`);
- `raw`, the raw secret K = 01, 02, ...;
- `ct`, the ciphertext, byte i = (7i + 3) mod 256;
- `ss`, the combined secret, which the combiner applied to those inputs must give.

The values were computed independently with Python's `hashlib` and `hmac` and pycryptodome's
KMAC256, through two algorithms: X25519MLKEM768 (K 32 + 32 bytes, c 1088 + 32 bytes) and
HQCKEM192MLKEM768X25519 (K 32 + 32 + 32, c 8978 + 1088 + 32), so that the `-OTHERS` combiner also
leaves out a middle ciphertext. `HKDF-SHA256-CT` has a third record with a 40,000-byte domain
separator, longer than OpenSSL's HKDF accepts as info (32 KiB), which the combiner never passes
to it. A record whose algorithm is not in the build is skipped.

`tests/hybrid/test_key_combiners.c`:

- the six combiners listed, each with a 32-byte output;
- every raw-secret algorithm with every combiner: its component lengths add up to the
  algorithm's secret and ciphertext; encapsulation and decapsulation agree; the output is the
  combiner applied to the raw secret and the ciphertext; changing the first or last byte of any
  component's ciphertext changes the key; the default and a caller's domain separator;
- the refusals of Input validation.

Regression KATs per algorithm and combiner need the deterministic test mode (docs/DESIGN.md,
section 21.3, item 20).
