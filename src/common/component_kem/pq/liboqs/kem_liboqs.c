/* SPDX-License-Identifier: Apache-2.0 */

/* KEM components through liboqs >= 0.17.0 (docs/DESIGN.md, sections 7.2 and 7.4): ML-KEM-512/
 * 768/1024 (FIPS 203; seed key generation through OQS_KEM_ml_kem_*_keypair_derand with d || z)
 * HQC-1/3/5, NTRU-HPS-2048-677/4096-821 and FrodoKEM-976/1344-AES (no seed key generation in
 * liboqs 0.17.0). liboqs's per-algorithm functions are called directly. All of them decapsulate
 * invalid ciphertexts by implicit rejection, so a decapsulation failure is an internal error, not
 * a property of the ciphertext. Compiled when
 * liboqs is the PQ backend, or for the interop tests (PQH_INTEROP_PQ); an entry exists only if
 * the installed liboqs enables the algorithm. */

#include "../../../backend/liboqs_helpers.h"
#include "../../component_kem.h"

#if defined(PQH_BUILD_PQ_LIBOQS)

/* liboqs's functions for one KEM. keypair_derand is NULL when liboqs has none. */
typedef struct {
    const char *name;
    OQS_STATUS (*keypair)(uint8_t *pk, uint8_t *sk);
    OQS_STATUS (*keypair_derand)(uint8_t *pk, uint8_t *sk, const uint8_t *seed);
    OQS_STATUS (*encaps)(uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    OQS_STATUS (*decaps)(uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
} LIBOQS_KEM;

/**
 * Generates a key pair.
 *
 * @param h liboqs's functions (LIBOQS_KEM)
 * @param[out] pk public key
 * @param[out] sk secret key
 * @return PQH_SUCCESS, or PQH_ERROR if liboqs fails.
 */
PQH_MAYBE_UNUSED static PQH_STATUS oqs_kem_keypair(const void *h, uint8_t *pk, uint8_t *sk) {
    const LIBOQS_KEM *k = h;
    OQS_STATUS st = k->keypair(pk, sk);

    return st == OQS_SUCCESS ? PQH_SUCCESS : PQH_LIBOQS_FAIL(k->name, "keypair", st);
}

/**
 * Derives a key pair from a seed (ML-KEM: d || z).
 *
 * @param h liboqs's functions (LIBOQS_KEM), with keypair_derand
 * @param[out] pk public key
 * @param[out] sk secret key
 * @param seed the seed, of the component's seed length
 * @return PQH_SUCCESS, or PQH_ERROR if liboqs fails.
 */
PQH_MAYBE_UNUSED static PQH_STATUS oqs_kem_keypair_from_seed(const void *h, uint8_t *pk,
                                                             uint8_t *sk, const uint8_t *seed) {
    const LIBOQS_KEM *k = h;
    OQS_STATUS st = k->keypair_derand(pk, sk, seed);

    return st == OQS_SUCCESS ? PQH_SUCCESS : PQH_LIBOQS_FAIL(k->name, "keypair_derand", st);
}

/**
 * Encapsulates to a public key.
 *
 * @param h liboqs's functions (LIBOQS_KEM)
 * @param[out] ct ciphertext
 * @param[out] ss shared secret
 * @param pk public key; ML-KEM rejects one failing the modulus check
 * @return PQH_SUCCESS, or PQH_ERROR if liboqs fails or rejects pk.
 */
PQH_MAYBE_UNUSED static PQH_STATUS oqs_kem_encaps(const void *h, uint8_t *ct, uint8_t *ss,
                                                  const uint8_t *pk) {
    const LIBOQS_KEM *k = h;
    OQS_STATUS st = k->encaps(ct, ss, pk);

    return st == OQS_SUCCESS ? PQH_SUCCESS : PQH_LIBOQS_REJECT(k->name, "encaps", st);
}

/**
 * Decapsulates a ciphertext (implicit rejection for invalid ones).
 *
 * @param h liboqs's functions (LIBOQS_KEM)
 * @param[out] ss shared secret
 * @param ct ciphertext
 * @param sk secret key; ML-KEM rejects one failing the hash check
 * @return PQH_SUCCESS, or PQH_ERROR if liboqs fails or rejects sk.
 */
PQH_MAYBE_UNUSED static PQH_STATUS oqs_kem_decaps(const void *h, uint8_t *ss, const uint8_t *ct,
                                                  const uint8_t *sk) {
    const LIBOQS_KEM *k = h;
    OQS_STATUS st = k->decaps(ss, ct, sk);

    return st == OQS_SUCCESS ? PQH_SUCCESS : PQH_LIBOQS_FAIL(k->name, "decaps", st);
}

/* One entry per component: in the build (or for interop) and enabled in the installed liboqs. */
/* The sizes liboqs reports are those of components.def (docs/DESIGN.md, section 15.2). */
#define PQH_LIBOQS_KEM_SIZES(id, oqs)                                                              \
    _Static_assert(OQS_KEM_##oqs##_length_public_key == PQH_COMP_PK_LEN_##id &&                    \
                       OQS_KEM_##oqs##_length_secret_key == PQH_COMP_SK_LEN_##id &&                \
                       OQS_KEM_##oqs##_length_ciphertext == PQH_COMP_CT_LEN_##id &&                \
                       OQS_KEM_##oqs##_length_shared_secret == PQH_COMP_SS_LEN_##id,               \
                   "liboqs sizes of " #id " differ from components.def");

#define PQH_LIBOQS_KEM_WITH_SEED(id, oqs, text)                                                    \
    _Static_assert(OQS_KEM_##oqs##_length_keypair_seed == PQH_COMP_SEED_LEN_##id,                  \
                   "liboqs seed length of " #id " differs from components.def");                   \
    static const LIBOQS_KEM oqs_##oqs = {                                                          \
        text,                                                                                      \
        OQS_KEM_##oqs##_keypair,                                                                   \
        OQS_KEM_##oqs##_keypair_derand,                                                            \
        OQS_KEM_##oqs##_encaps,                                                                    \
        OQS_KEM_##oqs##_decaps,                                                                    \
    };                                                                                             \
    PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_pq_liboqs_##oqs;                               \
    const PQH_COMP_KEM_IMPL pqh_pq_liboqs_##oqs = {                                                \
        oqs_kem_keypair, oqs_kem_keypair_from_seed, NULL, oqs_kem_encaps, NULL, oqs_kem_decaps,    \
        &oqs_##oqs,                                                                                \
    };
#define PQH_LIBOQS_KEM_NO_SEED(id, oqs, text)                                                      \
    static const LIBOQS_KEM oqs_##oqs = {                                                          \
        text, OQS_KEM_##oqs##_keypair, NULL, OQS_KEM_##oqs##_encaps, OQS_KEM_##oqs##_decaps,       \
    };                                                                                             \
    PQH_INTERNAL extern const PQH_COMP_KEM_IMPL pqh_pq_liboqs_##oqs;                               \
    const PQH_COMP_KEM_IMPL pqh_pq_liboqs_##oqs = {                                                \
        oqs_kem_keypair, NULL, NULL, oqs_kem_encaps, NULL, oqs_kem_decaps, &oqs_##oqs,             \
    };

#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_KEM_512)) &&                           \
    defined(OQS_ENABLE_KEM_ml_kem_512)
PQH_LIBOQS_KEM_WITH_SEED(ML_KEM_512, ml_kem_512, "ML-KEM-512")
PQH_LIBOQS_KEM_SIZES(ML_KEM_512, ml_kem_512)
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_KEM_768)) &&                           \
    defined(OQS_ENABLE_KEM_ml_kem_768)
PQH_LIBOQS_KEM_WITH_SEED(ML_KEM_768, ml_kem_768, "ML-KEM-768")
PQH_LIBOQS_KEM_SIZES(ML_KEM_768, ml_kem_768)
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_ML_KEM_1024)) &&                          \
    defined(OQS_ENABLE_KEM_ml_kem_1024)
PQH_LIBOQS_KEM_WITH_SEED(ML_KEM_1024, ml_kem_1024, "ML-KEM-1024")
PQH_LIBOQS_KEM_SIZES(ML_KEM_1024, ml_kem_1024)
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_HQC_1)) && defined(OQS_ENABLE_KEM_hqc_1)
PQH_LIBOQS_KEM_NO_SEED(HQC_1, hqc_1, "HQC-1")
PQH_LIBOQS_KEM_SIZES(HQC_1, hqc_1)
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_HQC_3)) && defined(OQS_ENABLE_KEM_hqc_3)
PQH_LIBOQS_KEM_NO_SEED(HQC_3, hqc_3, "HQC-3")
PQH_LIBOQS_KEM_SIZES(HQC_3, hqc_3)
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_HQC_5)) && defined(OQS_ENABLE_KEM_hqc_5)
PQH_LIBOQS_KEM_NO_SEED(HQC_5, hqc_5, "HQC-5")
PQH_LIBOQS_KEM_SIZES(HQC_5, hqc_5)
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_NTRU_HPS2048677)) &&                      \
    defined(OQS_ENABLE_KEM_ntru_hps2048677)
PQH_LIBOQS_KEM_NO_SEED(NTRU_HPS2048677, ntru_hps2048677, "NTRU-HPS-2048-677")
PQH_LIBOQS_KEM_SIZES(NTRU_HPS2048677, ntru_hps2048677)
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_NTRU_HPS4096821)) &&                      \
    defined(OQS_ENABLE_KEM_ntru_hps4096821)
PQH_LIBOQS_KEM_NO_SEED(NTRU_HPS4096821, ntru_hps4096821, "NTRU-HPS-4096-821")
PQH_LIBOQS_KEM_SIZES(NTRU_HPS4096821, ntru_hps4096821)
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_FRODOKEM_976_AES)) &&                     \
    defined(OQS_ENABLE_KEM_frodokem_976_aes)
PQH_LIBOQS_KEM_NO_SEED(FRODOKEM_976_AES, frodokem_976_aes, "FrodoKEM-976-AES")
PQH_LIBOQS_KEM_SIZES(FRODOKEM_976_AES, frodokem_976_aes)
#endif
#if (defined(PQH_INTEROP_PQ) || defined(PQH_COMP_ENABLED_FRODOKEM_1344_AES)) &&                    \
    defined(OQS_ENABLE_KEM_frodokem_1344_aes)
PQH_LIBOQS_KEM_NO_SEED(FRODOKEM_1344_AES, frodokem_1344_aes, "FrodoKEM-1344-AES")
PQH_LIBOQS_KEM_SIZES(FRODOKEM_1344_AES, frodokem_1344_aes)
#endif

#else
typedef int pqh_kem_liboqs_empty; /* ISO C forbids an empty translation unit */
#endif
