/* SPDX-License-Identifier: Apache-2.0 */

/* OpenSSL backend helpers (docs/DESIGN.md, sections 9.2-9.3, 13 and 13.1). Internal; not
 * installed.
 *
 * pqhybrid uses its own OSSL_LIB_CTX with the default provider loaded, created in PQH_init()
 * and freed in PQH_destroy(); the application's default context and providers are never used
 * or changed. Digest, MAC and KDF algorithm objects are fetched once, at initialisation.
 *
 * Error handling: OpenSSL records errors in a queue per thread, shared with the application.
 * Every backend function therefore starts with pqh_openssl_err_mark(), which marks the current
 * end of the calling thread's queue, and ends with pqh_openssl_err_pop() on success or
 * PQH_OPENSSL_FAIL() on failure. Both remove the errors recorded after the mark, so the
 * application's own entries are left untouched; on failure the most recent one is logged first
 * (component "backend/openssl", level ERROR). PQH_OPENSSL_REJECT() is used instead for input
 * the caller supplied and the operation rejected (an invalid signature or point): it logs at
 * DEBUG, since such input can come from a peer. The mark cannot be set once in PQH_init(): the
 * queue is per thread, and each call must delimit its own errors.
 *
 * The marks are compiled in only with PQH_OPENSSL_ERROR_MARKS (CMake option, ON by default).
 * Without it, mark and pop expand to nothing, failures are still logged (with the most recent
 * error in the queue, which may then be the application's), and OpenSSL's errors are left in
 * the thread's queue, as after a direct OpenSSL call, for the application to handle. */

#ifndef PQH_OPENSSL_HELPERS_H
#define PQH_OPENSSL_HELPERS_H

#include <openssl/core.h>
#include <openssl/opensslv.h>

/* Minimum version (openssl.def), passed by cmake/backends/openssl.cmake. The configure-time
 * check covers the installation found; this one the headers actually compiled with;
 * pqh_openssl_init() the library loaded at run time. */
#if !defined(PQH_OPENSSL_MIN_VERSION_NUMBER) || !defined(PQH_OPENSSL_MIN_VERSION_TEXT)
#error "PQH_OPENSSL_MIN_VERSION_NUMBER/TEXT not defined: build with CMake"
#endif
#if OPENSSL_VERSION_NUMBER < PQH_OPENSSL_MIN_VERSION_NUMBER
#error "pqhybrid requires OpenSSL 3.5 or later (headers of an older version are in use)"
#endif

#include <openssl/err.h>
#include <openssl/evp.h>

#include "../components/ec_scalar.h"
#include "../internal.h"

/* --- library context and prefetched objects --------------------------------------------- */

/**
 * Creates the library context and fetches the algorithm objects. Called only by PQH_init(),
 * under its lock and while the library is not initialised; returns PQH_SUCCESS at once if the
 * context already exists, so a second call creates nothing.
 *
 * @return PQH_SUCCESS; PQH_ERROR, with nothing created, if the libcrypto loaded at run time is
 *         older than the minimum version or if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_openssl_init(void);

/**
 * Frees everything pqh_openssl_init() created, in reverse order of creation. Safe to call again,
 * or after a failed initialisation.
 */
PQH_INTERNAL void pqh_openssl_cleanup(void);

/**
 * Test-only (docs/DESIGN.md, section 10.3): makes the next pqh_openssl_init() add a built-in
 * provider to the new library context, load it and make its RAND implementation the context's
 * DRBG type, before anything uses the context, so that every OpenSSL operation of pqhybrid draws
 * from it. Not thread-safe; reachable only by test binaries linking the internal object library.
 *
 * @param init the provider's initialisation function, or NULL for the default DRBG again
 * @param name the provider's name, e.g. "pqh-test-rand"; NULL when init is NULL
 * @param rand_name the name of its RAND implementation, e.g. "PQH-TEST-DRBG"; NULL when init is
 *        NULL
 */
PQH_INTERNAL void pqh_openssl_set_test_rand(OSSL_provider_init_fn *init, const char *name,
                                            const char *rand_name);

/**
 * pqhybrid's OpenSSL library context.
 *
 * @return The context, or NULL before PQH_init() and after PQH_destroy().
 */
PQH_INTERNAL OSSL_LIB_CTX *pqh_openssl_libctx(void);

typedef enum {
    PQH_OSSL_MD_SHA256,
    PQH_OSSL_MD_SHA384,
    PQH_OSSL_MD_SHA512,
    PQH_OSSL_MD_SHA3_256,
    PQH_OSSL_MD_SHA3_384,
    PQH_OSSL_MD_SHA3_512,
    PQH_OSSL_MD_SHAKE128,
    PQH_OSSL_MD_SHAKE256,
    PQH_OSSL_MD__COUNT
} PQH_OSSL_MD;

typedef enum {
    PQH_OSSL_MAC_HMAC,
    PQH_OSSL_MAC_KMAC128,
    PQH_OSSL_MAC_KMAC256,
    PQH_OSSL_MAC__COUNT
} PQH_OSSL_MAC;

/**
 * A digest prefetched by pqh_openssl_init().
 *
 * @param md which digest
 * @return The digest, or NULL when the library is not initialised.
 */
PQH_INTERNAL const EVP_MD *pqh_openssl_md(PQH_OSSL_MD md);

/**
 * A MAC prefetched by pqh_openssl_init().
 *
 * @param mac which MAC
 * @return The MAC, or NULL when the library is not initialised.
 */
PQH_INTERNAL EVP_MAC *pqh_openssl_mac(PQH_OSSL_MAC mac);

/* Signature algorithms prefetched when the OpenSSL PQ entries are compiled (PQH_BUILD_PQ_OPENSSL).
 */
typedef enum {
    PQH_OSSL_SIG_ML_DSA_44,
    PQH_OSSL_SIG_ML_DSA_65,
    PQH_OSSL_SIG_ML_DSA_87,
    PQH_OSSL_SIG_SLH_DSA_SHA2_128S,
    PQH_OSSL_SIG_SLH_DSA_SHA2_128F,
    PQH_OSSL_SIG_SLH_DSA_SHA2_192S,
    PQH_OSSL_SIG_SLH_DSA_SHA2_192F,
    PQH_OSSL_SIG_SLH_DSA_SHA2_256S,
    PQH_OSSL_SIG_SLH_DSA_SHA2_256F,
    PQH_OSSL_SIG_SLH_DSA_SHAKE_128S,
    PQH_OSSL_SIG_SLH_DSA_SHAKE_128F,
    PQH_OSSL_SIG_SLH_DSA_SHAKE_192S,
    PQH_OSSL_SIG_SLH_DSA_SHAKE_192F,
    PQH_OSSL_SIG_SLH_DSA_SHAKE_256S,
    PQH_OSSL_SIG_SLH_DSA_SHAKE_256F,
    PQH_OSSL_SIG__COUNT
} PQH_OSSL_SIG;

/**
 * A signature algorithm prefetched by pqh_openssl_init(); only with PQH_BUILD_PQ_OPENSSL.
 *
 * @param sig which algorithm
 * @return The algorithm, or NULL when the library is not initialised.
 */
PQH_INTERNAL EVP_SIGNATURE *pqh_openssl_signature(PQH_OSSL_SIG sig);

/**
 * HKDF, prefetched by pqh_openssl_init().
 *
 * @return The KDF, or NULL when the library is not initialised.
 */
PQH_INTERNAL EVP_KDF *pqh_openssl_hkdf(void);

/**
 * OpenSSL name of a digest, e.g. "SHA2-256"; available whether or not the library is
 * initialised.
 *
 * @param md which digest
 * @return A static string.
 */
PQH_INTERNAL const char *pqh_openssl_md_name(PQH_OSSL_MD md);

/* --- errors -------------------------------------------------------------------------------- */

#if defined(PQH_OPENSSL_ERROR_MARKS)
/* Marks the current end of the calling thread's error queue (ERR_set_mark). */
#define pqh_openssl_err_mark() ((void)ERR_set_mark())
/* Removes the errors recorded since the last mark, and the mark (ERR_pop_to_mark). */
#define pqh_openssl_err_pop() ((void)ERR_pop_to_mark())
#else
/* Error marks disabled (PQH_OPENSSL_ERROR_MARKS off): no code. */
#define pqh_openssl_err_mark() ((void)0)
#define pqh_openssl_err_pop()  ((void)0)
#endif

/**
 * Reports a failed backend operation: logs the most recent OpenSSL error at ERROR and removes the
 * errors since the mark (with PQH_OPENSSL_ERROR_MARKS). Use through PQH_OPENSSL_FAIL().
 *
 * @param function name of the failing function (__func__)
 * @param what fixed text naming the failed step, e.g. "key generation"
 * @return PQH_ERROR.
 */
PQH_INTERNAL PQH_STATUS pqh_openssl_fail(const char *function, const char *what);

/**
 * Reports caller input the operation rejected (an invalid point, ciphertext or signature): logs
 * at DEBUG, since such input can come from a peer, and removes the errors since the mark. Use
 * through PQH_OPENSSL_REJECT().
 *
 * @param function name of the rejecting function (__func__)
 * @param what fixed text naming the rejected step
 */
PQH_INTERNAL void pqh_openssl_reject(const char *function, const char *what);

/* Logs the most recent OpenSSL error with `what` (a fixed text naming the failed step), clears
 * the errors since pqh_openssl_err_mark() (with PQH_OPENSSL_ERROR_MARKS) and evaluates to
 * PQH_ERROR. */
#define PQH_OPENSSL_FAIL(what) pqh_openssl_fail(__func__, what)
/* Same for rejected caller input, logged at DEBUG; evaluates to nothing. */
#define PQH_OPENSSL_REJECT(what) pqh_openssl_reject(__func__, what)

/* --- keys ---------------------------------------------------------------------------------- */

/* A prime-order curve: OpenSSL group name and NID, coordinate (and scalar) length, group order n
 * big-endian. */
typedef struct {
    const char *group;
    int nid;
    size_t len;
    const uint8_t *order;
} PQH_OSSL_CURVE;

PQH_INTERNAL extern const PQH_OSSL_CURVE pqh_openssl_curve_p256;
PQH_INTERNAL extern const PQH_OSSL_CURVE pqh_openssl_curve_p384;

/**
 * Generates an EC key pair and exports it in pqhybrid's encodings.
 *
 * @param curve the curve
 * @param[out] pk SEC1 uncompressed public point, 1 + 2 * curve->len bytes
 * @param[out] sk private scalar, curve->len bytes, big-endian
 * @param[out] pkey_out if not NULL, receives the OpenSSL key (freed by the caller); otherwise the
 *             key is freed
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails (the OpenSSL error is left after the mark).
 */
PQH_INTERNAL PQH_STATUS pqh_openssl_ec_keygen(const PQH_OSSL_CURVE *curve, uint8_t *pk, uint8_t *sk,
                                              EVP_PKEY **pkey_out);

/**
 * Imports an EC public key; the point is checked to be on the curve. Does not log: callers decide
 * how to report an invalid key.
 *
 * @param curve the curve
 * @param pk SEC1 uncompressed point, 1 + 2 * curve->len bytes
 * @return The key (freed by the caller), or NULL for an invalid or compressed point.
 */
PQH_INTERNAL EVP_PKEY *pqh_openssl_ec_public(const PQH_OSSL_CURVE *curve, const uint8_t *pk);

/**
 * Imports an EC private key. The native-order copy of the scalar made for OpenSSL is cleansed.
 *
 * @param curve the curve
 * @param sk private scalar, curve->len bytes, big-endian; must be in [1, n-1]
 * @return The key (freed by the caller), or NULL for a scalar out of range or an OpenSSL
 *         failure.
 */
PQH_INTERNAL EVP_PKEY *pqh_openssl_ec_private(const PQH_OSSL_CURVE *curve, const uint8_t *sk);

/* The key operations of an EC component, shared by ECDH and ECDSA, whose key pairs are the same
 * (SEC1 uncompressed public point, fixed-length big-endian private scalar). A component's h
 * points to a PQH_OSSL_EC_COMP, or to a structure whose first member is one (ECDSA adds its
 * digest), so that both component types use these functions as their entries. */
typedef struct {
    const PQH_OSSL_CURVE *curve;
} PQH_OSSL_EC_COMP;

/**
 * Component entry: generates an EC key pair (keypair).
 *
 * @param h the component (PQH_OSSL_EC_COMP, or a structure that starts with one)
 * @param[out] pk SEC1 uncompressed public point, 1 + 2 * len bytes
 * @param[out] sk private scalar, len bytes, big-endian
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_openssl_ec_comp_keypair(const void *h, uint8_t *pk, uint8_t *sk);

/**
 * Component entry: computes the public key of a private scalar, Q = d * G (SEC 1, section
 * 3.2.1; pk_from_sk), in constant time in d.
 *
 * @param h the component (PQH_OSSL_EC_COMP, or a structure that starts with one)
 * @param[out] pk SEC1 uncompressed public point, 1 + 2 * len bytes
 * @param sk private scalar d, len bytes, big-endian; must be in [1, n-1]
 * @return PQH_SUCCESS, or PQH_ERROR for a scalar out of range or an OpenSSL failure.
 */
PQH_INTERNAL PQH_STATUS pqh_openssl_ec_comp_pk_from_sk(const void *h, uint8_t *pk,
                                                       const uint8_t *sk);

/**
 * Generates a key pair of a raw-key type and exports both keys raw.
 *
 * @param type OpenSSL key type: "X25519", "X448" or "ED25519"
 * @param len length of both keys
 * @param[out] pk public key, len bytes
 * @param[out] sk private key, len bytes
 * @param[out] pkey_out if not NULL, receives the OpenSSL key (freed by the caller); otherwise the
 *             key is freed
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails.
 */
PQH_INTERNAL PQH_STATUS pqh_openssl_raw_keygen(const char *type, size_t len, uint8_t *pk,
                                               uint8_t *sk, EVP_PKEY **pkey_out);

/**
 * Imports a raw-key private key, optionally exporting its public key.
 *
 * @param type OpenSSL key type: "X25519", "X448" or "ED25519"
 * @param len key length
 * @param sk private key, len bytes
 * @param[out] pk if not NULL, receives the public key, len bytes
 * @return The key (freed by the caller), or NULL if OpenSSL fails.
 */
PQH_INTERNAL EVP_PKEY *pqh_openssl_raw_private(const char *type, size_t len, const uint8_t *sk,
                                               uint8_t *pk);

/**
 * Imports a raw-key public key. OpenSSL does not validate it here; key agreement and
 * verification do.
 *
 * @param type OpenSSL key type: "X25519", "X448" or "ED25519"
 * @param len key length
 * @param pk public key, len bytes
 * @return The key (freed by the caller), or NULL if OpenSSL fails.
 */
PQH_INTERNAL EVP_PKEY *pqh_openssl_raw_public(const char *type, size_t len, const uint8_t *pk);

/**
 * Key agreement (ECDH, X25519, X448), with validation of the peer key.
 *
 * @param priv own private key
 * @param peer peer's public key
 * @param[out] ss shared secret, exactly len bytes
 * @param len expected shared-secret length
 * @return PQH_SUCCESS; PQH_ERROR if OpenSSL fails, rejects the peer key (including an all-zero
 *         X25519/X448 output) or gives another length.
 */
PQH_INTERNAL PQH_STATUS pqh_openssl_derive(EVP_PKEY *priv, EVP_PKEY *peer, uint8_t *ss, size_t len);

/**
 * Generates a key pair of a PQ key type (ML-KEM, ML-DSA, SLH-DSA), at random or from a seed, and
 * exports both keys in their FIPS 203/204/205 encodings (ML-KEM and ML-DSA: expanded private key).
 *
 * @param type OpenSSL key type, e.g. "ML-KEM-768" or "ML-DSA-65"
 * @param seed seed (ML-KEM: d || z, 64 bytes; ML-DSA: xi, 32 bytes; SLH-DSA: SK.seed || SK.prf ||
 *             PK.seed, 3n bytes), or NULL for a random key
 * @param seed_len seed length (0 when seed is NULL)
 * @param[out] pk public key, exactly pk_len bytes
 * @param pk_len public-key length
 * @param[out] sk expanded private key, exactly sk_len bytes
 * @param sk_len private-key length
 * @return PQH_SUCCESS, or PQH_ERROR if OpenSSL fails or exports other lengths.
 */
PQH_INTERNAL PQH_STATUS pqh_openssl_pq_keygen(const char *type, const uint8_t *seed,
                                              size_t seed_len, uint8_t *pk, size_t pk_len,
                                              uint8_t *sk, size_t sk_len);

/**
 * Imports a PQ key (ML-KEM, ML-DSA, SLH-DSA) from its FIPS 203/204/205 encoding with
 * EVP_PKEY_fromdata().
 * OpenSSL checks the encoding (e.g. the ML-KEM encapsulation-key modulus check).
 *
 * @param type OpenSSL key type, e.g. "ML-KEM-768"
 * @param key the public key, or the expanded private key
 * @param len its length
 * @param is_private 1 for a private key, 0 for a public key
 * @return The key (freed by the caller), or NULL if OpenSSL rejects it.
 */
PQH_INTERNAL EVP_PKEY *pqh_openssl_pq_import(const char *type, const uint8_t *key, size_t len,
                                             int is_private);

#endif /* PQH_OPENSSL_HELPERS_H */
