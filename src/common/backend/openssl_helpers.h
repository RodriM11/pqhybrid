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

#include "../internal.h"

/* --- library context and prefetched objects --------------------------------------------- */

/* Creates the library context and fetches the algorithm objects. Called only by PQH_init(),
 * under its lock and while the library is not initialised; returns PQH_SUCCESS at once if the
 * context already exists, so a second call creates nothing. Fails, without creating anything,
 * if the libcrypto loaded at run time is older than the minimum version. */
PQH_INTERNAL PQH_STATUS pqh_openssl_init(void);
/* Frees everything pqh_openssl_init() created; safe to call again or after a failed init. */
PQH_INTERNAL void pqh_openssl_cleanup(void);

/* pqhybrid's library context; NULL before PQH_init() and after PQH_destroy(). */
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

/* Prefetched objects; NULL when the library is not initialised. */
PQH_INTERNAL const EVP_MD *pqh_openssl_md(PQH_OSSL_MD md);
PQH_INTERNAL EVP_MAC *pqh_openssl_mac(PQH_OSSL_MAC mac);
PQH_INTERNAL EVP_KDF *pqh_openssl_hkdf(void);

/* OpenSSL name of a digest, e.g. "SHA2-256". */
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
/* Use through PQH_OPENSSL_FAIL() and PQH_OPENSSL_REJECT(). */
PQH_INTERNAL PQH_STATUS pqh_openssl_fail(const char *function, const char *what);
PQH_INTERNAL void pqh_openssl_reject(const char *function, const char *what);

/* Logs the most recent OpenSSL error with `what` (a fixed text naming the failed step), clears
 * the errors since pqh_openssl_err_mark() (with PQH_OPENSSL_ERROR_MARKS) and evaluates to
 * PQH_ERROR. */
#define PQH_OPENSSL_FAIL(what) pqh_openssl_fail(__func__, what)
/* Same for rejected caller input, logged at DEBUG; evaluates to nothing. */
#define PQH_OPENSSL_REJECT(what) pqh_openssl_reject(__func__, what)

/* --- keys ---------------------------------------------------------------------------------- */

/* A prime-order curve: OpenSSL group name, coordinate (and scalar) length, group order n
 * big-endian. */
typedef struct {
    const char *group;
    size_t len;
    const uint8_t *order;
} PQH_OSSL_CURVE;

PQH_INTERNAL extern const PQH_OSSL_CURVE pqh_openssl_curve_p256;
PQH_INTERNAL extern const PQH_OSSL_CURVE pqh_openssl_curve_p384;

/* Fresh EC key pair on the curve, exported as SEC1 uncompressed point (1 + 2 * len bytes) and
 * fixed-length big-endian scalar (len bytes). If pkey_out is not NULL it receives the key,
 * otherwise the key is freed. */
PQH_INTERNAL PQH_STATUS pqh_openssl_ec_keygen(const PQH_OSSL_CURVE *curve, uint8_t *pk, uint8_t *sk,
                                              EVP_PKEY **pkey_out);
/* EC public key from a SEC1 uncompressed point; the point is checked to be on the curve.
 * Returns NULL for an invalid point, without logging (callers decide how to report it). */
PQH_INTERNAL EVP_PKEY *pqh_openssl_ec_public(const PQH_OSSL_CURVE *curve, const uint8_t *pk);
/* EC private key from a big-endian scalar, which must be in [1, n-1]; NULL otherwise. */
PQH_INTERNAL EVP_PKEY *pqh_openssl_ec_private(const PQH_OSSL_CURVE *curve, const uint8_t *sk);

/* Fresh key pair of a raw-key type ("X25519", "X448", "ED25519"), exported raw (len bytes
 * each). */
PQH_INTERNAL PQH_STATUS pqh_openssl_raw_keygen(const char *type, size_t len, uint8_t *pk,
                                               uint8_t *sk, EVP_PKEY **pkey_out);
/* Raw-key type private key from its len bytes; its public key is written to pk if not NULL. */
PQH_INTERNAL EVP_PKEY *pqh_openssl_raw_private(const char *type, size_t len, const uint8_t *sk,
                                               uint8_t *pk);
PQH_INTERNAL EVP_PKEY *pqh_openssl_raw_public(const char *type, size_t len, const uint8_t *pk);

/* Key agreement: writes exactly len bytes of shared secret derived from priv and peer. */
PQH_INTERNAL PQH_STATUS pqh_openssl_derive(EVP_PKEY *priv, EVP_PKEY *peer, uint8_t *ss, size_t len);

#endif /* PQH_OPENSSL_HELPERS_H */
