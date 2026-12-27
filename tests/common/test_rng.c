/* SPDX-License-Identifier: Apache-2.0 */

/* Deterministic test mode; see test_rng.h. */

#include "test_rng.h"

#include <string.h>

#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>

#include "common/backend/openssl_helpers.h"
#include "common/rand/rand.h"
#if defined(PQH_HAVE_BACKEND_LIBOQS)
#include <oqs/oqs.h>
#endif

#define PROVIDER_NAME "pqh-test-rand"
#define RAND_NAME     "PQH-TEST-DRBG"

/* --- the NIST KAT AES-256-CTR DRBG ------------------------------------------------------ */

static uint8_t drbg_key[32];
static uint8_t drbg_v[16];

/**
 * One AES-256 block in ECB mode, through OpenSSL's default library context (not pqhybrid's).
 *
 * @param key 32 bytes
 * @param in 16 bytes
 * @param[out] out 16 bytes
 * @return 1 on success, 0 if OpenSSL fails.
 */
static int aes256_ecb(const uint8_t *key, const uint8_t *in, uint8_t *out) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len = 0, ok;

    ok = ctx != NULL && EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, key, NULL) == 1 &&
         EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
         EVP_EncryptUpdate(ctx, out, &len, in, 16) == 1 && len == 16;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

/**
 * Increments the 16-byte counter V as a big-endian integer.
 */
static void increment_v(void) {
    for (int j = 15; j >= 0; j--) {
        if (drbg_v[j] == 0xff) {
            drbg_v[j] = 0x00;
        } else {
            drbg_v[j]++;
            break;
        }
    }
}

/**
 * The DRBG's update function (NIST rng.c AES256_CTR_DRBG_Update): three blocks of keystream,
 * XORed with provided_data if given, become the new Key and V.
 *
 * @param provided_data 48 bytes, or NULL
 * @return 1 on success, 0 if AES-256 fails.
 */
static int drbg_update(const uint8_t *provided_data) {
    uint8_t temp[48];

    for (int i = 0; i < 3; i++) {
        increment_v();
        if (!aes256_ecb(drbg_key, drbg_v, temp + 16 * i)) {
            return 0;
        }
    }
    if (provided_data != NULL) {
        for (int i = 0; i < 48; i++) {
            temp[i] ^= provided_data[i];
        }
    }
    memcpy(drbg_key, temp, 32);
    memcpy(drbg_v, temp + 32, 16);
    return 1;
}

/* Instantiation (header). */
void pqh_test_drbg_init(const uint8_t seed[48]) {
    memset(drbg_key, 0, sizeof(drbg_key));
    memset(drbg_v, 0, sizeof(drbg_v));
    (void)drbg_update(seed);
}

/* Generation (header). */
int pqh_test_drbg_bytes(uint8_t *out, size_t len) {
    uint8_t block[16];
    size_t at = 0;

    while (at < len) {
        size_t n = len - at < 16 ? len - at : 16;

        increment_v();
        if (!aes256_ecb(drbg_key, drbg_v, block)) {
            memset(out, 0, len);
            return 0;
        }
        memcpy(out + at, block, n);
        at += n;
    }
    if (!drbg_update(NULL)) {
        memset(out, 0, len);
        return 0;
    }
    return 1;
}

/* --- replay and recording ----------------------------------------------------------------
 * Every route below draws through source_bytes(): from the replayed bytes while a replay is on,
 * from the DRBG otherwise, copying what it gives into the record buffer while recording. */

static const uint8_t *replay_bytes = NULL;
static size_t replay_len = 0, replay_used = 0;
static int replay_overrun = 0;
static uint8_t *record_buf = NULL;
static size_t record_cap = 0, record_len = 0;
static int record_overflow = 0;

/**
 * The bytes every random source gets in deterministic mode.
 *
 * @param[out] out output
 * @param len number of bytes
 * @return 1, or 0 if the DRBG fails or a replay has run out (out is then zeroed).
 */
static int source_bytes(uint8_t *out, size_t len) {
    if (replay_bytes != NULL) {
        if (len > replay_len - replay_used) {
            replay_overrun = 1;
            memset(out, 0, len);
            return 0;
        }
        memcpy(out, replay_bytes + replay_used, len);
        replay_used += len;
        return 1;
    }
    if (!pqh_test_drbg_bytes(out, len)) {
        return 0;
    }
    if (record_buf != NULL) {
        if (len > record_cap - record_len) {
            record_overflow = 1;
        } else {
            memcpy(record_buf + record_len, out, len);
            record_len += len;
        }
    }
    return 1;
}

/* Start of a replay (header). */
void pqh_test_rng_replay(const uint8_t *bytes, size_t len) {
    replay_bytes = bytes;
    replay_len = len;
    replay_used = 0;
    replay_overrun = 0;
}

/* End of a replay (header). */
int pqh_test_rng_replay_end(size_t *used) {
    int exact = !replay_overrun && replay_used == replay_len;

    if (used != NULL) {
        *used = replay_used;
    }
    replay_bytes = NULL;
    replay_len = replay_used = 0;
    replay_overrun = 0;
    return exact;
}

/* Start of a recording (header). */
void pqh_test_rng_record(uint8_t *buf, size_t cap) {
    record_buf = buf;
    record_cap = cap;
    record_len = 0;
    record_overflow = 0;
}

/* End of a recording (header). */
size_t pqh_test_rng_record_end(void) {
    size_t len = record_overflow ? (size_t)-1 : record_len;

    record_buf = NULL;
    record_cap = record_len = 0;
    record_overflow = 0;
    return len;
}

/* --- routing ---------------------------------------------------------------------------- */

/**
 * pqh_randombytes() override.
 *
 * @param[out] buf output
 * @param len number of bytes
 * @return PQH_SUCCESS, or PQH_ERROR if the DRBG fails or a replay has run out.
 */
static PQH_STATUS pqh_source(uint8_t *buf, size_t len) {
    return source_bytes(buf, len) ? PQH_SUCCESS : PQH_ERROR;
}

#if defined(PQH_HAVE_BACKEND_LIBOQS)
/**
 * liboqs custom random source. liboqs gives it no way to fail, so a DRBG failure or an exhausted
 * replay leaves zeros, and the test fails on the outputs or on the replay's count.
 *
 * @param[out] buf output
 * @param len number of bytes
 */
static void oqs_source(uint8_t *buf, size_t len) {
    (void)source_bytes(buf, len);
}
#endif

/* --- OpenSSL RAND provider ----------------------------------------------------------------
 * Every DRBG of pqhybrid's library context (primary, public and private) is one of these; each
 * ignores its parent and draws from the one DRBG above, in call order. */

/**
 * New RAND context. There is no state: every context draws from the one DRBG.
 *
 * @param provctx provider context (unused)
 * @param parent parent DRBG (unused)
 * @param parent_dispatch its functions (unused)
 * @return A non-NULL token.
 */
static void *rand_newctx(void *provctx, void *parent, const OSSL_DISPATCH *parent_dispatch) {
    static int token;

    (void)provctx;
    (void)parent;
    (void)parent_dispatch;
    return &token;
}

/**
 * Frees a RAND context (nothing to free).
 *
 * @param ctx the context
 */
static void rand_freectx(void *ctx) {
    (void)ctx;
}

/**
 * Instantiates a RAND context (nothing to do: the DRBG is instantiated by the test).
 *
 * @param ctx the context
 * @param strength requested strength (unused)
 * @param prediction_resistance requested (unused)
 * @param pstr personalisation string (unused)
 * @param pstr_len its length
 * @param params parameters (unused)
 * @return 1.
 */
static int rand_instantiate(void *ctx, unsigned int strength, int prediction_resistance,
                            const unsigned char *pstr, size_t pstr_len, const OSSL_PARAM params[]) {
    (void)ctx;
    (void)strength;
    (void)prediction_resistance;
    (void)pstr;
    (void)pstr_len;
    (void)params;
    return 1;
}

/**
 * Uninstantiates a RAND context (nothing to do).
 *
 * @param ctx the context
 * @return 1.
 */
static int rand_uninstantiate(void *ctx) {
    (void)ctx;
    return 1;
}

/**
 * Generates bytes from the DRBG.
 *
 * @param ctx the context
 * @param[out] out output
 * @param outlen number of bytes
 * @param strength requested strength (unused)
 * @param prediction_resistance requested (unused)
 * @param addin additional input (unused, as in the NIST rng.c)
 * @param addin_len its length
 * @return 1 on success, 0 if the DRBG fails.
 */
static int rand_generate(void *ctx, unsigned char *out, size_t outlen, unsigned int strength,
                         int prediction_resistance, const unsigned char *addin, size_t addin_len) {
    (void)ctx;
    (void)strength;
    (void)prediction_resistance;
    (void)addin;
    (void)addin_len;
    return source_bytes(out, outlen);
}

/**
 * Reseeds a RAND context: ignored, so that the stream depends on the test's seed only.
 *
 * @param ctx the context
 * @param prediction_resistance requested (unused)
 * @param ent entropy (unused)
 * @param ent_len its length
 * @param addin additional input (unused)
 * @param addin_len its length
 * @return 1.
 */
static int rand_reseed(void *ctx, int prediction_resistance, const unsigned char *ent,
                       size_t ent_len, const unsigned char *addin, size_t addin_len) {
    (void)ctx;
    (void)prediction_resistance;
    (void)ent;
    (void)ent_len;
    (void)addin;
    (void)addin_len;
    return 1;
}

/**
 * Enables locking: the tests are single-threaded, so there is nothing to lock.
 *
 * @param ctx the context
 * @return 1.
 */
static int rand_enable_locking(void *ctx) {
    (void)ctx;
    return 1;
}

/**
 * Locks a RAND context (no-op).
 *
 * @param ctx the context
 * @return 1.
 */
static int rand_lock(void *ctx) {
    (void)ctx;
    return 1;
}

/**
 * Unlocks a RAND context (no-op).
 *
 * @param ctx the context
 */
static void rand_unlock(void *ctx) {
    (void)ctx;
}

/**
 * The context parameters OpenSSL reads: state, strength and largest request.
 *
 * @param ctx the context (unused)
 * @param provctx provider context (unused)
 * @return The parameter descriptions.
 */
static const OSSL_PARAM *rand_gettable_ctx_params(void *ctx, void *provctx) {
    static const OSSL_PARAM known[] = {
        OSSL_PARAM_int(OSSL_RAND_PARAM_STATE, NULL),
        OSSL_PARAM_uint(OSSL_RAND_PARAM_STRENGTH, NULL),
        OSSL_PARAM_size_t(OSSL_RAND_PARAM_MAX_REQUEST, NULL),
        OSSL_PARAM_END,
    };

    (void)ctx;
    (void)provctx;
    return known;
}

/**
 * Reports the context parameters: ready, 256-bit strength, requests of any size.
 *
 * @param ctx the context (unused)
 * @param[in,out] params the parameters asked for
 * @return 1 on success, 0 if a parameter cannot be set.
 */
static int rand_get_ctx_params(void *ctx, OSSL_PARAM params[]) {
    OSSL_PARAM *p;

    (void)ctx;
    p = OSSL_PARAM_locate(params, OSSL_RAND_PARAM_STATE);
    if (p != NULL && !OSSL_PARAM_set_int(p, EVP_RAND_STATE_READY)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_RAND_PARAM_STRENGTH);
    if (p != NULL && !OSSL_PARAM_set_uint(p, 256)) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_RAND_PARAM_MAX_REQUEST);
    if (p != NULL && !OSSL_PARAM_set_size_t(p, (size_t)1 << 20)) {
        return 0;
    }
    return 1;
}

static const OSSL_DISPATCH rand_functions[] = {
    {OSSL_FUNC_RAND_NEWCTX, (void (*)(void))rand_newctx},
    {OSSL_FUNC_RAND_FREECTX, (void (*)(void))rand_freectx},
    {OSSL_FUNC_RAND_INSTANTIATE, (void (*)(void))rand_instantiate},
    {OSSL_FUNC_RAND_UNINSTANTIATE, (void (*)(void))rand_uninstantiate},
    {OSSL_FUNC_RAND_GENERATE, (void (*)(void))rand_generate},
    {OSSL_FUNC_RAND_RESEED, (void (*)(void))rand_reseed},
    {OSSL_FUNC_RAND_ENABLE_LOCKING, (void (*)(void))rand_enable_locking},
    {OSSL_FUNC_RAND_LOCK, (void (*)(void))rand_lock},
    {OSSL_FUNC_RAND_UNLOCK, (void (*)(void))rand_unlock},
    {OSSL_FUNC_RAND_GETTABLE_CTX_PARAMS, (void (*)(void))rand_gettable_ctx_params},
    {OSSL_FUNC_RAND_GET_CTX_PARAMS, (void (*)(void))rand_get_ctx_params},
    OSSL_DISPATCH_END,
};

static const OSSL_ALGORITHM rand_algorithms[] = {
    {RAND_NAME, "provider=" PROVIDER_NAME, rand_functions, "pqhybrid test DRBG"},
    {NULL, NULL, NULL, NULL},
};

/**
 * The provider's operation query: only RAND.
 *
 * @param provctx provider context (unused)
 * @param operation_id the operation
 * @param[out] no_cache set to 0
 * @return The RAND algorithms, or NULL for any other operation.
 */
static const OSSL_ALGORITHM *provider_query(void *provctx, int operation_id, int *no_cache) {
    (void)provctx;
    *no_cache = 0;
    return operation_id == OSSL_OP_RAND ? rand_algorithms : NULL;
}

static const OSSL_DISPATCH provider_functions[] = {
    {OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))provider_query},
    OSSL_DISPATCH_END,
};

/**
 * The provider's initialisation function (OSSL_provider_init_fn).
 *
 * @param handle core handle (unused)
 * @param in core functions (unused)
 * @param[out] out the provider's functions
 * @param[out] provctx the provider context (none)
 * @return 1.
 */
static int provider_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
                         const OSSL_DISPATCH **out, void **provctx) {
    (void)handle;
    (void)in;
    *out = provider_functions;
    *provctx = NULL;
    return 1;
}

static OSSL_PROVIDER *provider = NULL;

/* Start of deterministic mode (header). */
PQH_STATUS pqh_test_rng_begin(const uint8_t seed[48]) {
    OSSL_LIB_CTX *libctx;
    PQH_STATUS ret;

    pqh_test_drbg_init(seed);
    pqh_rand_set_test_override(pqh_source);
#if defined(PQH_HAVE_BACKEND_LIBOQS)
    OQS_randombytes_custom_algorithm(oqs_source);
#endif
    ret = PQH_init();
    if (ret != PQH_SUCCESS) {
        pqh_test_rng_end();
        return ret;
    }
    /* pqhybrid's own context, new: no DRBG of it exists yet, so they are all created of this
     * type (RAND_set_DRBG_type() fails once the primary DRBG exists) */
    libctx = pqh_openssl_libctx();
    if (libctx == NULL || OSSL_PROVIDER_add_builtin(libctx, PROVIDER_NAME, provider_init) != 1 ||
        (provider = OSSL_PROVIDER_load(libctx, PROVIDER_NAME)) == NULL ||
        RAND_set_DRBG_type(libctx, RAND_NAME, NULL, NULL, NULL) != 1) {
        pqh_test_rng_end();
        return PQH_ERROR;
    }
    return PQH_SUCCESS;
}

/* End of deterministic mode (header). */
void pqh_test_rng_end(void) {
    if (provider != NULL) {
        OSSL_PROVIDER_unload(provider);
        provider = NULL;
    }
    PQH_destroy();
    pqh_rand_set_test_override(NULL);
#if defined(PQH_HAVE_BACKEND_LIBOQS)
    /* liboqs cannot report the selected source, so go back to the one it starts with, which its
     * build decides (src/common/rand/rand.c): OpenSSL when built with OQS_USE_OPENSSL, else the
     * system source */
#if defined(OQS_USE_OPENSSL)
    (void)OQS_randombytes_switch_algorithm(OQS_RAND_alg_openssl);
#else
    (void)OQS_randombytes_switch_algorithm(OQS_RAND_alg_system);
#endif
#endif
}
