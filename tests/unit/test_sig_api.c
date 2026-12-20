/* SPDX-License-Identifier: Apache-2.0 */

/* Public signature API (docs/DESIGN.md, section 5.3), including the context-string rules,
 * exercised with test-only templates. */

#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/test.h"
#include "sig/sig_internal.h"

#define SIG_MAX 16

static int fail_next = 0;
static int overlong_next = 0;
static size_t last_ctx_len = 0;
static const uint8_t *last_ctx = NULL;
static int calls = 0;

/**
 * Fake key generation: fixed keys.
 *
 * @param[out] pk public key
 * @param[out] sk secret key
 * @return PQH_SUCCESS.
 */
static PQH_STATUS fake_keypair(uint8_t *pk, uint8_t *sk) {
    memset(pk, 0x11, 8);
    memset(sk, 0x22, 8);
    return PQH_SUCCESS;
}

/**
 * Fake signing: records the context passed and writes a fixed 10-byte signature.
 *
 * @param[out] sig signature
 * @param[out] sig_len 10, or SIG_MAX + 1 when overlong_next is set
 * @param m message (unused)
 * @param mlen message length (unused)
 * @param ctx context, recorded in last_ctx
 * @param ctxlen context length, recorded in last_ctx_len
 * @param sk secret key (unused)
 * @return PQH_ERROR when fail_next is set, PQH_SUCCESS otherwise.
 */
static PQH_STATUS fake_sign(uint8_t *sig, size_t *sig_len, const uint8_t *m, size_t mlen,
                            const uint8_t *ctx, size_t ctxlen, const uint8_t *sk) {
    (void)m;
    (void)mlen;
    (void)sk;
    calls++;
    last_ctx = ctx;
    last_ctx_len = ctxlen;
    memset(sig, 0x44, 10);
    *sig_len = overlong_next ? SIG_MAX + 1 : 10;
    return fail_next ? PQH_ERROR : PQH_SUCCESS;
}

/**
 * Fake verification: records the context passed and accepts exactly the fixed signature.
 *
 * @param m message (unused)
 * @param mlen message length (unused)
 * @param sig signature
 * @param sig_len signature length
 * @param ctx context, recorded in last_ctx
 * @param ctxlen context length, recorded in last_ctx_len
 * @param pk public key (unused)
 * @return PQH_SUCCESS for the fixed signature, PQH_ERR_VERIFY otherwise.
 */
static PQH_STATUS fake_verify(const uint8_t *m, size_t mlen, const uint8_t *sig, size_t sig_len,
                              const uint8_t *ctx, size_t ctxlen, const uint8_t *pk) {
    (void)m;
    (void)mlen;
    (void)pk;
    calls++;
    last_ctx = ctx;
    last_ctx_len = ctxlen;
    return (sig_len == 10 && sig[0] == 0x44) ? PQH_SUCCESS : PQH_ERR_VERIFY;
}

static const PQH_SIG with_ctx = {
    .method_name = "TEST-SIG-CTX",
    .construction = "test",
    .spec = "none",
    .spec_version = "0",
    .length_public_key = 8,
    .length_secret_key = 8,
    .length_signature = SIG_MAX,
    .length_ctx_str_max = 255,
    .keypair = fake_keypair,
    .sign = fake_sign,
    .verify = fake_verify,
};

static const PQH_SIG without_ctx = {
    .method_name = "TEST-SIG-NOCTX",
    .construction = "test",
    .spec = "none",
    .spec_version = "0",
    .length_public_key = 8,
    .length_secret_key = 8,
    .length_signature = SIG_MAX,
    .length_ctx_str_max = 0,
    .keypair = fake_keypair,
    .sign = fake_sign,
    .verify = fake_verify,
};

static const uint8_t msg[] = "message";
static const uint8_t ctx[256] = {1};

/* Algorithm enumeration of the (empty) generated table. */
static void test_enumeration(void) {
    CHECK_EQ_INT(PQH_SIG_alg_count(), pqh_sig_template_count);
    CHECK(PQH_SIG_alg_identifier(PQH_SIG_alg_count()) == NULL);
    CHECK(!PQH_SIG_alg_is_enabled("TEST-SIG-CTX"));
    CHECK(PQH_SIG_new("TEST-SIG-CTX") == NULL);
    CHECK(PQH_SIG_new(NULL) == NULL);
}

/* Context-string rules of PQH_SIG_sign() and PQH_SIG_verify(). */
static void test_ctx_rules(void) {
    uint8_t pk[8], sk[8], sig[SIG_MAX];
    size_t sig_len;
    PQH_SIG *s = pqh_sig_new_from_template(&with_ctx);
    PQH_SIG *n = pqh_sig_new_from_template(&without_ctx);

    CHECK(s != NULL && n != NULL);
    if (s == NULL || n == NULL) {
        return;
    }
    CHECK_EQ_INT(PQH_SIG_keypair(s, pk, sk), PQH_SUCCESS);

    /* ctx_len == 0: no context, whatever the pointer, for every algorithm */
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &sig_len, msg, sizeof(msg), NULL, 0, sk), PQH_SUCCESS);
    CHECK_EQ_INT(sig_len, 10);
    CHECK(last_ctx == NULL && last_ctx_len == 0);
    CHECK_EQ_INT(PQH_SIG_sign(n, sig, &sig_len, msg, sizeof(msg), ctx, 0, sk), PQH_SUCCESS);
    CHECK(last_ctx == NULL && last_ctx_len == 0);
    CHECK_EQ_INT(PQH_SIG_verify(n, msg, sizeof(msg), sig, sig_len, ctx, 0, pk), PQH_SUCCESS);

    /* non-empty context on an algorithm that does not support it: fails, never ignored */
    calls = 0;
    memset(sig, 0x77, sizeof(sig));
    sig_len = 99;
    CHECK_EQ_INT(PQH_SIG_sign(n, sig, &sig_len, msg, sizeof(msg), ctx, 1, sk), PQH_ERR_UNSUPPORTED);
    CHECK_EQ_INT(sig_len, 0);
    CHECK(pqh_all_zero(sig, sizeof(sig)));
    CHECK_EQ_INT(PQH_SIG_verify(n, msg, sizeof(msg), sig, 10, ctx, 1, pk), PQH_ERR_UNSUPPORTED);
    CHECK_EQ_INT(calls, 0);

    /* non-empty context with NULL pointer, or above the maximum */
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &sig_len, msg, sizeof(msg), NULL, 4, sk),
                 PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(sig_len, 0);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &sig_len, msg, sizeof(msg), ctx, 256, sk),
                 PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, sizeof(msg), sig, 10, ctx, 256, pk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(calls, 0);

    /* valid context, up to the maximum, reaches the implementation */
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &sig_len, msg, sizeof(msg), ctx, 255, sk), PQH_SUCCESS);
    CHECK(last_ctx == ctx && last_ctx_len == 255);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, sizeof(msg), sig, sig_len, ctx, 255, pk), PQH_SUCCESS);

    PQH_SIG_free(s);
    PQH_SIG_free(n);
}

/* Argument checks, cleansing on failure and signature-length checks. */
static void test_failures(void) {
    uint8_t pk[8], sk[8], sig[SIG_MAX];
    size_t sig_len;
    PQH_SIG *s = pqh_sig_new_from_template(&with_ctx);

    CHECK(s != NULL);
    if (s == NULL) {
        return;
    }
    CHECK_EQ_INT(PQH_SIG_keypair(s, pk, sk), PQH_SUCCESS);

    /* implementation failure: no signature */
    fail_next = 1;
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &sig_len, msg, sizeof(msg), NULL, 0, sk), PQH_ERROR);
    CHECK_EQ_INT(sig_len, 0);
    CHECK(pqh_all_zero(sig, sizeof(sig)));
    fail_next = 0;

    /* implementation reporting a length above the maximum is an error */
    overlong_next = 1;
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &sig_len, msg, sizeof(msg), NULL, 0, sk), PQH_ERROR);
    CHECK_EQ_INT(sig_len, 0);
    overlong_next = 0;

    /* signature lengths outside (0, max] never verify */
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &sig_len, msg, sizeof(msg), NULL, 0, sk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, sizeof(msg), sig, 0, NULL, 0, pk), PQH_ERR_VERIFY);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, sizeof(msg), sig, SIG_MAX + 1, NULL, 0, pk),
                 PQH_ERR_VERIFY);

    /* invalid arguments */
    CHECK_EQ_INT(PQH_SIG_sign(NULL, sig, &sig_len, msg, sizeof(msg), NULL, 0, sk),
                 PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(sig_len, 0);
    CHECK_EQ_INT(PQH_SIG_sign(s, NULL, &sig_len, msg, sizeof(msg), NULL, 0, sk),
                 PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, NULL, msg, sizeof(msg), NULL, 0, sk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &sig_len, NULL, 4, NULL, 0, sk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &sig_len, NULL, 0, NULL, 0, sk), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_SIG_sign(s, sig, &sig_len, msg, sizeof(msg), NULL, 0, NULL),
                 PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_SIG_verify(s, NULL, 4, sig, 10, NULL, 0, pk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, sizeof(msg), NULL, 10, NULL, 0, pk), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_SIG_verify(s, msg, sizeof(msg), sig, 10, NULL, 0, NULL), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_SIG_keypair(s, NULL, sk), PQH_ERR_INVALID_ARG);

    PQH_SIG_free(s);
    PQH_SIG_free(NULL);
}

int main(void) {
    CHECK(pqh_sig_new_from_template(&with_ctx) == NULL); /* before PQH_init */
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    test_enumeration();
    test_ctx_rules();
    test_failures();
    PQH_destroy();
    return TEST_RESULT();
}
