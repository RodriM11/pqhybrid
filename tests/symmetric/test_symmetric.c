/* SPDX-License-Identifier: Apache-2.0 */

/* Symmetric layer (docs/DESIGN.md, sections 8 and 15.2): known answers for every primitive,
 * incremental hashing and squeezing against the one-shot results, incremental HMAC against the
 * known answers, HKDF output limits, KMAC key limits, and argument checks. */

#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/test.h"
#include "symmetric_vectors.h"

#define N(a) (sizeof(a) / sizeof((a)[0]))
#define MAX  512

static uint8_t buf_a[MAX], buf_b[MAX], buf_c[MAX], buf_d[MAX], out[MAX], exp_[MAX];

/**
 * Decodes a hexadecimal vector, recording a test failure for malformed input.
 *
 * @param[out] dst decoded bytes, at most MAX
 * @param hex NUL-terminated hexadecimal string
 * @return The number of bytes decoded.
 */
static size_t unhex(uint8_t *dst, const char *hex) {
    size_t n = pqh_test_unhex(dst, MAX, hex);
    CHECK(n != (size_t)-1);
    return n == (size_t)-1 ? 0 : n;
}

/**
 * Whether a hash identifier names a SHA-2 function.
 *
 * @param h hash identifier
 * @return 1 for SHA-256, SHA-384 and SHA-512, 0 otherwise.
 */
static int is_sha2(PQH_HASH_ID h) {
    return h == PQH_HASH_SHA256 || h == PQH_HASH_SHA384 || h == PQH_HASH_SHA512;
}

/**
 * Hashes a message incrementally, fed in pieces of a given size.
 *
 * @param h hash identifier (SHA-2 or SHA-3)
 * @param msg the message
 * @param len its length
 * @param step size of each update
 * @param[out] digest the digest, pqh_hash_len(h) bytes
 * @return The first failing status, or PQH_SUCCESS.
 */
static PQH_STATUS incremental(PQH_HASH_ID h, const uint8_t *msg, size_t len, size_t step,
                              uint8_t *digest) {
    PQH_STATUS ret;

    if (is_sha2(h)) {
        pqh_sha2_ctx ctx;
        ret = h == PQH_HASH_SHA256   ? pqh_sha256_init(&ctx)
              : h == PQH_HASH_SHA384 ? pqh_sha384_init(&ctx)
                                     : pqh_sha512_init(&ctx);
        for (size_t i = 0; ret == PQH_SUCCESS && i < len; i += step) {
            ret = pqh_sha2_update(&ctx, msg + i, len - i < step ? len - i : step);
        }
        if (ret == PQH_SUCCESS) {
            return pqh_sha2_final(&ctx, digest);
        }
        pqh_sha2_release(&ctx);
        return ret;
    } else {
        pqh_sha3_ctx ctx;
        ret = h == PQH_HASH_SHA3_256   ? pqh_sha3_256_init(&ctx)
              : h == PQH_HASH_SHA3_384 ? pqh_sha3_384_init(&ctx)
                                       : pqh_sha3_512_init(&ctx);
        for (size_t i = 0; ret == PQH_SUCCESS && i < len; i += step) {
            ret = pqh_sha3_update(&ctx, msg + i, len - i < step ? len - i : step);
        }
        if (ret == PQH_SUCCESS) {
            return pqh_sha3_final(&ctx, digest);
        }
        pqh_sha3_release(&ctx);
        return ret;
    }
}

/* SHA-2 and SHA-3 known answers, one-shot and incremental with several piece sizes. */
static void test_digests(void) {
    for (size_t i = 0; i < N(digest_vectors); i++) {
        const DIGEST_VECTOR *v = &digest_vectors[i];
        size_t mlen = unhex(buf_a, v->msg), dlen = unhex(exp_, v->digest);
        static const size_t steps[] = {1, 3, 64, 1000};

        CHECK_EQ_INT(pqh_hash_len(v->hash), dlen);
        memset(out, 0, sizeof(out));
        CHECK_EQ_INT(pqh_hash(v->hash, out, buf_a, mlen), PQH_SUCCESS);
        CHECK(memcmp(out, exp_, dlen) == 0);
        for (size_t s = 0; s < N(steps); s++) {
            memset(out, 0, sizeof(out));
            CHECK_EQ_INT(incremental(v->hash, buf_a, mlen, steps[s], out), PQH_SUCCESS);
            CHECK(memcmp(out, exp_, dlen) == 0);
        }
    }
    CHECK_EQ_INT(pqh_hash_len(PQH_HASH__COUNT), 0);
    CHECK_EQ_INT(pqh_hash(PQH_HASH__COUNT, out, buf_a, 1), PQH_ERR_INVALID_ARG);
}

/* SHAKE known answers, one-shot and squeezed in pieces. */
static void test_xofs(void) {
    for (size_t i = 0; i < N(xof_vectors); i++) {
        const XOF_VECTOR *v = &xof_vectors[i];
        size_t mlen = unhex(buf_a, v->msg), olen = unhex(exp_, v->out);
        static const size_t pieces[] = {1, 7, 56};
        pqh_sha3_ctx ctx;
        size_t off = 0;

        memset(out, 0, sizeof(out));
        CHECK_EQ_INT(v->bits == 128 ? pqh_shake128(out, olen, buf_a, mlen)
                                    : pqh_shake256(out, olen, buf_a, mlen),
                     PQH_SUCCESS);
        CHECK(memcmp(out, exp_, olen) == 0);

        /* absorb byte by byte, squeeze in three pieces */
        memset(out, 0, sizeof(out));
        CHECK_EQ_INT(v->bits == 128 ? pqh_shake128_init(&ctx) : pqh_shake256_init(&ctx),
                     PQH_SUCCESS);
        for (size_t j = 0; j < mlen; j++) {
            CHECK_EQ_INT(pqh_sha3_update(&ctx, buf_a + j, 1), PQH_SUCCESS);
        }
        for (size_t p = 0; p < N(pieces); p++) {
            CHECK_EQ_INT(pqh_shake_squeeze(&ctx, out + off, pieces[p]), PQH_SUCCESS);
            off += pieces[p];
        }
        CHECK_EQ_INT(off, olen);
        CHECK(memcmp(out, exp_, olen) == 0);
        /* SHAKE contexts have no final(); a fixed-output final is refused and releases */
        CHECK_EQ_INT(pqh_sha3_final(&ctx, out), PQH_ERR_INVALID_ARG);
        CHECK(ctx.state == NULL);
        pqh_sha3_release(&ctx);
    }
    CHECK_EQ_INT(pqh_shake128(NULL, 0, NULL, 0), PQH_SUCCESS);
}

/**
 * Computes an HMAC incrementally, with the data fed in pieces of a given size.
 *
 * @param h hash identifier
 * @param key key
 * @param key_len key length
 * @param data data
 * @param len data length
 * @param step piece size, at least 1
 * @param[out] mac the MAC
 * @return The first status that is not PQH_SUCCESS, or PQH_SUCCESS.
 */
static PQH_STATUS hmac_incremental(PQH_HASH_ID h, const uint8_t *key, size_t key_len,
                                   const uint8_t *data, size_t len, size_t step, uint8_t *mac) {
    pqh_hmac_ctx ctx;
    PQH_STATUS ret = pqh_hmac_init(&ctx, h, key, key_len);

    for (size_t off = 0; ret == PQH_SUCCESS && off < len; off += step) {
        ret = pqh_hmac_update(&ctx, data + off, len - off < step ? len - off : step);
    }
    if (ret == PQH_SUCCESS) {
        return pqh_hmac_final(&ctx, mac);
    }
    pqh_hmac_release(&ctx);
    return ret;
}

/* HMAC known answers (RFC 4231, HMAC-SHA3), one-shot and incremental with several piece sizes,
 * and an empty key. */
static void test_hmac(void) {
    static const size_t steps[] = {1, 7, 64, 1000};

    for (size_t i = 0; i < N(hmac_vectors); i++) {
        const HMAC_VECTOR *v = &hmac_vectors[i];
        size_t klen = unhex(buf_a, v->key), dlen = unhex(buf_b, v->data);
        size_t mlen = unhex(exp_, v->mac);

        memset(out, 0, sizeof(out));
        CHECK_EQ_INT(pqh_hmac(v->hash, buf_a, klen, buf_b, dlen, out), PQH_SUCCESS);
        CHECK(memcmp(out, exp_, mlen) == 0);
        for (size_t s = 0; s < N(steps); s++) {
            memset(out, 0, sizeof(out));
            CHECK_EQ_INT(hmac_incremental(v->hash, buf_a, klen, buf_b, dlen, steps[s], out),
                         PQH_SUCCESS);
            CHECK(memcmp(out, exp_, mlen) == 0);
        }
    }
    /* an empty key is valid */
    CHECK_EQ_INT(pqh_hmac(PQH_HASH_SHA256, NULL, 0, NULL, 0, out), PQH_SUCCESS);
}

/* HKDF known answers (RFC 5869) and output-length limits. */
static void test_hkdf(void) {
    for (size_t i = 0; i < N(hkdf_vectors); i++) {
        const HKDF_VECTOR *v = &hkdf_vectors[i];
        size_t ilen = unhex(buf_a, v->ikm), slen = unhex(buf_b, v->salt);
        size_t nlen = unhex(buf_c, v->info), plen = unhex(buf_d, v->prk);
        size_t olen = unhex(exp_, v->okm);

        memset(out, 0, sizeof(out));
        CHECK_EQ_INT(pqh_hkdf_extract(PQH_HASH_SHA256, buf_b, slen, buf_a, ilen, out), PQH_SUCCESS);
        CHECK(memcmp(out, buf_d, plen) == 0);
        memset(out, 0, sizeof(out));
        CHECK_EQ_INT(pqh_hkdf_expand(PQH_HASH_SHA256, buf_d, plen, buf_c, nlen, out, olen),
                     PQH_SUCCESS);
        CHECK(memcmp(out, exp_, olen) == 0);
    }

    /* output length limits: 1 .. 255 * HashLen */
    {
        static uint8_t big[255 * 32 + 1];
        memset(buf_d, 0x01, 32);
        CHECK_EQ_INT(pqh_hkdf_expand(PQH_HASH_SHA256, buf_d, 32, NULL, 0, big, 255 * 32),
                     PQH_SUCCESS);
        CHECK_EQ_INT(pqh_hkdf_expand(PQH_HASH_SHA256, buf_d, 32, NULL, 0, big, 255 * 32 + 1),
                     PQH_ERR_INVALID_ARG);
        CHECK_EQ_INT(pqh_hkdf_expand(PQH_HASH_SHA256, buf_d, 32, NULL, 0, big, 0),
                     PQH_ERR_INVALID_ARG);
        /* a PRK shorter than HashLen is rejected (RFC 5869, section 2.3) */
        CHECK_EQ_INT(pqh_hkdf_expand(PQH_HASH_SHA256, buf_d, 31, NULL, 0, big, 32),
                     PQH_ERR_INVALID_ARG);
    }
}

/* KMAC known answers (SP 800-185), output-length binding and key limits. */
static void test_kmac(void) {
    for (size_t i = 0; i < N(kmac_vectors); i++) {
        const KMAC_VECTOR *v = &kmac_vectors[i];
        size_t klen = unhex(buf_a, v->key), dlen = unhex(buf_b, v->data);
        size_t clen = unhex(buf_c, v->custom), olen = unhex(exp_, v->out);

        memset(out, 0, sizeof(out));
        CHECK_EQ_INT(pqh_kmac(v->kmac, buf_a, klen, buf_b, dlen, buf_c, clen, out, olen),
                     PQH_SUCCESS);
        CHECK(memcmp(out, exp_, olen) == 0);
    }
    /* the output length is an input of KMAC: a shorter output is not a prefix */
    memset(buf_a, 0x40, 32);
    CHECK_EQ_INT(pqh_kmac(PQH_KMAC_256, buf_a, 32, NULL, 0, NULL, 0, out, 64), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_kmac(PQH_KMAC_256, buf_a, 32, NULL, 0, NULL, 0, buf_d, 32), PQH_SUCCESS);
    CHECK(memcmp(out, buf_d, 32) != 0);

    CHECK_EQ_INT(pqh_kmac(PQH_KMAC_128, buf_a, PQH_KMAC_MIN_KEY_LEN - 1, NULL, 0, NULL, 0, out, 32),
                 PQH_ERR_UNSUPPORTED);
    CHECK_EQ_INT(pqh_kmac(PQH_KMAC_128, buf_a, PQH_KMAC_MIN_KEY_LEN, NULL, 0, NULL, 0, out, 32),
                 PQH_SUCCESS);
    CHECK_EQ_INT(pqh_kmac(PQH_KMAC_128, buf_a, 32, NULL, 0, NULL, 0, out, 0), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_kmac((PQH_KMAC_ID)7, buf_a, 32, NULL, 0, NULL, 0, out, 32),
                 PQH_ERR_INVALID_ARG);
}

/* NULL arguments and released contexts are refused. */
static void test_arguments(void) {
    pqh_sha2_ctx c2;
    pqh_sha3_ctx c3;
    pqh_hmac_ctx ch;

    CHECK_EQ_INT(pqh_sha256(NULL, buf_a, 1), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_sha256(out, NULL, 1), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_sha256(out, NULL, 0), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_sha3_256(NULL, buf_a, 1), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_shake256(NULL, 1, buf_a, 1), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_hmac(PQH_HASH__COUNT, buf_a, 1, buf_a, 1, out), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_hmac(PQH_HASH_SHA256, NULL, 1, buf_a, 1, out), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_hkdf_extract(PQH_HASH_SHA256, buf_a, 1, buf_a, 1, NULL), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_sha256_init(NULL), PQH_ERR_INVALID_ARG);

    /* released contexts are refused, and releasing twice is harmless */
    CHECK_EQ_INT(pqh_sha256_init(&c2), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_sha2_final(&c2, out), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_sha2_update(&c2, buf_a, 1), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_sha2_final(&c2, out), PQH_ERR_INVALID_ARG);
    pqh_sha2_release(&c2);
    CHECK_EQ_INT(pqh_sha3_256_init(&c3), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_shake_squeeze(&c3, out, 1), PQH_ERR_INVALID_ARG); /* not a XOF */
    pqh_sha3_release(&c3);
    pqh_sha3_release(&c3);
    CHECK_EQ_INT(pqh_sha3_update(&c3, buf_a, 1), PQH_ERR_INVALID_ARG);

    /* incremental HMAC: arguments, released contexts, and final without output releasing */
    CHECK_EQ_INT(pqh_hmac_init(NULL, PQH_HASH_SHA256, buf_a, 1), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_hmac_init(&ch, PQH_HASH__COUNT, buf_a, 1), PQH_ERR_INVALID_ARG);
    CHECK(ch.state == NULL);
    CHECK_EQ_INT(pqh_hmac_init(&ch, PQH_HASH_SHA256, NULL, 1), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_hmac_init(&ch, PQH_HASH_SHA256, NULL, 0), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_hmac_update(&ch, NULL, 1), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_hmac_final(&ch, NULL), PQH_ERR_INVALID_ARG);
    CHECK(ch.state == NULL);
    CHECK_EQ_INT(pqh_hmac_update(&ch, buf_a, 1), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(pqh_hmac_final(&ch, out), PQH_ERR_INVALID_ARG);
    pqh_hmac_release(&ch);
    pqh_hmac_release(NULL);
}

/* Every primitive returns PQH_ERR_NOT_INIT before PQH_init(). */
static void test_requires_init(void) {
    pqh_sha2_ctx c2;
    pqh_sha3_ctx c3;

    CHECK_EQ_INT(pqh_sha256(out, buf_a, 1), PQH_ERR_NOT_INIT);
    CHECK_EQ_INT(pqh_sha3_256(out, buf_a, 1), PQH_ERR_NOT_INIT);
    CHECK_EQ_INT(pqh_shake128(out, 1, buf_a, 1), PQH_ERR_NOT_INIT);
    CHECK_EQ_INT(pqh_sha512_init(&c2), PQH_ERR_NOT_INIT);
    CHECK(c2.state == NULL);
    CHECK_EQ_INT(pqh_shake256_init(&c3), PQH_ERR_NOT_INIT);
    CHECK(c3.state == NULL);
    CHECK_EQ_INT(pqh_hmac(PQH_HASH_SHA256, buf_a, 1, buf_a, 1, out), PQH_ERR_NOT_INIT);
    {
        pqh_hmac_ctx ch;
        CHECK_EQ_INT(pqh_hmac_init(&ch, PQH_HASH_SHA256, buf_a, 1), PQH_ERR_NOT_INIT);
        CHECK(ch.state == NULL);
    }
    CHECK_EQ_INT(pqh_hkdf_extract(PQH_HASH_SHA256, buf_a, 1, buf_a, 1, out), PQH_ERR_NOT_INIT);
    CHECK_EQ_INT(pqh_kmac(PQH_KMAC_128, buf_a, 32, buf_a, 1, NULL, 0, out, 32), PQH_ERR_NOT_INIT);
}

int main(void) {
    test_requires_init();
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    test_digests();
    test_xofs();
    test_hmac();
    test_hkdf();
    test_kmac();
    test_arguments();
    PQH_destroy();
    return TEST_RESULT();
}
