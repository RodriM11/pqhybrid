/* SPDX-License-Identifier: Apache-2.0 */

/* Logging (docs/DESIGN.md, section 13.1). Built with and without PQH_LOGGING: without it, the
 * public functions must report PQH_ERR_UNSUPPORTED; with it, records are delivered to the
 * callback according to the level, carry the expected fields, are cut at PQH_LOG_MESSAGE_MAX, and
 * never contain secret bytes. */

#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/test.h"
#include "common/log.h"
#include "common/rand/rand.h"
#include "kem/kem_internal.h"

/* PQH_log_level_string() names every level. */
static void test_level_strings(void) {
    CHECK(strcmp(PQH_log_level_string(PQH_LOG_NONE), "NONE") == 0);
    CHECK(strcmp(PQH_log_level_string(PQH_LOG_ERROR), "ERROR") == 0);
    CHECK(strcmp(PQH_log_level_string(PQH_LOG_WARN), "WARN") == 0);
    CHECK(strcmp(PQH_log_level_string(PQH_LOG_INFO), "INFO") == 0);
    CHECK(strcmp(PQH_log_level_string(PQH_LOG_DEBUG), "DEBUG") == 0);
    CHECK(strcmp(PQH_log_level_string((PQH_LOG_LEVEL)42), "UNKNOWN") == 0);
}

#if defined(PQH_LOGGING)

/* Records captured by the callback, copied because the record is only valid during the call. */
#define MAX_RECORDS 64

typedef struct {
    PQH_LOG_LEVEL level;
    char component[32];
    char function[64];
    char message[PQH_LOG_MESSAGE_MAX + 16];
    size_t message_len;
} CAPTURED;

static CAPTURED records[MAX_RECORDS];
static size_t n_records = 0;
static int user_tag;

/**
 * Bounded copy of a NUL-terminated string.
 *
 * @param[out] dst destination, always NUL-terminated
 * @param dst_len its capacity
 * @param src source string
 */
static void copy_str(char *dst, size_t dst_len, const char *src) {
    size_t n = strlen(src);
    if (n >= dst_len) {
        n = dst_len - 1;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

/**
 * Log callback storing copies of the records, up to MAX_RECORDS.
 *
 * @param record the record
 * @param user must be &user_tag
 */
static void capture(const PQH_LOG_RECORD *record, void *user) {
    CAPTURED *c;

    CHECK(user == &user_tag);
    CHECK(record != NULL && record->component != NULL && record->function != NULL &&
          record->message != NULL);
    if (n_records == MAX_RECORDS || record == NULL) {
        return;
    }
    c = &records[n_records++];
    c->level = record->level;
    copy_str(c->component, sizeof(c->component), record->component);
    copy_str(c->function, sizeof(c->function), record->function);
    c->message_len = strlen(record->message);
    copy_str(c->message, sizeof(c->message), record->message);
}

/**
 * Clears the captured records and sets the capturing callback and the level.
 *
 * @param level level to set
 */
static void reset(PQH_LOG_LEVEL level) {
    n_records = 0;
    CHECK_EQ_INT(PQH_set_log_callback(capture, &user_tag), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_set_log_level(level), PQH_SUCCESS);
}

/* Level validation and the enabled check, with and without a callback. */
static void test_configuration(void) {
    CHECK_EQ_INT(PQH_set_log_level((PQH_LOG_LEVEL)5), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_set_log_level((PQH_LOG_LEVEL)-1), PQH_ERR_INVALID_ARG);
    CHECK_EQ_INT(PQH_set_log_level(PQH_LOG_WARN), PQH_SUCCESS);

    /* no callback: nothing is enabled, whatever the level */
    CHECK_EQ_INT(PQH_set_log_callback(NULL, &user_tag), PQH_SUCCESS);
    CHECK_EQ_INT(PQH_set_log_level(PQH_LOG_DEBUG), PQH_SUCCESS);
    CHECK(!pqh_log_enabled(PQH_LOG_ERROR));

    reset(PQH_LOG_WARN);
    CHECK(pqh_log_enabled(PQH_LOG_ERROR));
    CHECK(pqh_log_enabled(PQH_LOG_WARN));
    CHECK(!pqh_log_enabled(PQH_LOG_INFO));
    CHECK(!pqh_log_enabled(PQH_LOG_NONE));
}

/* Delivery by level, record fields, and no echo of caller-supplied names. */
static void test_levels(void) {
    /* PQH_init() logs at INFO: not delivered at WARN, delivered at INFO */
    PQH_destroy();
    reset(PQH_LOG_WARN);
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    CHECK_EQ_INT(n_records, 0);

    /* backends may log their own initialisation first; the library's record comes last */
    PQH_destroy();
    reset(PQH_LOG_INFO);
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    CHECK(n_records >= 1);
    if (n_records >= 1) {
        const CAPTURED *last = &records[n_records - 1];
        CHECK_EQ_INT(last->level, PQH_LOG_INFO);
        CHECK(strcmp(last->component, "init") == 0);
        CHECK(strcmp(last->function, "PQH_init") == 0);
        CHECK(strstr(last->message, PQH_version()) != NULL);
    }
    for (size_t i = 0; i + 1 < n_records; i++) {
        CHECK(strncmp(records[i].component, "backend/", 8) == 0);
    }

    /* idempotent PQH_init(): no further record */
    {
        size_t before = n_records;
        CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
        CHECK_EQ_INT(n_records, before);
    }

    /* WARN record with its fields */
    reset(PQH_LOG_WARN);
    CHECK(PQH_KEM_new(NULL) == NULL);
    CHECK_EQ_INT(n_records, 1);
    CHECK_EQ_INT(records[0].level, PQH_LOG_WARN);
    CHECK(strcmp(records[0].component, "kem") == 0);
    CHECK(strcmp(records[0].function, "PQH_KEM_new") == 0);

    /* the algorithm name given by the caller is not echoed */
    reset(PQH_LOG_WARN);
    CHECK(PQH_KEM_new("CALLER-TEXT") == NULL);
    CHECK_EQ_INT(n_records, 1);
    CHECK(strstr(records[0].message, "CALLER-TEXT") == NULL);

    /* NONE delivers nothing, ERROR filters out WARN */
    reset(PQH_LOG_NONE);
    CHECK(PQH_KEM_new(NULL) == NULL);
    CHECK_EQ_INT(n_records, 0);
    reset(PQH_LOG_ERROR);
    CHECK(PQH_KEM_new(NULL) == NULL);
    CHECK_EQ_INT(n_records, 0);

    /* removing the callback stops delivery */
    reset(PQH_LOG_DEBUG);
    CHECK_EQ_INT(PQH_set_log_callback(NULL, NULL), PQH_SUCCESS);
    CHECK(PQH_KEM_new(NULL) == NULL);
    CHECK_EQ_INT(n_records, 0);
}

/* Messages are cut at PQH_LOG_MESSAGE_MAX; NULL fields become empty strings. */
static void test_truncation(void) {
    char long_text[2 * PQH_LOG_MESSAGE_MAX];

    memset(long_text, 'a', sizeof(long_text) - 1);
    long_text[sizeof(long_text) - 1] = '\0';
    reset(PQH_LOG_DEBUG);
    pqh_log_emit(PQH_LOG_DEBUG, "test", "test_truncation", "%s", long_text);
    CHECK_EQ_INT(n_records, 1);
    CHECK_EQ_INT(records[0].message_len, PQH_LOG_MESSAGE_MAX - 1);

    /* NULL component and function become empty strings */
    reset(PQH_LOG_DEBUG);
    pqh_log_emit(PQH_LOG_DEBUG, NULL, NULL, "x");
    CHECK_EQ_INT(n_records, 1);
    CHECK(records[0].component[0] == '\0' && records[0].function[0] == '\0');
}

/* Secret material handled on failing paths is filled with SENTINEL; no record may contain it,
 * neither as raw bytes nor as hexadecimal text. */
#define SENTINEL 0xA5
static int fail_ops = 0;

/**
 * Fake key generation writing SENTINEL bytes.
 *
 * @param[out] pk public key
 * @param[out] sk secret key
 * @return PQH_ERROR when fail_ops is set, PQH_SUCCESS otherwise.
 */
static PQH_STATUS fake_keypair(uint8_t *pk, uint8_t *sk) {
    memset(pk, SENTINEL, 8);
    memset(sk, SENTINEL, 16);
    return fail_ops ? PQH_ERROR : PQH_SUCCESS;
}

/**
 * Fake encapsulation writing SENTINEL bytes.
 *
 * @param[out] ct ciphertext
 * @param[out] ss shared secret
 * @param pk public key
 * @return PQH_ERROR when fail_ops is set, PQH_SUCCESS otherwise.
 */
static PQH_STATUS fake_encaps(uint8_t *ct, uint8_t *ss, const uint8_t *pk) {
    (void)pk;
    memset(ct, SENTINEL, 8);
    memset(ss, SENTINEL, 4);
    return fail_ops ? PQH_ERROR : PQH_SUCCESS;
}

/**
 * Fake decapsulation writing SENTINEL bytes.
 *
 * @param[out] ss shared secret
 * @param ct ciphertext (unused)
 * @param sk secret key (unused)
 * @return PQH_ERROR when fail_ops is set, PQH_SUCCESS otherwise.
 */
static PQH_STATUS fake_decaps(uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {
    (void)ct;
    (void)sk;
    memset(ss, SENTINEL, 4);
    return fail_ops ? PQH_ERROR : PQH_SUCCESS;
}

static const PQH_KEM fake_template = {
    .method_name = "TEST-KEM",
    .construction = "test",
    .spec = "none",
    .spec_version = "0",
    .length_public_key = 8,
    .length_secret_key = 16,
    .length_ciphertext = 8,
    .length_shared_secret = 4,
    .keypair = fake_keypair,
    .encaps = fake_encaps,
    .decaps = fake_decaps,
};

/**
 * Random source writing SENTINEL bytes and failing.
 *
 * @param[out] buf output
 * @param len its length
 * @return PQH_ERROR.
 */
static PQH_STATUS failing_rand(uint8_t *buf, size_t len) {
    memset(buf, SENTINEL, len);
    return PQH_ERROR;
}

/**
 * Whether a captured record is printable text with no SENTINEL bytes, raw or in hexadecimal.
 *
 * @param c the record
 * @return 1 if clean, 0 otherwise.
 */
static int record_is_clean(const CAPTURED *c) {
    for (size_t i = 0; i < c->message_len; i++) {
        unsigned char ch = (unsigned char)c->message[i];
        if (ch == SENTINEL || ch < 0x20 || ch > 0x7e) {
            return 0;
        }
    }
    return strstr(c->message, "a5a5") == NULL && strstr(c->message, "A5A5") == NULL;
}

/* Records of failing operations carry no secret bytes; failed decapsulation logs nothing. */
static void test_no_secrets(void) {
    uint8_t pk[8], sk[16], ct[8], ss[4], buf[32];
    PQH_KEM *kem = pqh_kem_new_from_template(&fake_template);

    CHECK(kem != NULL);
    if (kem == NULL) {
        return;
    }
    reset(PQH_LOG_DEBUG);
    fail_ops = 1;
    CHECK_EQ_INT(PQH_KEM_keypair(kem, pk, sk), PQH_ERROR);
    CHECK_EQ_INT(PQH_KEM_encaps(kem, ct, ss, pk), PQH_ERROR);
    CHECK_EQ_INT(n_records, 2);
    CHECK_EQ_INT(records[0].level, PQH_LOG_ERROR);
    CHECK(strstr(records[0].message, "TEST-KEM") != NULL);

    /* a failed decapsulation produces no record (section 13.1) */
    CHECK_EQ_INT(PQH_KEM_decaps(kem, ss, ct, sk), PQH_ERROR);
    CHECK_EQ_INT(n_records, 2);
    fail_ops = 0;

    pqh_rand_set_test_override(failing_rand);
    CHECK_EQ_INT(pqh_randombytes(buf, sizeof(buf)), PQH_ERROR);
    pqh_rand_set_test_override(NULL);
    CHECK_EQ_INT(n_records, 3);
    CHECK(strcmp(records[2].component, "rand") == 0);

    for (size_t i = 0; i < n_records; i++) {
        CHECK(record_is_clean(&records[i]));
    }
    PQH_KEM_free(kem);
}

int main(void) {
    test_level_strings();
    test_configuration();
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    test_levels();
    test_truncation();
    test_no_secrets();
    CHECK_EQ_INT(PQH_set_log_callback(NULL, NULL), PQH_SUCCESS);
    PQH_destroy();
    return TEST_RESULT();
}

#else

int main(void) {
    test_level_strings();
    CHECK_EQ_INT(PQH_set_log_callback(NULL, NULL), PQH_ERR_UNSUPPORTED);
    CHECK_EQ_INT(PQH_set_log_level(PQH_LOG_DEBUG), PQH_ERR_UNSUPPORTED);

    /* the macros compile, type-check their arguments and do nothing */
    pqh_log_error("test", "%d %s", 1, "x");
    pqh_log_debug("test", "no arguments");
    return TEST_RESULT();
}

#endif
