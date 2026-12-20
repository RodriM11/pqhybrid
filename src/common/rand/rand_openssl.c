/* SPDX-License-Identifier: Apache-2.0 */

/* OpenSSL random source (docs/DESIGN.md, section 10.2): the SP 800-90A DRBG of pqhybrid's own
 * library context. */

#include <openssl/rand.h>

#include "../backend/openssl_helpers.h"
#include "rand.h"

/* len bytes from the DRBG of pqhybrid's library context; PQH_ERR_NOT_INIT before PQH_init(). */
PQH_STATUS pqh_randombytes_openssl(uint8_t *buf, size_t len) {
    OSSL_LIB_CTX *ctx = pqh_openssl_libctx();

    if (ctx == NULL) {
        return PQH_ERR_NOT_INIT;
    }
    pqh_openssl_err_mark();
    if (RAND_bytes_ex(ctx, buf, len, 0) != 1) {
        return PQH_OPENSSL_FAIL("RAND_bytes_ex");
    }
    pqh_openssl_err_pop();
    return PQH_SUCCESS;
}
