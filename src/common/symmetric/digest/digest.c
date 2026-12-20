/* SPDX-License-Identifier: Apache-2.0 */

#include "digest.h"

#include "sha2.h"
#include "sha3.h"

size_t pqh_hash_len(PQH_HASH_ID h) {
    switch (h) {
    case PQH_HASH_SHA256:
    case PQH_HASH_SHA3_256:
        return 32;
    case PQH_HASH_SHA384:
    case PQH_HASH_SHA3_384:
        return 48;
    case PQH_HASH_SHA512:
    case PQH_HASH_SHA3_512:
        return 64;
    case PQH_HASH__COUNT:
        break;
    }
    return 0;
}

PQH_STATUS pqh_hash(PQH_HASH_ID h, uint8_t *out, const uint8_t *in, size_t len) {
    switch (h) {
    case PQH_HASH_SHA256:
        return pqh_sha256(out, in, len);
    case PQH_HASH_SHA384:
        return pqh_sha384(out, in, len);
    case PQH_HASH_SHA512:
        return pqh_sha512(out, in, len);
    case PQH_HASH_SHA3_256:
        return pqh_sha3_256(out, in, len);
    case PQH_HASH_SHA3_384:
        return pqh_sha3_384(out, in, len);
    case PQH_HASH_SHA3_512:
        return pqh_sha3_512(out, in, len);
    case PQH_HASH__COUNT:
        break;
    }
    return PQH_ERR_INVALID_ARG;
}
