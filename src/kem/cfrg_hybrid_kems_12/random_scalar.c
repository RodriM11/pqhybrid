/* SPDX-License-Identifier: Apache-2.0 */

/* RandomScalar; see random_scalar.h. */

#include <string.h>

#include "random_scalar.h"

#include "common/components/ec_scalar.h"
#include "common/symmetric/symmetric.h"

/* Prefix of the SHAKE256 input; the component's name follows. */
static const char dst_prefix[] = "pqhybrid:RandomScalar:";

/**
 * Group order of an ECDH component.
 *
 * @param id the component
 * @return The big-endian order, or NULL for a component that is not ECDH P-256 or P-384.
 */
static const uint8_t *ecdh_order(PQH_KEM_COMP_ID id) {
    switch (id) {
    case PQH_COMP_ECDH_P256:
        return pqh_ec_order_p256;
    case PQH_COMP_ECDH_P384:
        return pqh_ec_order_p384;
    default:
        return NULL;
    }
}

/**
 * Whether the component is one RandomScalar is defined for.
 *
 * @param id the component
 * @return 1 for X25519, X448, ECDH-P256 and ECDH-P384, 0 otherwise.
 */
static int supported(PQH_KEM_COMP_ID id) {
    return id == PQH_COMP_X25519 || id == PQH_COMP_X448 || ecdh_order(id) != NULL;
}

/**
 * Block source reading a SHAKE256 stream.
 *
 * @param state the SHAKE256 context (pqh_sha3_ctx), already absorbed
 * @param[out] out next len bytes of the stream
 * @param len number of bytes
 * @return PQH_SUCCESS, or PQH_ERROR if SHAKE256 fails.
 */
static PQH_STATUS shake_source(void *state, uint8_t *out, size_t len) {
    return pqh_shake_squeeze(state, out, len) == PQH_SUCCESS ? PQH_SUCCESS : PQH_ERROR;
}

/* Selection of the first valid block (header). */
PQH_STATUS pqh_random_scalar_select(PQH_KEM_COMP_ID id, pqh_random_scalar_source source,
                                    void *state, uint8_t *sk, uint8_t *pk) {
    const uint8_t *order = ecdh_order(id);
    size_t len;
    PQH_STATUS ret = PQH_ERROR;

    if (!supported(id)) {
        return PQH_ERR_UNSUPPORTED;
    }
    len = pqh_kem_comp_meta(id)->sk_len;
    for (int block = 0; block < PQH_RANDOM_SCALAR_MAX_BLOCKS; block++) {
        if (source(state, sk, len) != PQH_SUCCESS) {
            break;
        }
        /* XDH: every block is a valid private key. ECDH: 1 <= block < n. */
        if (order == NULL || pqh_ec_scalar_in_range(sk, order, len)) {
            ret = pk != NULL ? pqh_comp_kem_pk_from_sk(id, pk, sk) : PQH_SUCCESS;
            break;
        }
    }
    if (ret != PQH_SUCCESS) {
        PQH_MEM_cleanse(sk, len);
    }
    return ret;
}

/* SHAKE256 over the domain separator and the seed, then selection (header). */
PQH_STATUS pqh_random_scalar(PQH_KEM_COMP_ID id, const uint8_t *seed, uint8_t *sk, uint8_t *pk) {
    const char *name;
    pqh_sha3_ctx ctx;
    PQH_STATUS ret;

    if (!supported(id)) {
        return PQH_ERR_UNSUPPORTED;
    }
    name = pqh_kem_comp_meta(id)->name;
    ret = pqh_shake256_init(&ctx);
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, (const uint8_t *)dst_prefix, sizeof(dst_prefix) - 1);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, (const uint8_t *)name, strlen(name));
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_sha3_update(&ctx, seed, PQH_RANDOM_SCALAR_SEED_LEN);
    }
    if (ret == PQH_SUCCESS) {
        ret = pqh_random_scalar_select(id, shake_source, &ctx, sk, pk);
    } else {
        ret = PQH_ERROR;
    }
    pqh_sha3_release(&ctx);
    return ret;
}
