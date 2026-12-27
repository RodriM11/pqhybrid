/* SPDX-License-Identifier: Apache-2.0 */

/* Private keys of the NIST curves; see ec_scalar.h. */

#include <string.h>

#include "ec_scalar.h"

const uint8_t pqh_ec_order_p256[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
};

const uint8_t pqh_ec_order_p384[48] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
};

/* One pass computes the borrow of d - n and the OR of d's bytes (header). */
int pqh_ec_scalar_in_range(const uint8_t *d, const uint8_t *n, size_t len) {
    unsigned int borrow = 0, nonzero = 0;

    for (size_t i = len; i-- > 0;) {
        unsigned int diff = (unsigned int)d[i] - (unsigned int)n[i] - borrow;
        borrow = (diff >> 8) & 1u;
        nonzero |= d[i];
    }
    /* borrow = 1 exactly when d < n */
    return (int)(borrow & (((nonzero | (0u - nonzero)) >> 8) & 1u));
}

/* The fixed DER around a private scalar: SEQUENCE, INTEGER 1, OCTET STRING header before it, and
 * [0] { curve OID } after it. */
typedef struct {
    const uint8_t *prefix;
    size_t prefix_len;
    const uint8_t *suffix;
    size_t suffix_len;
    size_t scalar_len;
} EC_PRIVATE_DER;

static const uint8_t p256_prefix[] = {0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20};
static const uint8_t p256_suffix[] = {0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86,
                                      0x48, 0xce, 0x3d, 0x03, 0x01, 0x07}; /* prime256v1 */
static const uint8_t p384_prefix[] = {0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30};
static const uint8_t p384_suffix[] = {0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22};

_Static_assert(sizeof(p256_prefix) + 32 + sizeof(p256_suffix) == PQH_EC_PRIVATE_KEY_LEN(32),
               "P-256 ECPrivateKey length");
_Static_assert(sizeof(p384_prefix) + 48 + sizeof(p384_suffix) == PQH_EC_PRIVATE_KEY_LEN(48),
               "P-384 ECPrivateKey length");

/**
 * The ECPrivateKey framing of a curve.
 *
 * @param curve the curve
 * @return Its framing.
 */
static const EC_PRIVATE_DER *framing(PQH_EC_CURVE curve) {
    static const EC_PRIVATE_DER der[] = {
        {p256_prefix, sizeof(p256_prefix), p256_suffix, sizeof(p256_suffix), 32},
        {p384_prefix, sizeof(p384_prefix), p384_suffix, sizeof(p384_suffix), 48},
    };

    return &der[curve == PQH_EC_P384 ? 1 : 0];
}

/* Framing plus scalar (header). */
size_t pqh_ec_private_key_len(PQH_EC_CURVE curve) {
    const EC_PRIVATE_DER *der = framing(curve);

    return der->prefix_len + der->scalar_len + der->suffix_len;
}

/* Framing around the scalar (header). */
void pqh_ec_private_key_encode(PQH_EC_CURVE curve, uint8_t *out, const uint8_t *d) {
    const EC_PRIVATE_DER *der = framing(curve);

    memcpy(out, der->prefix, der->prefix_len);
    memcpy(out + der->prefix_len, d, der->scalar_len);
    memcpy(out + der->prefix_len + der->scalar_len, der->suffix, der->suffix_len);
}

/* Exact framing, then the scalar (header). */
PQH_STATUS pqh_ec_private_key_decode(PQH_EC_CURVE curve, uint8_t *d, const uint8_t *in) {
    const EC_PRIVATE_DER *der = framing(curve);

    if (memcmp(in, der->prefix, der->prefix_len) != 0 ||
        memcmp(in + der->prefix_len + der->scalar_len, der->suffix, der->suffix_len) != 0) {
        return PQH_ERROR;
    }
    memcpy(d, in + der->prefix_len, der->scalar_len);
    return PQH_SUCCESS;
}

/* The fixed DER of an ECPrivateKey with the public key: SEQUENCE, INTEGER 1, OCTET STRING header
 * before the scalar; [0] { curve OID }, [1] { BIT STRING, no unused bits } between the scalar and
 * the point. */
typedef struct {
    const uint8_t *prefix;
    size_t prefix_len;
    const uint8_t *middle;
    size_t middle_len;
    size_t scalar_len, point_len;
} EC_PRIVATE_DER_WITH_PK;

static const uint8_t p256_pk_prefix[] = {0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20};
static const uint8_t p256_pk_middle[] = {0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
                                         0x03, 0x01, 0x07, 0xa1, 0x44, 0x03, 0x42, 0x00};
static const uint8_t p384_pk_prefix[] = {0x30, 0x81, 0xa4, 0x02, 0x01, 0x01, 0x04, 0x30};
static const uint8_t p384_pk_middle[] = {0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04,
                                         0x00, 0x22, 0xa1, 0x64, 0x03, 0x62, 0x00};

_Static_assert(sizeof(p256_pk_prefix) + 32 + sizeof(p256_pk_middle) + 65 ==
                   PQH_EC_PRIVATE_KEY_WITH_PK_LEN(32),
               "P-256 ECPrivateKey with public key length");
_Static_assert(sizeof(p384_pk_prefix) + 48 + sizeof(p384_pk_middle) + 97 ==
                   PQH_EC_PRIVATE_KEY_WITH_PK_LEN(48),
               "P-384 ECPrivateKey with public key length");

/**
 * The framing of a curve's ECPrivateKey with the public key.
 *
 * @param curve the curve
 * @return Its framing.
 */
static const EC_PRIVATE_DER_WITH_PK *framing_with_pk(PQH_EC_CURVE curve) {
    static const EC_PRIVATE_DER_WITH_PK der[] = {
        {p256_pk_prefix, sizeof(p256_pk_prefix), p256_pk_middle, sizeof(p256_pk_middle), 32, 65},
        {p384_pk_prefix, sizeof(p384_pk_prefix), p384_pk_middle, sizeof(p384_pk_middle), 48, 97},
    };

    return &der[curve == PQH_EC_P384 ? 1 : 0];
}

/* Framing, scalar and point (header). */
size_t pqh_ec_private_key_with_pk_len(PQH_EC_CURVE curve) {
    const EC_PRIVATE_DER_WITH_PK *der = framing_with_pk(curve);

    return der->prefix_len + der->scalar_len + der->middle_len + der->point_len;
}

/* Framing around the scalar and the point (header). */
void pqh_ec_private_key_with_pk_encode(PQH_EC_CURVE curve, uint8_t *out, const uint8_t *d,
                                       const uint8_t *point) {
    const EC_PRIVATE_DER_WITH_PK *der = framing_with_pk(curve);
    uint8_t *o = out;

    memcpy(o, der->prefix, der->prefix_len);
    o += der->prefix_len;
    memcpy(o, d, der->scalar_len);
    o += der->scalar_len;
    memcpy(o, der->middle, der->middle_len);
    o += der->middle_len;
    memcpy(o, point, der->point_len);
}

/* Exact framing, then the scalar and the point (header). */
PQH_STATUS pqh_ec_private_key_with_pk_decode(PQH_EC_CURVE curve, uint8_t *d, uint8_t *point,
                                             const uint8_t *in) {
    const EC_PRIVATE_DER_WITH_PK *der = framing_with_pk(curve);
    const uint8_t *middle = in + der->prefix_len + der->scalar_len;

    if (memcmp(in, der->prefix, der->prefix_len) != 0 ||
        memcmp(middle, der->middle, der->middle_len) != 0) {
        return PQH_ERROR;
    }
    memcpy(d, in + der->prefix_len, der->scalar_len);
    memcpy(point, middle + der->middle_len, der->point_len);
    return PQH_SUCCESS;
}
