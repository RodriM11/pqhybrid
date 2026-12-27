/* SPDX-License-Identifier: Apache-2.0 */

/* The encoding and validation rules that pqhybrid's classical components add on top of their
 * backend (docs/DESIGN.md, section 7.2): small-order XDH points, non-uncompressed or off-curve EC
 * points, and EC private keys outside [1, n-1]. The algorithms themselves are the backend's and
 * are not tested here (section 15.2). */

#include <string.h>

#include <pqhybrid/pqhybrid.h>

#include "../common/hex.h"
#include "../common/test.h"
#include "common/component_kem/component_kem.h"
#include "common/component_sig/component_sig.h"

static uint8_t a[256], b[256], c[256], d[256], e[256], out[256], out2[256];

/**
 * Decodes a hexadecimal vector, recording a test failure for malformed input.
 *
 * @param[out] dst decoded bytes, at most sizeof(a)
 * @param hex NUL-terminated hexadecimal string
 * @return The number of bytes decoded.
 */
static size_t unhex(uint8_t *dst, const char *hex) {
    size_t n = pqh_test_unhex(dst, sizeof(a), hex);
    CHECK(n != (size_t)-1);
    return n;
}

/**
 * Checks the small-order rule of an XDH component: the all-zero peer point gives an all-zero
 * output, which decapsulation, encapsulation and derandomised encapsulation reject, leaving the
 * shared secret cleansed. Skipped if the component is not in the build.
 *
 * @param id X25519 or X448
 */
static void xdh_rules(PQH_KEM_COMP_ID id) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(id);

    if (!pqh_comp_kem_available(id)) {
        return;
    }
    CHECK_EQ_INT(pqh_comp_kem_keypair(id, b, a), PQH_SUCCESS);
    memset(d, 0, m->ct_len);
    memset(out, 0xa5, m->ss_len);
    CHECK_EQ_INT(pqh_comp_kem_decaps(id, out, d, a), PQH_ERROR);
    CHECK(pqh_all_zero(out, m->ss_len));
    memset(out, 0xa5, m->ss_len);
    CHECK_EQ_INT(pqh_comp_kem_encaps(id, out2, out, d), PQH_ERROR);
    CHECK(pqh_all_zero(out, m->ss_len));
    memset(out, 0xa5, m->ss_len);
    CHECK_EQ_INT(pqh_comp_kem_encaps_derand(id, out2, out, d, a), PQH_ERROR);
    CHECK(pqh_all_zero(out, m->ss_len));
}

/* Group orders, big-endian. */
static const char *const order_p256 =
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
static const char *const order_p384 =
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
    "581a0db248b0a77aecec196accc52973";

/**
 * Checks the EC encodings and validation rules of one curve, shared by its ECDH and ECDSA
 * components: uncompressed points, rejection of compressed, infinity and off-curve points,
 * private scalars 0 and n rejected, 1 and n - 1 accepted, the public key of a private scalar
 * (Q = d * G) equal to that of OpenSSL's key generation, the same for ECDH and ECDSA, and
 * derandomised encapsulation with scalar coins (1 gives the generator; 0, n and an off-curve
 * public key are rejected). Skipped if either component is not in the build.
 *
 * @param kem the curve's ECDH component
 * @param sig the curve's ECDSA component
 * @param order the curve's group order n (hex, big-endian)
 */
static void ec_rules(PQH_KEM_COMP_ID kem, PQH_SIG_COMP_ID sig, const char *order) {
    const PQH_KEM_COMP_META *m = pqh_kem_comp_meta(kem);
    size_t n_len = m->sk_len, sig_len = 0;
    uint8_t n[48], msg[1] = {0x61};

    if (!pqh_comp_kem_available(kem) || !pqh_comp_sig_available(sig)) {
        return;
    }
    unhex(n, order);
    CHECK_EQ_INT(pqh_comp_kem_keypair(kem, a, b), PQH_SUCCESS);
    CHECK_EQ_INT(a[0], 0x04); /* SEC1 uncompressed */
    CHECK_EQ_INT(pqh_comp_kem_encaps(kem, c, out, a), PQH_SUCCESS);
    CHECK_EQ_INT(c[0], 0x04);

    /* a compressed-point prefix, the point at infinity, and an off-curve point are rejected */
    memcpy(d, c, m->ct_len);
    d[0] = 0x02;
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, d, b), PQH_ERROR);
    CHECK(pqh_all_zero(out, m->ss_len));
    memset(d, 0, m->ct_len);
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, d, b), PQH_ERROR);
    memcpy(d, c, m->ct_len);
    d[m->ct_len - 1] ^= 1;
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, d, b), PQH_ERROR);
    d[0] = 0x02;
    CHECK_EQ_INT(pqh_comp_kem_encaps(kem, e, out, d), PQH_ERROR);

    /* private keys: 0 and n are rejected, n - 1 and 1 are accepted */
    memset(d, 0, n_len);
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, c, d), PQH_ERROR);
    CHECK_EQ_INT(pqh_comp_sig_sign(sig, out, &sig_len, msg, 1, NULL, 0, d), PQH_ERROR);
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, c, n), PQH_ERROR);
    memcpy(d, n, n_len);
    d[n_len - 1] -= 1;
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, c, d), PQH_SUCCESS);
    memset(d, 0, n_len);
    d[n_len - 1] = 1;
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, c, d), PQH_SUCCESS);
    CHECK(memcmp(out, c + 1, n_len) == 0); /* 1 * P = P: the shared secret is P's x-coordinate */
    CHECK_EQ_INT(pqh_comp_sig_sign(sig, out, &sig_len, msg, 1, NULL, 0, d), PQH_SUCCESS);
    CHECK_EQ_INT(out[0], 0x30); /* DER SEQUENCE */

    /* public key of a private scalar: that of a generated key pair; 1 gives the generator, whose
     * x-coordinate is the shared secret with scalar 1; 0 and n are rejected */
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(kem, d, b), PQH_SUCCESS);
    CHECK(memcmp(d, a, m->pk_len) == 0);
    memset(d, 0, m->pk_len);
    CHECK_EQ_INT(pqh_comp_sig_pk_from_sk(sig, d, b), PQH_SUCCESS); /* the same key pair */
    CHECK(memcmp(d, a, m->pk_len) == 0);
    CHECK_EQ_INT(pqh_comp_sig_sign(sig, out, &sig_len, msg, 1, NULL, 0, b), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_sig_verify(sig, msg, 1, out, sig_len, NULL, 0, a), PQH_SUCCESS);
    memset(c, 0, n_len);
    c[n_len - 1] = 1;
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(kem, d, c), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_kem_decaps(kem, out, d, c), PQH_SUCCESS);
    CHECK(memcmp(out, d + 1, n_len) == 0);
    memset(c, 0, n_len);
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(kem, d, c), PQH_ERROR);
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(kem, d, n), PQH_ERROR);

    /* derandomised encapsulation: coins 1 give the generator as ct and pk's x-coordinate as ss;
     * coins 0 and n are rejected, with ss cleansed; an off-curve pk is rejected */
    c[n_len - 1] = 1;
    CHECK_EQ_INT(pqh_comp_kem_encaps_derand(kem, d, out, a, c), PQH_SUCCESS);
    CHECK_EQ_INT(pqh_comp_kem_pk_from_sk(kem, e, c), PQH_SUCCESS);
    CHECK(memcmp(d, e, m->ct_len) == 0);
    CHECK(memcmp(out, a + 1, n_len) == 0);
    c[n_len - 1] = 0;
    memset(out, 0xa5, m->ss_len);
    CHECK_EQ_INT(pqh_comp_kem_encaps_derand(kem, d, out, a, c), PQH_ERROR);
    CHECK(pqh_all_zero(out, m->ss_len));
    CHECK_EQ_INT(pqh_comp_kem_encaps_derand(kem, d, out, a, n), PQH_ERROR);
    c[n_len - 1] = 1;
    memcpy(e, a, m->pk_len);
    e[m->pk_len - 1] ^= 1;
    CHECK_EQ_INT(pqh_comp_kem_encaps_derand(kem, d, out, e, c), PQH_ERROR);
}

int main(void) {
    CHECK_EQ_INT(PQH_init(), PQH_SUCCESS);
    xdh_rules(PQH_COMP_X25519);
    xdh_rules(PQH_COMP_X448);
    ec_rules(PQH_COMP_ECDH_P256, PQH_COMP_ECDSA_P256_SHA256, order_p256);
    ec_rules(PQH_COMP_ECDH_P384, PQH_COMP_ECDSA_P384_SHA384, order_p384);
    PQH_destroy();
    return TEST_RESULT();
}
