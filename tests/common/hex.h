/* SPDX-License-Identifier: Apache-2.0 */

/* Hexadecimal decoding for test vectors. */

#ifndef PQH_TEST_HEX_H
#define PQH_TEST_HEX_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/**
 * Value of one hexadecimal digit.
 *
 * @param c the character
 * @return 0-15, or -1 if c is not a hexadecimal digit.
 */
static inline int pqh_test_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

/**
 * Decodes a hexadecimal string.
 *
 * @param[out] out decoded bytes
 * @param max capacity of out
 * @param hex NUL-terminated string of hexadecimal digit pairs
 * @return The number of bytes decoded, or (size_t)-1 for an odd length, a non-hex character or
 *         more than max bytes.
 */
static inline size_t pqh_test_unhex(uint8_t *out, size_t max, const char *hex) {
    size_t n = strlen(hex);

    if (n % 2 != 0 || n / 2 > max) {
        return (size_t)-1;
    }
    for (size_t i = 0; i < n / 2; i++) {
        int hi = pqh_test_nibble(hex[2 * i]), lo = pqh_test_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return (size_t)-1;
        }
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return n / 2;
}

#endif /* PQH_TEST_HEX_H */
