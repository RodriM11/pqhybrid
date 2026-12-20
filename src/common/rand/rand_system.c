/* SPDX-License-Identifier: Apache-2.0 */

/* Operating-system random source: getrandom() on Linux, getentropy() on macOS. */

#if defined(__linux__)
#define _GNU_SOURCE
#include <errno.h>
#include <sys/random.h>
#elif defined(__APPLE__)
#include <sys/random.h>
#include <unistd.h>
#else
#error "no system random source for this platform"
#endif

#include "rand.h"

PQH_STATUS pqh_randombytes_system(uint8_t *buf, size_t len) {
#if defined(__linux__)
    while (len > 0) {
        ssize_t n = getrandom(buf, len, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return PQH_ERROR;
        }
        buf += (size_t)n;
        len -= (size_t)n;
    }
    return PQH_SUCCESS;
#elif defined(__APPLE__)
    /* getentropy() accepts at most 256 bytes per call. */
    while (len > 0) {
        size_t chunk = len < 256 ? len : 256;
        if (getentropy(buf, chunk) != 0) {
            return PQH_ERROR;
        }
        buf += chunk;
        len -= chunk;
    }
    return PQH_SUCCESS;
#endif
}
