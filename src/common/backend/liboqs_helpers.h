/* SPDX-License-Identifier: Apache-2.0 */

/* liboqs backend helpers (docs/DESIGN.md, sections 9.2-9.3, 10.1 and 13.1). Internal; not
 * installed.
 *
 * liboqs keeps process-wide state (its random source, CPU feature detection). pqhybrid never
 * changes it: PQH_init() calls OQS_init(), which is idempotent, and PQH_destroy() does not call
 * OQS_destroy(), which would affect every other liboqs user in the process.
 *
 * liboqs reports failures as an OQS_STATUS without detail; backend functions turn it into a log
 * record (component "backend/liboqs"): ERROR with PQH_LIBOQS_FAIL() for a failure, DEBUG with
 * PQH_LIBOQS_REJECT() for input from a peer that liboqs rejects (an ML-KEM encapsulation key
 * failing the FIPS 203 modulus check). */

#ifndef PQH_LIBOQS_HELPERS_H
#define PQH_LIBOQS_HELPERS_H

#include <oqs/oqs.h>

/* The minimum version holds for the headers compiled against, as well as for the installation
 * found at configure time and the library loaded at run time (docs/DESIGN.md, section 9.3). */
#if !defined(PQH_LIBOQS_MIN_VERSION_NUMBER) || !defined(PQH_LIBOQS_MIN_VERSION_TEXT)
#error "PQH_LIBOQS_MIN_VERSION_NUMBER/TEXT not defined: build with CMake"
#endif
#if !defined(OQS_VERSION_MAJOR) || !defined(OQS_VERSION_MINOR) || !defined(OQS_VERSION_PATCH) ||   \
    OQS_VERSION_MAJOR * 10000 + OQS_VERSION_MINOR * 100 + OQS_VERSION_PATCH <                      \
        PQH_LIBOQS_MIN_VERSION_NUMBER
#error "pqhybrid requires liboqs 0.17.0 or later (headers of an older version are in use)"
#endif

#include "../internal.h"
#include "../log.h"

/**
 * Initialises liboqs (OQS_init()) after checking the version of the library loaded at run time.
 *
 * @return PQH_SUCCESS, or PQH_ERROR if the loaded liboqs is older than the minimum version.
 */
PQH_INTERNAL PQH_STATUS pqh_liboqs_init(void);

/**
 * Reports a failed liboqs call: logs it at ERROR, or at DEBUG when the failure is a rejection of
 * peer input.
 *
 * @param level PQH_LOG_ERROR or PQH_LOG_DEBUG
 * @param function name of the failing pqhybrid function (__func__)
 * @param alg liboqs algorithm, e.g. "ML-KEM-768"
 * @param what fixed text naming the failed operation, e.g. "keypair"
 * @param status the OQS_STATUS returned
 * @return PQH_ERROR.
 */
PQH_INTERNAL PQH_STATUS pqh_liboqs_fail(PQH_LOG_LEVEL level, const char *function, const char *alg,
                                        const char *what, OQS_STATUS status);

/* pqh_liboqs_fail() at ERROR with the calling function's name; evaluates to PQH_ERROR. */
#define PQH_LIBOQS_FAIL(alg, what, status)                                                         \
    pqh_liboqs_fail(PQH_LOG_ERROR, __func__, alg, what, status)
/* pqh_liboqs_fail() at DEBUG, for rejected peer input; evaluates to PQH_ERROR. */
#define PQH_LIBOQS_REJECT(alg, what, status)                                                       \
    pqh_liboqs_fail(PQH_LOG_DEBUG, __func__, alg, what, status)

#endif /* PQH_LIBOQS_HELPERS_H */
