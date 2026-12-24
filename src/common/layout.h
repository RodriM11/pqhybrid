/* SPDX-License-Identifier: Apache-2.0 */

/* Byte layouts of the algorithms (docs/DESIGN.md, section 19.1), shared by KEMs (kem_layout.h)
 * and signatures (sig_layout.h): for each value of an algorithm, its parts in wire order. Each
 * construction describes its own layout; the construction documents draw it (tools/pqh_info
 * --layouts, scripts/check_constructions.py) and the algorithm tests check it against the
 * specifications. Internal; not installed. */

#ifndef PQH_LAYOUT_H
#define PQH_LAYOUT_H

#include "internal.h"
#include "layout_generated.h" /* PQH_LAYOUT_MAX_PARTS: one part per component, for the
                                 algorithm with the most components */

typedef struct {
    unsigned int component; /* the component the part belongs to (a PQH_KEM_COMP_ID or
                            PQH_SIG_COMP_ID), or the type's WHOLE value for the whole value */
    const char *content;    /* what the part holds, e.g. "ek" */
    size_t min_length;      /* in bytes; below length for a variable-length part (ECDSA DER) */
    size_t length;          /* in bytes; the maximum for a variable-length part */
} PQH_LAYOUT_PART;

typedef struct {
    size_t count;         /* number of parts */
    int pqhybrid_defined; /* 1 if the specification does not define this value's encoding */
    PQH_LAYOUT_PART part[PQH_LAYOUT_MAX_PARTS];
} PQH_LAYOUT;

/**
 * Appends a part to a layout.
 *
 * @param[in,out] layout the layout; a part beyond PQH_LAYOUT_MAX_PARTS is dropped
 * @param component the component the part belongs to, or the whole-value marker
 * @param content what the part holds (a static string)
 * @param min_length its shortest length in bytes; length for a fixed-length part
 * @param length its length in bytes, the longest for a variable-length part
 */
PQH_INTERNAL void pqh_layout_add(PQH_LAYOUT *layout, unsigned int component, const char *content,
                                 size_t min_length, size_t length);

#endif /* PQH_LAYOUT_H */
