/* SPDX-License-Identifier: Apache-2.0 */

/* Byte layouts of the KEM algorithms (docs/DESIGN.md, section 19.1): for each value of an
 * algorithm, its parts in wire order. Each construction describes its own layout; the
 * construction documents draw it (tools/pqh_info --layouts, scripts/check_constructions.py) and
 * tests/hybrid/test_kem_algs.c checks it against the specifications. Internal; not installed. */

#ifndef PQH_KEM_LAYOUT_H
#define PQH_KEM_LAYOUT_H

#include <pqhybrid/kem.h>

#include "common/components/components.h"

typedef enum {
    PQH_KEM_VALUE_PK,
    PQH_KEM_VALUE_CT,
    PQH_KEM_VALUE_SS,
    PQH_KEM_VALUE_SK,
    PQH_KEM_VALUE__COUNT
} PQH_KEM_VALUE;

/* Most parts of one value: one per component (tls_hqckem_03 has three). */
#define PQH_KEM_LAYOUT_MAX_PARTS 3

/* Component of a part that belongs to the whole value, such as a seed or a combined secret. */
#define PQH_KEM_LAYOUT_WHOLE PQH_KEM_COMP__COUNT

typedef struct {
    PQH_KEM_COMP_ID component; /* the component the part belongs to, or PQH_KEM_LAYOUT_WHOLE */
    const char *content;       /* what the part holds, e.g. "ek" */
    size_t length;             /* in bytes */
} PQH_KEM_LAYOUT_PART;

typedef struct {
    size_t count;         /* number of parts */
    int pqhybrid_defined; /* 1 if the specification does not define this value's encoding */
    PQH_KEM_LAYOUT_PART part[PQH_KEM_LAYOUT_MAX_PARTS];
} PQH_KEM_LAYOUT;

/* A variant's layout function, generated in its variant.c, and the algorithm it describes. */
typedef struct {
    const PQH_KEM *algorithm;
    void (*describe)(PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out);
} PQH_KEM_LAYOUT_ENTRY;

/* Layouts of the enabled KEM algorithms, NULL-terminated, generated in kem_table.c. */
PQH_INTERNAL extern const PQH_KEM_LAYOUT_ENTRY *const pqh_kem_layouts[];

/**
 * Appends a part to a layout.
 *
 * @param[in,out] layout the layout; must have fewer than PQH_KEM_LAYOUT_MAX_PARTS parts
 * @param component the component the part belongs to, or PQH_KEM_LAYOUT_WHOLE
 * @param content what the part holds (a static string)
 * @param length its length in bytes
 */
PQH_INTERNAL void pqh_kem_layout_add(PQH_KEM_LAYOUT *layout, PQH_KEM_COMP_ID component,
                                     const char *content, size_t length);

/**
 * Describes one value of an enabled algorithm.
 *
 * @param method_name the algorithm's name
 * @param value the value
 * @param[out] out its layout
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a NULL argument or an unknown value;
 *         PQH_ERR_UNSUPPORTED for an algorithm that is not enabled.
 */
PQH_INTERNAL PQH_STATUS pqh_kem_layout(const char *method_name, PQH_KEM_VALUE value,
                                       PQH_KEM_LAYOUT *out);

#endif /* PQH_KEM_LAYOUT_H */
