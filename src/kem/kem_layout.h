/* SPDX-License-Identifier: Apache-2.0 */

/* Byte layouts of the KEM algorithms (common/layout.h): their values, and the generated table
 * of the enabled algorithms' layouts. tests/hybrid/test_kem_algs.c checks them against the
 * specifications. Internal; not installed. */

#ifndef PQH_KEM_LAYOUT_H
#define PQH_KEM_LAYOUT_H

#include <pqhybrid/kem.h>

#include "common/components/components.h"
#include "common/layout.h"

typedef enum {
    PQH_KEM_VALUE_PK,
    PQH_KEM_VALUE_CT,
    PQH_KEM_VALUE_SS,
    PQH_KEM_VALUE_SK,
    PQH_KEM_VALUE__COUNT
} PQH_KEM_VALUE;

/* Component of a part that belongs to the whole value, such as a seed or a combined secret. */
#define PQH_KEM_LAYOUT_WHOLE PQH_KEM_COMP__COUNT

/* A KEM value's layout: parts whose component is a PQH_KEM_COMP_ID or PQH_KEM_LAYOUT_WHOLE. */
typedef PQH_LAYOUT_PART PQH_KEM_LAYOUT_PART;
typedef PQH_LAYOUT PQH_KEM_LAYOUT;

/* A variant's layout function, generated in its variant.c, and the algorithm it describes. */
typedef struct {
    const PQH_KEM *algorithm;
    void (*describe)(PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out);
} PQH_KEM_LAYOUT_ENTRY;

/* Layouts of the enabled KEM algorithms, NULL-terminated, generated in kem_table.c. */
PQH_INTERNAL extern const PQH_KEM_LAYOUT_ENTRY *const pqh_kem_layouts[];

/**
 * Appends a fixed-length part to a layout (pqh_layout_add()).
 *
 * @param[in,out] layout the layout; a part beyond PQH_LAYOUT_MAX_PARTS is dropped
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
