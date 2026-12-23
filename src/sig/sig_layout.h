/* SPDX-License-Identifier: Apache-2.0 */

/* Byte layouts of the signature algorithms (common/layout.h): their values, and the generated
 * table of the enabled algorithms' layouts. tests/hybrid/test_sig_algs.c checks them against the
 * specifications. Internal; not installed. */

#ifndef PQH_SIG_LAYOUT_H
#define PQH_SIG_LAYOUT_H

#include <pqhybrid/sig.h>

#include "common/components/components.h"
#include "common/layout.h"

typedef enum {
    PQH_SIG_VALUE_PK,
    PQH_SIG_VALUE_SK,
    PQH_SIG_VALUE_SIG,
    PQH_SIG_VALUE__COUNT
} PQH_SIG_VALUE;

/* Component of a part that belongs to the whole value. */
#define PQH_SIG_LAYOUT_WHOLE PQH_SIG_COMP__COUNT

/* A variant's layout function, generated in its variant.c, and the algorithm it describes. */
typedef struct {
    const PQH_SIG *algorithm;
    void (*describe)(PQH_SIG_VALUE value, PQH_LAYOUT *out);
} PQH_SIG_LAYOUT_ENTRY;

/* Layouts of the enabled signature algorithms, NULL-terminated, generated in sig_table.c. */
PQH_INTERNAL extern const PQH_SIG_LAYOUT_ENTRY *const pqh_sig_layouts[];

/**
 * Appends a part to a layout (pqh_layout_add()).
 *
 * @param[in,out] layout the layout; a part beyond PQH_LAYOUT_MAX_PARTS is dropped
 * @param component the component the part belongs to, or PQH_SIG_LAYOUT_WHOLE
 * @param content what the part holds (a static string)
 * @param min_length its shortest length in bytes; length for a fixed-length part
 * @param length its length in bytes, the longest for a variable-length part
 */
PQH_INTERNAL void pqh_sig_layout_add(PQH_LAYOUT *layout, PQH_SIG_COMP_ID component,
                                     const char *content, size_t min_length, size_t length);

/**
 * Describes one value of an enabled algorithm.
 *
 * @param method_name the algorithm's name
 * @param value the value
 * @param[out] out its layout
 * @return PQH_SUCCESS; PQH_ERR_INVALID_ARG for a NULL argument or an unknown value;
 *         PQH_ERR_UNSUPPORTED for an algorithm that is not enabled.
 */
PQH_INTERNAL PQH_STATUS pqh_sig_layout(const char *method_name, PQH_SIG_VALUE value,
                                       PQH_LAYOUT *out);

#endif /* PQH_SIG_LAYOUT_H */
