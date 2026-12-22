/* SPDX-License-Identifier: Apache-2.0 */

/* Byte layouts of the KEM algorithms; see kem_layout.h. */

#include <string.h>

#include "kem_layout.h"

/* Appends a part (header). */
void pqh_kem_layout_add(PQH_KEM_LAYOUT *layout, PQH_KEM_COMP_ID component, const char *content,
                        size_t length) {
    if (layout->count < PQH_KEM_LAYOUT_MAX_PARTS) {
        layout->part[layout->count++] = (PQH_KEM_LAYOUT_PART){component, content, length};
    }
}

/* Looks the algorithm up and lets its variant describe the value (header). */
PQH_STATUS pqh_kem_layout(const char *method_name, PQH_KEM_VALUE value, PQH_KEM_LAYOUT *out) {
    if (method_name == NULL || out == NULL || value >= PQH_KEM_VALUE__COUNT) {
        return PQH_ERR_INVALID_ARG;
    }
    for (size_t i = 0; pqh_kem_layouts[i] != NULL; i++) {
        if (strcmp(pqh_kem_layouts[i]->algorithm->method_name, method_name) == 0) {
            memset(out, 0, sizeof(*out));
            pqh_kem_layouts[i]->describe(value, out);
            return PQH_SUCCESS;
        }
    }
    return PQH_ERR_UNSUPPORTED;
}
