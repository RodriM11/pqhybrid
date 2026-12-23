/* SPDX-License-Identifier: Apache-2.0 */

/* Byte layouts of the signature algorithms; see sig_layout.h. */

#include <string.h>

#include "sig_layout.h"

/* Appends a part (header). */
void pqh_sig_layout_add(PQH_LAYOUT *layout, PQH_SIG_COMP_ID component, const char *content,
                        size_t min_length, size_t length) {
    pqh_layout_add(layout, (unsigned int)component, content, min_length, length);
}

/* Looks the algorithm up and lets its variant describe the value (header). */
PQH_STATUS pqh_sig_layout(const char *method_name, PQH_SIG_VALUE value, PQH_LAYOUT *out) {
    if (method_name == NULL || out == NULL || value >= PQH_SIG_VALUE__COUNT) {
        return PQH_ERR_INVALID_ARG;
    }
    for (size_t i = 0; pqh_sig_layouts[i] != NULL; i++) {
        if (strcmp(pqh_sig_layouts[i]->algorithm->method_name, method_name) == 0) {
            memset(out, 0, sizeof(*out));
            pqh_sig_layouts[i]->describe(value, out);
            return PQH_SUCCESS;
        }
    }
    return PQH_ERR_UNSUPPORTED;
}
