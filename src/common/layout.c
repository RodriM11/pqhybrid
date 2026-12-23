/* SPDX-License-Identifier: Apache-2.0 */

/* Byte layouts of the algorithms; see layout.h. */

#include "layout.h"

/* Appends a part (header). */
void pqh_layout_add(PQH_LAYOUT *layout, unsigned int component, const char *content,
                    size_t min_length, size_t length) {
    if (layout->count < PQH_LAYOUT_MAX_PARTS) {
        layout->part[layout->count++] = (PQH_LAYOUT_PART){component, content, min_length, length};
    }
}
