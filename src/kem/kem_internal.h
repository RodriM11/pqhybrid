/* SPDX-License-Identifier: Apache-2.0 */

/* Internal declarations of the KEM layer. Not installed. */

#ifndef PQH_KEM_INTERNAL_H
#define PQH_KEM_INTERNAL_H

#include <pqhybrid/kem.h>

#include "../common/internal.h"
#include "kem_layout.h"

/* Templates of the enabled KEM algorithms, generated in kem_table.c (docs/DESIGN.md, 6.2-6.3). */
PQH_INTERNAL extern const PQH_KEM *const pqh_kem_templates[];
PQH_INTERNAL extern const size_t pqh_kem_template_count;

/**
 * Allocates a PQH_KEM initialised from a template. Used by PQH_KEM_new(), and by tests to exercise
 * the public functions with test-only templates.
 *
 * @param tmpl template to copy; NULL gives NULL
 * @return The new object, or NULL if tmpl is NULL, the library is not initialised or memory is
 *         exhausted.
 */
PQH_INTERNAL PQH_KEM *pqh_kem_new_from_template(const PQH_KEM *tmpl);

#endif /* PQH_KEM_INTERNAL_H */
