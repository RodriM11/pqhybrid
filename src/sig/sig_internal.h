/* SPDX-License-Identifier: Apache-2.0 */

/* Internal declarations of the signature layer. Not installed. */

#ifndef PQH_SIG_INTERNAL_H
#define PQH_SIG_INTERNAL_H

#include <pqhybrid/sig.h>

#include "../common/internal.h"

/* Templates of the enabled signature algorithms, generated in sig_table.c. */
PQH_INTERNAL extern const PQH_SIG *const pqh_sig_templates[];
PQH_INTERNAL extern const size_t pqh_sig_template_count;

/* Allocates a PQH_SIG initialised from a template. Used by PQH_SIG_new(), and by tests to
 * exercise the public functions with test-only templates. */
PQH_INTERNAL PQH_SIG *pqh_sig_new_from_template(const PQH_SIG *tmpl);

#endif /* PQH_SIG_INTERNAL_H */
