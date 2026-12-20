/* SPDX-License-Identifier: Apache-2.0 */

/* Generated component metadata (docs/DESIGN.md, section 7.1). */

#include "../common/test.h"
#include "common/components/components.h"

int main(void) {
    for (int i = 0; i < (int)PQH_KEM_COMP__COUNT; i++) {
        const PQH_KEM_COMP_META *m = pqh_kem_comp_meta((PQH_KEM_COMP_ID)i);
        CHECK(m != NULL && m->name != NULL);
        CHECK(((m->flags & PQH_COMP_F_SEED_KEYGEN) != 0) == (m->seed_len > 0));
    }
    for (int i = 0; i < (int)PQH_SIG_COMP__COUNT; i++) {
        const PQH_SIG_COMP_META *m = pqh_sig_comp_meta((PQH_SIG_COMP_ID)i);
        CHECK(m != NULL && m->name != NULL);
        CHECK(m->sig_min_len <= m->sig_max_len);
        CHECK(((m->flags & PQH_COMP_F_VARLEN_SIG) != 0) == (m->sig_min_len != m->sig_max_len));
    }
    CHECK(pqh_kem_comp_meta(PQH_KEM_COMP__COUNT) == NULL);
    CHECK(pqh_sig_comp_meta(PQH_SIG_COMP__COUNT) == NULL);
    return TEST_RESULT();
}
