/* SPDX-License-Identifier: Apache-2.0 */

#include <stdio.h>

#include <pqhybrid/pqhybrid.h>

int main(void) {
    if (PQH_init() != PQH_SUCCESS) {
        return 1;
    }
    printf("pqhybrid %s: %zu KEM, %zu signature algorithms, logging %s\n", PQH_version(),
           PQH_KEM_alg_count(), PQH_SIG_alg_count(),
           PQH_set_log_level(PQH_LOG_WARN) == PQH_SUCCESS ? "on" : "off");
    PQH_destroy();
    return 0;
}
