/* SPDX-License-Identifier: Apache-2.0 */

#include <stdio.h>

#include <pqhybrid/pqhybrid.h>

int main(void) {
    if (PQH_init() != PQH_SUCCESS) {
        return 1;
    }
    printf("pqhybrid %s: %zu KEM, %zu signature algorithms\n", PQH_version(), PQH_KEM_alg_count(),
           PQH_SIG_alg_count());
    PQH_destroy();
    return 0;
}
