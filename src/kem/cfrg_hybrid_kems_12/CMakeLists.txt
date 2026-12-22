# SPDX-License-Identifier: Apache-2.0

target_sources(pqhybrid_obj PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/cfrg_hybrid_kems_12.c
    ${PROJECT_SOURCE_DIR}/src/kem/common/random_scalar.c)
