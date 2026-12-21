# SPDX-License-Identifier: Apache-2.0

target_sources(pqhybrid_obj PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/tls_hqckem_03.c
    ${PROJECT_SOURCE_DIR}/src/kem/common/kem_concat.c)
