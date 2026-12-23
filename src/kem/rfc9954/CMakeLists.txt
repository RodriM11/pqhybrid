# SPDX-License-Identifier: Apache-2.0

target_sources(pqhybrid_obj PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/rfc9954.c
    ${PROJECT_SOURCE_DIR}/src/kem/common/kem_concat.c)
