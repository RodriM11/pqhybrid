# SPDX-License-Identifier: Apache-2.0

target_sources(pqhybrid_obj PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/composite_parallel_rfc9955.c
    ${PROJECT_SOURCE_DIR}/src/sig/common/sig_composite.c)
