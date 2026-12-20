# SPDX-License-Identifier: Apache-2.0

add_executable(pqh_info pqh_info.c)
target_link_libraries(pqh_info PRIVATE pqhybrid pqh_compile_options)
