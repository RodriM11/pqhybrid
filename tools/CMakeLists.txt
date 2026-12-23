# SPDX-License-Identifier: Apache-2.0

add_executable(pqh_info pqh_info.c)
# Links the internal objects, as the tests do, for the algorithms' byte layouts.
target_link_libraries(pqh_info PRIVATE pqhybrid_obj pqh_compile_options)
target_include_directories(pqh_info PRIVATE ${PROJECT_SOURCE_DIR}/src)
# The PQ backend of this build, for the catalogue's "PQ backend" column (docs/DESIGN.md, 19.2).
target_compile_definitions(pqh_info PRIVATE PQH_INFO_PQ_BACKEND="${PQH_BACKEND_PQ}")
