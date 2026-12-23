# SPDX-License-Identifier: Apache-2.0

# All library code is compiled once into an object library. The installed library is built from
# it; test binaries link it directly, which gives them access to internal (hidden) symbols.
add_library(pqhybrid_obj OBJECT
    common/common.c
    common/layout.c
    common/components/ec_scalar.c
    common/log.c
    common/mem.c
    common/rand/rand.c
    common/rand/rand_system.c
    common/components/comp_ids.c
    common/component_kem/component_kem.c
    common/component_kem/component_kem_table.c
    common/component_sig/component_sig.c
    common/component_sig/component_sig_table.c
    common/symmetric/digest/digest.c
    common/symmetric/digest/sha2.c
    common/symmetric/digest/sha3.c
    common/symmetric/kdf/hkdf.c
    common/symmetric/kdf/kmac.c
    ${PQH_BACKEND_SOURCES}
    kem/kem.c
    kem/kem_layout.c
    kem/kem_table.c
    kem/key_combiners/key_combiners.c
    sig/sig.c
    sig/sig_layout.c
    sig/sig_table.c)

set_target_properties(pqhybrid_obj PROPERTIES
    C_VISIBILITY_PRESET hidden
    POSITION_INDEPENDENT_CODE ON)

target_include_directories(pqhybrid_obj
    PUBLIC
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR})

# Internal definitions of the backends; PUBLIC so that tests built on pqhybrid_obj see them.
target_compile_definitions(pqhybrid_obj PUBLIC ${PQH_BACKEND_COMPILE_DEFINITIONS})
target_link_libraries(pqhybrid_obj PUBLIC ${PQH_BACKEND_LIBRARIES}
                                          $<$<STREQUAL:${PQH_THREADS_IMPL},pthread>:Threads::Threads>
                                   PRIVATE pqh_compile_options)

add_library(pqhybrid $<TARGET_OBJECTS:pqhybrid_obj>)
target_include_directories(pqhybrid PUBLIC
    $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_link_libraries(pqhybrid PUBLIC $<$<STREQUAL:${PQH_THREADS_IMPL},pthread>:Threads::Threads>
                              PRIVATE ${PQH_BACKEND_LIBRARIES} $<BUILD_INTERFACE:pqh_compile_options>)
set_target_properties(pqhybrid PROPERTIES
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}
    C_VISIBILITY_PRESET hidden)
add_library(pqhybrid::pqhybrid ALIAS pqhybrid)

# Enabled algorithms: their generated variant.c, and the code of the constructions they use
# (docs/DESIGN.md, section 11.2).
set(_pqh_constructions "")
foreach(_alg IN LISTS PQH_ENABLED_ALGORITHMS)
    target_sources(pqhybrid_obj PRIVATE ${PQH_ALG_SOURCE_${_alg}})
    list(APPEND _pqh_constructions ${PQH_ALG_CONSTRUCTION_${_alg}})
endforeach()
list(REMOVE_DUPLICATES _pqh_constructions)
foreach(_c IN LISTS _pqh_constructions)
    add_subdirectory(${_c})
endforeach()
