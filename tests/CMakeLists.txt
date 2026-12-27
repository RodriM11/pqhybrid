# SPDX-License-Identifier: Apache-2.0

set(PQH_UNIT_TESTS
    test_common
    test_components
    test_kem_api
    test_log
    test_rand
    test_sig_api)

foreach(_t IN LISTS PQH_UNIT_TESTS)
    add_executable(${_t} unit/${_t}.c)
    # Tests link the object library directly, to reach internal (hidden) symbols.
    target_link_libraries(${_t} PRIVATE pqhybrid_obj pqh_compile_options)
    target_include_directories(${_t} PRIVATE ${PROJECT_SOURCE_DIR}/src)
    add_test(NAME ${_t} COMMAND ${_t})
endforeach()

# The concurrent-initialisation test uses POSIX threads in the test binary only.
find_package(Threads)
if(Threads_FOUND AND CMAKE_USE_PTHREADS_INIT)
    target_compile_definitions(test_common PRIVATE PQH_TEST_HAVE_PTHREAD)
    target_link_libraries(test_common PRIVATE Threads::Threads)
endif()

# Symmetric layer and component conformance (docs/DESIGN.md, section 15.1). Linked like the unit
# tests, to reach the internal APIs.
set(PQH_INTERNAL_TESTS
    symmetric/test_symmetric
    conformance/test_comp_kem
    conformance/test_comp_sig
    conformance/test_classical_kat
    conformance/test_component_vectors
    conformance/test_openssl_backend
    conformance/test_liboqs_backend
    interop/test_interop_pq
    hybrid/test_kem_algs
    hybrid/test_kem_vectors
    hybrid/test_key_combiners
    hybrid/test_sig_algs
    hybrid/test_sig_vectors)
foreach(_src IN LISTS PQH_INTERNAL_TESTS)
    get_filename_component(_t ${_src} NAME)
    add_executable(${_t} ${_src}.c)
    target_link_libraries(${_t} PRIVATE pqhybrid_obj pqh_compile_options)
    target_include_directories(${_t} PRIVATE ${PROJECT_SOURCE_DIR}/src)
    if(NOT _t STREQUAL "test_component_vectors" AND NOT _t STREQUAL "test_comp_sig" AND
       NOT _t STREQUAL "test_comp_kem" AND NOT _t STREQUAL "test_kem_vectors" AND
       NOT _t STREQUAL "test_sig_vectors")
        add_test(NAME ${_t} COMMAND ${_t})
        set_tests_properties(${_t} PROPERTIES SKIP_RETURN_CODE 77)
    endif()
endforeach()

# Known answers (docs/DESIGN.md, sections 10.3 and 15.2): the vector runners replay recorded
# randomness in the deterministic test mode (tests/common/test_rng.c), which test_test_rng
# checks; test_kat_coverage checks that every enabled algorithm has a known answer with
# randomness.
target_sources(test_kem_vectors PRIVATE common/test_rng.c)
target_sources(test_sig_vectors PRIVATE common/test_rng.c)
add_executable(test_test_rng hybrid/test_test_rng.c common/test_rng.c)
target_link_libraries(test_test_rng PRIVATE pqhybrid_obj pqh_compile_options)
target_include_directories(test_test_rng PRIVATE ${PROJECT_SOURCE_DIR}/src)
add_test(NAME test_test_rng COMMAND test_test_rng)
add_executable(test_kat_coverage hybrid/test_kat_coverage.c)
target_link_libraries(test_kat_coverage PRIVATE pqhybrid_obj pqh_compile_options)
target_include_directories(test_kat_coverage PRIVATE ${PROJECT_SOURCE_DIR}/src)
add_test(NAME test_kat_coverage COMMAND test_kat_coverage ${CMAKE_CURRENT_SOURCE_DIR}/vectors)

# Component tests carry the label `component` (docs/DESIGN.md, section 17): a component behaves
# the same whatever pqhybrid's build options, so one CI job per PQ backend runs them in full and
# the others leave them out (ctest -LE component). Those of the components below also carry
# `representative`: one component per backend implementation file, the ones Valgrind runs
# (scripts/run_valgrind.py), since the others go through the same pqhybrid code.
set(PQH_REPRESENTATIVE_COMPONENTS
    ML_KEM_768        # kem_liboqs.c, kem_mlkem_openssl.c
    X25519            # kem_xdh_openssl.c
    ECDH_P256         # kem_ecdh_openssl.c
    ML_DSA_65         # sig_liboqs.c (every liboqs signature), sig_mldsa_openssl.c
    SLH_DSA_SHA2_128F # sig_slhdsa_openssl.c
    ED25519           # sig_eddsa_openssl.c
    ECDSA_P256_SHA256 # sig_ecdsa_openssl.c
)
set(_pqh_representative_names "")
foreach(_comp IN LISTS PQH_REPRESENTATIVE_COMPONENTS)
    list(APPEND _pqh_representative_names "${PQH_COMP_NAME_${_comp}}")
endforeach()

# Labels a component test, adding `representative` for a representative component's.
#   test: test name
#   name: the component's name, as in components.def
function(pqh_component_test test name)
    set(_labels component)
    if(name IN_LIST _pqh_representative_names)
        list(APPEND _labels representative)
    endif()
    set_tests_properties(${test} PROPERTIES LABELS "${_labels}" SKIP_RETURN_CODE 77)
endfunction()

# Component conformance: one test per component in the build, since some (SLH-DSA) are slow.
foreach(_comp IN LISTS PQH_ENABLED_COMPONENTS)
    if(PQH_COMP_TYPE_${_comp} STREQUAL "SIG")
        add_test(NAME comp_sig_${_comp} COMMAND test_comp_sig "${PQH_COMP_NAME_${_comp}}")
        pqh_component_test(comp_sig_${_comp} "${PQH_COMP_NAME_${_comp}}")
    else()
        add_test(NAME comp_kem_${_comp} COMMAND test_comp_kem "${PQH_COMP_NAME_${_comp}}")
        pqh_component_test(comp_kem_${_comp} "${PQH_COMP_NAME_${_comp}}")
    endif()
endforeach()
# Classical known answers (Valgrind runs them: they are a few operations) and the cross-backend
# test.
set_tests_properties(test_classical_kat PROPERTIES LABELS "component;representative")
set_tests_properties(test_interop_pq PROPERTIES LABELS "component")

# One test per imported vector file (Wycheproof, NIST ACVP, NIST KAT); a component not in the
# build, or an operation its backend lacks, is skipped.
foreach(_source IN ITEMS wycheproof acvp nist_kat)
    file(GLOB _pqh_vector_files "${CMAKE_CURRENT_SOURCE_DIR}/vectors/components/${_source}/*.rsp")
    foreach(_file IN LISTS _pqh_vector_files)
        get_filename_component(_name ${_file} NAME_WE)
        add_test(NAME ${_source}_${_name} COMMAND test_component_vectors ${_file})
        # the component a file is for, from its `component = <name>` line
        file(STRINGS ${_file} _component REGEX "^component = " LIMIT_COUNT 1)
        string(REGEX REPLACE "^component = " "" _component "${_component}")
        pqh_component_test(${_source}_${_name} "${_component}")
    endforeach()
endforeach()

# One test per hybrid KEM known-answer file, imported or built by pqhybrid; an algorithm not in
# the build is skipped.
file(GLOB _pqh_kem_vector_files "${CMAKE_CURRENT_SOURCE_DIR}/vectors/kem/*/*.rsp")
foreach(_file IN LISTS _pqh_kem_vector_files)
    get_filename_component(_name ${_file} NAME_WE)
    add_test(NAME kem_vectors_${_name} COMMAND test_kem_vectors ${_file})
    set_tests_properties(kem_vectors_${_name} PROPERTIES SKIP_RETURN_CODE 77)
endforeach()

# One test per hybrid signature known-answer file, imported or built by pqhybrid; an algorithm
# not in the build is skipped.
file(GLOB _pqh_sig_vector_files "${CMAKE_CURRENT_SOURCE_DIR}/vectors/sig/*/*.rsp")
foreach(_file IN LISTS _pqh_sig_vector_files)
    get_filename_component(_name ${_file} NAME_WE)
    add_test(NAME sig_vectors_${_name} COMMAND test_sig_vectors ${_file})
    set_tests_properties(sig_vectors_${_name} PROPERTIES SKIP_RETURN_CODE 77)
endforeach()

# The cfrg_hybrid_kems_12 construction, when an algorithm of it is in the build.
foreach(_alg IN LISTS PQH_ENABLED_ALGORITHMS)
    if(PQH_ALG_CONSTRUCTION_${_alg} STREQUAL "kem/cfrg_hybrid_kems_12" AND
       NOT TARGET test_cfrg_hybrid_kems_12)
        add_executable(test_cfrg_hybrid_kems_12 hybrid/test_cfrg_hybrid_kems_12.c)
        target_link_libraries(test_cfrg_hybrid_kems_12 PRIVATE pqhybrid_obj pqh_compile_options)
        target_include_directories(test_cfrg_hybrid_kems_12 PRIVATE ${PROJECT_SOURCE_DIR}/src)
        target_compile_definitions(test_cfrg_hybrid_kems_12 PRIVATE
            PQH_RANDOM_SCALAR_VECTORS="${CMAKE_CURRENT_SOURCE_DIR}/vectors/random_scalar/random_scalar.rsp")
        add_test(NAME test_cfrg_hybrid_kems_12 COMMAND test_cfrg_hybrid_kems_12)
    endif()
endforeach()

# The composite_parallel_rfc9955 construction on components no shipped algorithm has, when an
# algorithm of it is in the build.
foreach(_alg IN LISTS PQH_ENABLED_ALGORITHMS)
    if(PQH_ALG_CONSTRUCTION_${_alg} STREQUAL "sig/composite_parallel_rfc9955" AND
       NOT TARGET test_composite_parallel_rfc9955)
        add_executable(test_composite_parallel_rfc9955 hybrid/test_composite_parallel_rfc9955.c)
        target_link_libraries(test_composite_parallel_rfc9955 PRIVATE pqhybrid_obj
                              pqh_compile_options)
        target_include_directories(test_composite_parallel_rfc9955 PRIVATE
                                   ${PROJECT_SOURCE_DIR}/src)
        add_test(NAME test_composite_parallel_rfc9955 COMMAND test_composite_parallel_rfc9955)
        set_tests_properties(test_composite_parallel_rfc9955 PROPERTIES SKIP_RETURN_CODE 77)
    endif()
endforeach()

# The rfc9954 construction on components no shipped algorithm has, when an algorithm of it is in
# the build.
foreach(_alg IN LISTS PQH_ENABLED_ALGORITHMS)
    if(PQH_ALG_CONSTRUCTION_${_alg} STREQUAL "kem/rfc9954" AND NOT TARGET test_rfc9954_components)
        add_executable(test_rfc9954_components hybrid/test_rfc9954_components.c)
        target_link_libraries(test_rfc9954_components PRIVATE pqhybrid_obj pqh_compile_options)
        target_include_directories(test_rfc9954_components PRIVATE ${PROJECT_SOURCE_DIR}/src)
        add_test(NAME test_rfc9954_components COMMAND test_rfc9954_components)
        set_tests_properties(test_rfc9954_components PROPERTIES SKIP_RETURN_CODE 77)
    endif()
endforeach()

# The framing of the oqsprovider KEM construction and the ECPrivateKey with the public key, when
# an algorithm of it is in the build.
foreach(_alg IN LISTS PQH_ENABLED_ALGORITHMS)
    if(PQH_ALG_CONSTRUCTION_${_alg} STREQUAL "kem/oqsprovider" AND NOT TARGET test_oqsprovider)
        add_executable(test_oqsprovider hybrid/test_oqsprovider.c)
        target_link_libraries(test_oqsprovider PRIVATE pqhybrid_obj pqh_compile_options)
        target_include_directories(test_oqsprovider PRIVATE ${PROJECT_SOURCE_DIR}/src)
        add_test(NAME test_oqsprovider COMMAND test_oqsprovider)
        set_tests_properties(test_oqsprovider PROPERTIES SKIP_RETURN_CODE 77)
    endif()
endforeach()

# The composite_nested_rfc9955 construction on components no shipped algorithm has, when an
# algorithm of it is in the build.
foreach(_alg IN LISTS PQH_ENABLED_ALGORITHMS)
    if(PQH_ALG_CONSTRUCTION_${_alg} STREQUAL "sig/composite_nested_rfc9955" AND
       NOT TARGET test_composite_nested_rfc9955)
        add_executable(test_composite_nested_rfc9955 hybrid/test_composite_nested_rfc9955.c)
        target_link_libraries(test_composite_nested_rfc9955 PRIVATE pqhybrid_obj pqh_compile_options)
        target_include_directories(test_composite_nested_rfc9955 PRIVATE ${PROJECT_SOURCE_DIR}/src)
        add_test(NAME test_composite_nested_rfc9955 COMMAND test_composite_nested_rfc9955)
        set_tests_properties(test_composite_nested_rfc9955 PROPERTIES SKIP_RETURN_CODE 77)
    endif()
endforeach()

# Configure-time logic run in CMake script mode.
add_test(NAME cmake_backend_flags
         COMMAND ${CMAKE_COMMAND} -DPQH_SOURCE_DIR=${PROJECT_SOURCE_DIR}
                 -P ${CMAKE_CURRENT_SOURCE_DIR}/cmake/test_backend_flags.cmake)

find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
    add_test(NAME generator
             COMMAND ${Python3_EXECUTABLE} -m unittest discover -s ${CMAKE_CURRENT_SOURCE_DIR}/scripts
                     -p "test_*.py" -v)
    add_test(NAME generated_files_up_to_date
             COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/generate.py --check)
endif()
