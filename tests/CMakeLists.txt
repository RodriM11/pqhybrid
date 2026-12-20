# SPDX-License-Identifier: Apache-2.0

set(PQH_UNIT_TESTS
    test_common
    test_components
    test_kem_api
    test_rand
    test_sig_api)

foreach(_t IN LISTS PQH_UNIT_TESTS)
    add_executable(${_t} unit/${_t}.c)
    # Tests link the object library directly, to reach internal (hidden) symbols.
    target_link_libraries(${_t} PRIVATE pqhybrid_obj pqh_compile_options)
    target_include_directories(${_t} PRIVATE ${PROJECT_SOURCE_DIR}/src)
    add_test(NAME ${_t} COMMAND ${_t})
endforeach()

find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
    add_test(NAME generator
             COMMAND ${Python3_EXECUTABLE} -m unittest discover -s ${CMAKE_CURRENT_SOURCE_DIR}/scripts
                     -p "test_*.py" -v)
    add_test(NAME generated_files_up_to_date
             COMMAND ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/scripts/generate.py --check)
endif()
