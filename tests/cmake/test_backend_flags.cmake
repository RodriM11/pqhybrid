# SPDX-License-Identifier: Apache-2.0
#
# Tests pqh_refine_backend_flags() (cmake/backend_flags.cmake) in CMake script mode:
#   cmake -DPQH_SOURCE_DIR=<repository> -P tests/cmake/test_backend_flags.cmake
# A conditional flag the backend module did not detect is removed from the component's flags;
# a detected one is kept and becomes a compile definition; unconditional flags are untouched.

include(${PQH_SOURCE_DIR}/cmake/backend_flags.cmake)

# Fails the test unless a variable has an expected value.
#
# Args:
#   var: variable name.
#   expected: expected value (a list).
function(expect var expected)
    if(NOT "${${var}}" STREQUAL "${expected}")
        message(FATAL_ERROR "${var} is '${${var}}', expected '${expected}'")
    endif()
endfunction()

set(PQH_BACKEND_COMPONENTS_fake_PQ SIG_A SIG_B KEM_C)
set(PQH_BACKEND_COMPONENTS_fake_CLASSICAL "")
set(PQH_BACKEND_FLAGS_fake_SIG_A SEED_KEYGEN CTX_STR)
set(PQH_BACKEND_CONDITIONAL_FLAGS_fake_SIG_A SEED_KEYGEN)
set(PQH_BACKEND_FLAGS_fake_SIG_B SEED_KEYGEN CTX_STR)
set(PQH_BACKEND_CONDITIONAL_FLAGS_fake_SIG_B SEED_KEYGEN)
set(PQH_BACKEND_FLAGS_fake_KEM_C SEED_KEYGEN)
set(PQH_FAKE_COMPILE_DEFINITIONS PQH_FAKE_OTHER)
set(PQH_FAKE_HAS_SEED_KEYGEN_SIG_B ON) # the module detected it for SIG_B only

pqh_refine_backend_flags(fake)

expect(PQH_BACKEND_FLAGS_fake_SIG_A "CTX_STR")
expect(PQH_BACKEND_FLAGS_fake_SIG_B "SEED_KEYGEN;CTX_STR")
expect(PQH_BACKEND_FLAGS_fake_KEM_C "SEED_KEYGEN")
expect(PQH_FAKE_COMPILE_DEFINITIONS "PQH_FAKE_OTHER;PQH_FAKE_HAS_SEED_KEYGEN_SIG_B")
message(STATUS "backend flag refinement: all checks passed")
