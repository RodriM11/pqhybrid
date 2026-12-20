# SPDX-License-Identifier: Apache-2.0
#
# User-facing build options (docs/DESIGN.md, section 11.1).
# Backend role options (PQH_CLASSICAL_BACKEND, PQH_PQ_BACKEND, PQH_SYMMETRIC_BACKEND) are added
# together with the first backend implementing each role.

option(BUILD_SHARED_LIBS "Build pqhybrid as a shared library" OFF)
option(PQH_BUILD_TESTS "Build the test suite" ON)
option(PQH_WERROR "Treat compiler warnings as errors" OFF)
option(PQH_TEST_INTEROP "Compile non-selected backend implementations for interop tests" ON)

set(PQH_OPT_TARGET "generic" CACHE STRING "Optimisation target: generic or auto (-march=native)")
set_property(CACHE PQH_OPT_TARGET PROPERTY STRINGS generic auto)
if(NOT PQH_OPT_TARGET MATCHES "^(generic|auto)$")
    message(FATAL_ERROR "PQH_OPT_TARGET must be 'generic' or 'auto', not '${PQH_OPT_TARGET}'")
endif()

set(PQH_USE_SANITIZER "" CACHE STRING "Sanitizers to enable, e.g. 'Address;Undefined'")

# Diagnostic logging through an application callback (docs/DESIGN.md, section 13.1). Off: the
# logging calls are compiled out and PQH_set_log_callback() returns PQH_ERR_UNSUPPORTED.
option(PQH_LOGGING "Compile in diagnostic logging (delivered only to an application callback)" OFF)

# Synchronisation used to make PQH_init()/PQH_destroy() thread-safe:
#   auto    POSIX threads if CMake finds them, otherwise C11 atomics
#   pthread POSIX threads (mutex); configuration fails if they are not available
#   c11     C11 atomics only (spin lock); no dependency on a threads library
set(PQH_THREADS "auto" CACHE STRING "Synchronisation for library initialisation: auto, pthread or c11")
set_property(CACHE PQH_THREADS PROPERTY STRINGS auto pthread c11)
if(NOT PQH_THREADS MATCHES "^(auto|pthread|c11)$")
    message(FATAL_ERROR "PQH_THREADS must be 'auto', 'pthread' or 'c11', not '${PQH_THREADS}'")
endif()

# Source of pqhybrid's own random bytes (section 10.2). 'openssl' becomes available, and the
# default, with the OpenSSL backend.
set(PQH_RAND_SOURCE_VALUES system)
set(PQH_RAND_SOURCE "system" CACHE STRING "Source of pqhybrid's own random bytes")
set_property(CACHE PQH_RAND_SOURCE PROPERTY STRINGS ${PQH_RAND_SOURCE_VALUES})
if(NOT PQH_RAND_SOURCE IN_LIST PQH_RAND_SOURCE_VALUES)
    message(FATAL_ERROR "PQH_RAND_SOURCE must be one of: ${PQH_RAND_SOURCE_VALUES}")
endif()

set(PQH_MINIMAL_BUILD "" CACHE STRING
    "Exact list of algorithms to build (KEM_<construction>_<algorithm>;SIG_...); empty builds all")
