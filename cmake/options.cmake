# SPDX-License-Identifier: Apache-2.0
#
# User-facing build options (docs/DESIGN.md, section 11.1).

option(BUILD_SHARED_LIBS "Build pqhybrid as a shared library" OFF)
option(PQH_BUILD_TESTS "Build the test suite" ON)
option(PQH_WERROR "Treat compiler warnings as errors" OFF)
# With the tests, also compile the PQ implementations of the backend not selected for the PQ role
# (when it is installed), so that the interop tests compare both (section 15.2). They are never
# reachable through the component tables.
option(PQH_TEST_INTEROP "Compile non-selected backend implementations for interop tests" ON)

set(PQH_OPT_TARGET "generic" CACHE STRING "Optimisation target: generic or auto (-march=native)")
set_property(CACHE PQH_OPT_TARGET PROPERTY STRINGS generic auto)
if(NOT PQH_OPT_TARGET MATCHES "^(generic|auto)$")
    message(FATAL_ERROR "PQH_OPT_TARGET must be 'generic' or 'auto', not '${PQH_OPT_TARGET}'")
endif()

set(PQH_USE_SANITIZER "" CACHE STRING "Sanitizers to enable, e.g. 'Address;Undefined'")

# Backend of each role (section 9.1): it alone determines which components or primitives of that
# role exist in the build. 'none' leaves the classical role empty (PQ/PQ-only builds).
set(PQH_CLASSICAL_BACKEND "openssl" CACHE STRING "Backend of classical components: openssl or none")
set_property(CACHE PQH_CLASSICAL_BACKEND PROPERTY STRINGS openssl none)
if(NOT PQH_CLASSICAL_BACKEND MATCHES "^(openssl|none)$")
    message(FATAL_ERROR "PQH_CLASSICAL_BACKEND must be 'openssl' or 'none', not "
                        "'${PQH_CLASSICAL_BACKEND}'")
endif()
set(PQH_PQ_BACKEND "liboqs" CACHE STRING "Backend of PQ components: liboqs or openssl")
set_property(CACHE PQH_PQ_BACKEND PROPERTY STRINGS liboqs openssl)
if(NOT PQH_PQ_BACKEND MATCHES "^(liboqs|openssl)$")
    message(FATAL_ERROR "PQH_PQ_BACKEND must be 'liboqs' or 'openssl', not '${PQH_PQ_BACKEND}'")
endif()
set(PQH_SYMMETRIC_BACKEND "openssl" CACHE STRING "Backend of symmetric primitives: openssl")
set_property(CACHE PQH_SYMMETRIC_BACKEND PROPERTY STRINGS openssl)
if(NOT PQH_SYMMETRIC_BACKEND STREQUAL "openssl")
    message(FATAL_ERROR "PQH_SYMMETRIC_BACKEND must be 'openssl', not '${PQH_SYMMETRIC_BACKEND}'")
endif()

# OpenSSL backend: delimit pqhybrid's entries in the thread's OpenSSL error queue with a mark on
# every backend call and remove them before returning (docs/DESIGN.md, section 9.3). OFF: no
# marks; OpenSSL's errors stay in the queue, as after a direct OpenSSL call, for the
# application to handle.
option(PQH_OPENSSL_ERROR_MARKS "Remove pqhybrid's errors from the OpenSSL error queue" ON)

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

# Source of pqhybrid's own random bytes (section 10.2): the DRBG of pqhybrid's OpenSSL library
# context, or the operating system. OpenSSL is in every build (symmetric role), so it is the
# default.
set(PQH_RAND_SOURCE_VALUES openssl system)
set(PQH_RAND_SOURCE "openssl" CACHE STRING "Source of pqhybrid's own random bytes: openssl or system")
set_property(CACHE PQH_RAND_SOURCE PROPERTY STRINGS ${PQH_RAND_SOURCE_VALUES})
if(NOT PQH_RAND_SOURCE IN_LIST PQH_RAND_SOURCE_VALUES)
    message(FATAL_ERROR "PQH_RAND_SOURCE must be one of: ${PQH_RAND_SOURCE_VALUES}")
endif()

set(PQH_MINIMAL_BUILD "" CACHE STRING
    "Exact list of algorithms to build (KEM_<construction>_<algorithm>;SIG_...); empty builds all")
