# SPDX-License-Identifier: Apache-2.0
#
# Backend selection (docs/DESIGN.md, sections 9.1 and 11.2, step 1): loads the module of every
# backend used by a role or by the random source, and defines, from the backend declarations
# (alg_support_generated.cmake):
#
#   PQH_BACKEND_<ROLE>                  backend of each role (CLASSICAL, PQ), empty if none
#   PQH_INTEROP_PQ_BACKEND              the other PQ backend, compiled for the interop tests, or
#                                       empty (PQH_BUILD_TESTS, PQH_TEST_INTEROP, and installed)
#   PQH_PROVIDED_COMPONENTS             components available from the backend of their role,
#                                       minus those the installed library lacks
#   PQH_BACKEND_DEFINES                 macros for pqhybrid_config.h: PQH_HAVE_BACKEND_<NAME> per
#                                       backend in the build, PQH_<ROLE>_BACKEND_<NAME> per role
#   PQH_BACKEND_SOURCES                 the backends' sources, relative to src/
#   PQH_BACKEND_COMPILE_DEFINITIONS     the backends' internal compile definitions
#   PQH_BACKEND_LIBRARIES               the backends' imported targets
#   PQH_USED_BACKENDS                   every backend compiled in, interop backend included
#
# Each backend module cmake/backends/<name>.cmake finds its library and sets PQH_<NAME>_SOURCES,
# PQH_<NAME>_COMPILE_DEFINITIONS, PQH_<NAME>_LIBRARIES and PQH_<NAME>_UNAVAILABLE (components
# its .def declares but the installed library does not provide). PQ_ENTRIES_<NAME> tells it
# whether to compile its PQ implementations. Modules for the interop backend are included with
# PQH_<NAME>_OPTIONAL set, and set PQH_<NAME>_FOUND.

include(alg_support_generated)
include(backend_flags)

set(PQH_BACKEND_CLASSICAL "")
if(NOT PQH_CLASSICAL_BACKEND STREQUAL "none")
    set(PQH_BACKEND_CLASSICAL ${PQH_CLASSICAL_BACKEND})
endif()
set(PQH_BACKEND_PQ ${PQH_PQ_BACKEND})
set(PQH_INTEROP_PQ_BACKEND "")
if(PQH_BUILD_TESTS AND PQH_TEST_INTEROP)
    if(PQH_PQ_BACKEND STREQUAL "liboqs")
        set(PQH_INTEROP_PQ_BACKEND openssl)
    else()
        set(PQH_INTEROP_PQ_BACKEND liboqs)
    endif()
endif()
set(PQH_BACKEND_SYMMETRIC ${PQH_SYMMETRIC_BACKEND})

set(_pqh_used_backends ${PQH_BACKEND_CLASSICAL} ${PQH_BACKEND_PQ} ${PQH_BACKEND_SYMMETRIC})
if(NOT PQH_RAND_SOURCE STREQUAL "system")
    if(NOT PQH_BACKEND_RAND_${PQH_RAND_SOURCE})
        message(FATAL_ERROR "PQH_RAND_SOURCE=${PQH_RAND_SOURCE}: that backend cannot be a random "
                            "source")
    endif()
    list(APPEND _pqh_used_backends ${PQH_RAND_SOURCE})
endif()
list(REMOVE_DUPLICATES _pqh_used_backends)

# The interop backend is optional: if its library is not installed, interop tests are skipped.
if(PQH_INTEROP_PQ_BACKEND AND NOT PQH_INTEROP_PQ_BACKEND IN_LIST _pqh_used_backends)
    string(TOUPPER "${PQH_INTEROP_PQ_BACKEND}" _BE)
    set(PQH_${_BE}_OPTIONAL ON)
endif()
if(PQH_INTEROP_PQ_BACKEND)
    list(APPEND _pqh_used_backends ${PQH_INTEROP_PQ_BACKEND})
    list(REMOVE_DUPLICATES _pqh_used_backends)
endif()

set(PQH_BACKEND_SOURCES "")
set(PQH_BACKEND_COMPILE_DEFINITIONS "")
set(PQH_BACKEND_LIBRARIES "")
foreach(_be IN LISTS _pqh_used_backends)
    if(NOT _be IN_LIST PQH_ALL_BACKENDS)
        message(FATAL_ERROR "Unknown backend '${_be}'. Known: ${PQH_ALL_BACKENDS}")
    endif()
    string(TOUPPER "${_be}" _BE)
    set(PQ_ENTRIES_${_BE} OFF)
    if(_be STREQUAL PQH_BACKEND_PQ OR _be STREQUAL PQH_INTEROP_PQ_BACKEND)
        set(PQ_ENTRIES_${_BE} ON)
    endif()
    set(PQH_${_BE}_FOUND ON)
    set(PQH_${_BE}_UNAVAILABLE "")
    include(backends/${_be})
    if(NOT PQH_${_BE}_FOUND)
        message(STATUS "${_be} not found: interop tests against it are skipped")
        list(REMOVE_ITEM _pqh_used_backends ${_be})
        set(PQH_INTEROP_PQ_BACKEND "")
        continue()
    endif()
    pqh_refine_backend_flags(${_be})
    list(APPEND PQH_BACKEND_SOURCES ${PQH_${_BE}_SOURCES})
    list(APPEND PQH_BACKEND_COMPILE_DEFINITIONS ${PQH_${_BE}_COMPILE_DEFINITIONS})
    list(APPEND PQH_BACKEND_LIBRARIES ${PQH_${_BE}_LIBRARIES})
    if(PQ_ENTRIES_${_BE})
        list(APPEND PQH_BACKEND_COMPILE_DEFINITIONS PQH_BUILD_PQ_${_BE})
    endif()
endforeach()
if(PQH_INTEROP_PQ_BACKEND)
    list(APPEND PQH_BACKEND_COMPILE_DEFINITIONS PQH_INTEROP_PQ)
endif()
set(PQH_USED_BACKENDS ${_pqh_used_backends})

set(PQH_BACKEND_DEFINES "")
foreach(_be IN LISTS _pqh_used_backends)
    string(TOUPPER "${_be}" _BE)
    string(APPEND PQH_BACKEND_DEFINES "#define PQH_HAVE_BACKEND_${_BE}\n")
endforeach()
foreach(_role CLASSICAL PQ SYMMETRIC)
    if(PQH_BACKEND_${_role})
        string(TOUPPER "${PQH_BACKEND_${_role}}" _BE)
        string(APPEND PQH_BACKEND_DEFINES "#define PQH_${_role}_BACKEND_${_BE}\n")
    endif()
endforeach()

set(PQH_PROVIDED_COMPONENTS "")
foreach(_comp IN LISTS PQH_ALL_COMPONENTS)
    set(_be ${PQH_BACKEND_${PQH_COMP_ROLE_${_comp}}})
    if(_be AND _comp IN_LIST PQH_BACKEND_COMPONENTS_${_be}_${PQH_COMP_ROLE_${_comp}})
        string(TOUPPER "${_be}" _BE)
        if(_comp IN_LIST PQH_${_BE}_UNAVAILABLE)
            message(STATUS "${_comp}: not enabled in the installed ${_be}")
        else()
            list(APPEND PQH_PROVIDED_COMPONENTS ${_comp})
        endif()
    endif()
endforeach()
