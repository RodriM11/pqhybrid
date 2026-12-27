# SPDX-License-Identifier: Apache-2.0
#
# Backend selection (docs/DESIGN.md, sections 9.1 and 11.2, step 1): loads the module of every
# backend used by a role or by the random source, and defines, from the backend declarations
# (alg_support_generated.cmake):
#
#   PQH_BACKEND_<ROLE>                  backend of each role (CLASSICAL, PQ), empty if none
#   PQH_PROVIDED_COMPONENTS             components available from the backend of their role,
#                                       minus those the installed library lacks
#   PQH_BACKEND_DEFINES                 macros for pqhybrid_config.h: PQH_HAVE_BACKEND_<NAME> per
#                                       backend in the build, PQH_<ROLE>_BACKEND_<NAME> per role
#   PQH_BACKEND_SOURCES                 the backends' sources, relative to src/
#   PQH_BACKEND_COMPILE_DEFINITIONS     the backends' internal compile definitions
#   PQH_BACKEND_LIBRARIES               the backends' imported targets
#   PQH_USED_BACKENDS                   every backend compiled in
#
# Each backend module cmake/backends/<name>.cmake finds its library and sets PQH_<NAME>_SOURCES,
# PQH_<NAME>_COMPILE_DEFINITIONS, PQH_<NAME>_LIBRARIES and PQH_<NAME>_UNAVAILABLE (components
# its .def declares but the installed library does not provide). PQ_ENTRIES_<NAME> tells it
# whether to compile its PQ implementations.

include(alg_support_generated)
include(backend_flags)

set(PQH_BACKEND_CLASSICAL "")
if(NOT PQH_CLASSICAL_BACKEND STREQUAL "none")
    set(PQH_BACKEND_CLASSICAL ${PQH_CLASSICAL_BACKEND})
endif()
set(PQH_BACKEND_PQ ${PQH_PQ_BACKEND})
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

set(PQH_BACKEND_SOURCES "")
set(PQH_BACKEND_COMPILE_DEFINITIONS "")
set(PQH_BACKEND_LIBRARIES "")
foreach(_be IN LISTS _pqh_used_backends)
    if(NOT _be IN_LIST PQH_ALL_BACKENDS)
        message(FATAL_ERROR "Unknown backend '${_be}'. Known: ${PQH_ALL_BACKENDS}")
    endif()
    string(TOUPPER "${_be}" _BE)
    set(PQ_ENTRIES_${_BE} OFF)
    if(_be STREQUAL PQH_BACKEND_PQ)
        set(PQ_ENTRIES_${_BE} ON)
    endif()
    set(PQH_${_BE}_UNAVAILABLE "")
    include(backends/${_be})
    pqh_refine_backend_flags(${_be})
    list(APPEND PQH_BACKEND_SOURCES ${PQH_${_BE}_SOURCES})
    list(APPEND PQH_BACKEND_COMPILE_DEFINITIONS ${PQH_${_BE}_COMPILE_DEFINITIONS})
    list(APPEND PQH_BACKEND_LIBRARIES ${PQH_${_BE}_LIBRARIES})
    if(PQ_ENTRIES_${_BE})
        list(APPEND PQH_BACKEND_COMPILE_DEFINITIONS PQH_BUILD_PQ_${_BE})
    endif()
endforeach()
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
