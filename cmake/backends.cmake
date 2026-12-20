# SPDX-License-Identifier: Apache-2.0
#
# Backend selection (docs/DESIGN.md, sections 9.1 and 11.2, step 1): loads the module of every
# backend used by a role or by the random source, and defines, from the backend declarations
# (alg_support_generated.cmake):
#
#   PQH_BACKEND_<ROLE>                  backend of each role (CLASSICAL, PQ), empty if none
#   PQH_PROVIDED_COMPONENTS             components available from the backend of their role
#   PQH_BACKEND_DEFINES                 macros for pqhybrid_config.h: PQH_HAVE_BACKEND_<NAME> per
#                                       backend in the build, PQH_<ROLE>_BACKEND_<NAME> per role
#   PQH_BACKEND_SOURCES                 the backends' sources, relative to src/
#   PQH_BACKEND_COMPILE_DEFINITIONS     the backends' internal compile definitions

include(alg_support_generated)

set(PQH_BACKEND_CLASSICAL "")
if(NOT PQH_CLASSICAL_BACKEND STREQUAL "none")
    set(PQH_BACKEND_CLASSICAL ${PQH_CLASSICAL_BACKEND})
endif()
set(PQH_BACKEND_PQ "")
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
foreach(_be IN LISTS _pqh_used_backends)
    if(NOT _be IN_LIST PQH_ALL_BACKENDS)
        message(FATAL_ERROR "Unknown backend '${_be}'. Known: ${PQH_ALL_BACKENDS}")
    endif()
    include(backends/${_be})
    string(TOUPPER "${_be}" _BE)
    list(APPEND PQH_BACKEND_SOURCES ${PQH_${_BE}_SOURCES})
    list(APPEND PQH_BACKEND_COMPILE_DEFINITIONS ${PQH_${_BE}_COMPILE_DEFINITIONS})
endforeach()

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
        list(APPEND PQH_PROVIDED_COMPONENTS ${_comp})
    endif()
endforeach()
