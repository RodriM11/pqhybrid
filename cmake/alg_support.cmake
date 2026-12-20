# SPDX-License-Identifier: Apache-2.0
#
# Algorithm enablement (docs/DESIGN.md, section 11.2). The lists of algorithms come from
# alg_support_generated.cmake, written by scripts/generate.py from algorithms.yml.

include(alg_support_generated)

set(PQH_ENABLED_ALGORITHMS "")

if(PQH_MINIMAL_BUILD)
    foreach(_alg IN LISTS PQH_MINIMAL_BUILD)
        if(NOT _alg IN_LIST PQH_ALL_ALGORITHMS)
            message(FATAL_ERROR "PQH_MINIMAL_BUILD: unknown algorithm '${_alg}'. "
                                "Known: ${PQH_ALL_ALGORITHMS}")
        endif()
    endforeach()
endif()

foreach(_alg IN LISTS PQH_ALL_ALGORITHMS)
    string(TOUPPER "${_alg}" _ALG)
    if(PQH_MINIMAL_BUILD)
        if(_alg IN_LIST PQH_MINIMAL_BUILD)
            set(_default ON)
        else()
            set(_default OFF)
        endif()
        set(PQH_ENABLE_${_ALG} ${_default} CACHE BOOL "Enable ${_alg}" FORCE)
    else()
        option(PQH_ENABLE_${_ALG} "Enable ${_alg}" ON)
    endif()
    if(PQH_ENABLE_${_ALG})
        list(APPEND PQH_ENABLED_ALGORITHMS "${_alg}")
    endif()
endforeach()

set(PQH_ENABLE_DEFINES "")
foreach(_alg IN LISTS PQH_ENABLED_ALGORITHMS)
    string(TOUPPER "${_alg}" _ALG)
    string(APPEND PQH_ENABLE_DEFINES "#define PQH_ENABLE_${_ALG}\n")
endforeach()

if(PQH_RAND_SOURCE STREQUAL "system")
    set(PQH_RAND_SOURCE_DEFINE "#define PQH_RAND_SOURCE_SYSTEM")
endif()
