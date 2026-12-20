# SPDX-License-Identifier: Apache-2.0
#
# Algorithm and component enablement (docs/DESIGN.md, section 11.2, steps 2-5). The lists of
# algorithms, components and backend capabilities come from alg_support_generated.cmake, written
# by scripts/generate.py; backends.cmake, included before, has resolved the backend of each role.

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
    if(NOT PQH_ENABLE_${_ALG})
        continue()
    endif()
    # Step 3: every component available from the backend of its role, with every flag its slot
    # requires implemented by that backend.
    set(_missing "")
    foreach(_comp IN LISTS PQH_ALG_COMPONENTS_${_alg})
        set(_role ${PQH_COMP_ROLE_${_comp}})
        set(_be ${PQH_BACKEND_${_role}})
        if(NOT _comp IN_LIST PQH_PROVIDED_COMPONENTS)
            if(_be)
                list(APPEND _missing "${_comp} (not provided by the ${_role} backend '${_be}')")
            else()
                list(APPEND _missing "${_comp} (no ${_role} backend)")
            endif()
            continue()
        endif()
        foreach(_flag IN LISTS PQH_ALG_REQUIRED_FLAGS_${_alg}_${_comp})
            if(NOT _flag IN_LIST PQH_BACKEND_FLAGS_${_be}_${_comp})
                list(APPEND _missing "${_flag} for ${_comp} (not implemented by '${_be}')")
            endif()
        endforeach()
    endforeach()
    if(_missing)
        string(REPLACE ";" ", " _missing "${_missing}")
        if(PQH_MINIMAL_BUILD)
            message(FATAL_ERROR "${_alg} was requested but cannot be built: ${_missing}")
        endif()
        message(STATUS "${_alg}: disabled, unavailable: ${_missing}")
        set(PQH_UNAVAILABLE_REASON_${_alg} "${_missing}")
        continue()
    endif()
    list(APPEND PQH_ENABLED_ALGORITHMS "${_alg}")
endforeach()

# Step 4: components compiled. A minimal build has exactly the components of its algorithms; any
# other build has every component the selected backends provide, so that the conformance suite
# covers them.
set(PQH_ENABLED_COMPONENTS "")
if(PQH_MINIMAL_BUILD)
    foreach(_alg IN LISTS PQH_ENABLED_ALGORITHMS)
        list(APPEND PQH_ENABLED_COMPONENTS ${PQH_ALG_COMPONENTS_${_alg}})
    endforeach()
    list(REMOVE_DUPLICATES PQH_ENABLED_COMPONENTS)
else()
    set(PQH_ENABLED_COMPONENTS ${PQH_PROVIDED_COMPONENTS})
endif()
set(PQH_COMP_ENABLE_DEFINES "")
foreach(_comp IN LISTS PQH_ENABLED_COMPONENTS)
    string(APPEND PQH_COMP_ENABLE_DEFINES "#define PQH_COMP_ENABLED_${_comp}\n")
endforeach()

set(PQH_ENABLE_DEFINES "")
foreach(_alg IN LISTS PQH_ENABLED_ALGORITHMS)
    string(TOUPPER "${_alg}" _ALG)
    string(APPEND PQH_ENABLE_DEFINES "#define PQH_ENABLE_${_ALG}\n")
endforeach()

string(TOUPPER "${PQH_RAND_SOURCE}" _src)
set(PQH_RAND_SOURCE_DEFINE "#define PQH_RAND_SOURCE_${_src}")
