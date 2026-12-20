# SPDX-License-Identifier: Apache-2.0
#
# Refinement of a backend's flags by its installation (docs/DESIGN.md, sections 7.3.2 and 9.2).
#
# A backend's .def file may mark some of the flags it supports for a component as depending on
# the installed library (PQH_BACKEND_{KEM,SIG}_IMPL's fourth argument; generated as
# PQH_BACKEND_CONDITIONAL_FLAGS_<be>_<ID>). The backend's CMake module detects them and sets
# PQH_<BE>_HAS_<FLAG>_<ID> to ON for each one the installation provides. After the module runs,
# pqh_refine_backend_flags():
#   - keeps a detected flag, and adds the compile definition PQH_<BE>_HAS_<FLAG>_<ID> to
#     PQH_<BE>_COMPILE_DEFINITIONS, for the implementation files;
#   - removes an undetected flag from PQH_BACKEND_FLAGS_<be>_<ID>, so that the availability
#     check (alg_support.cmake) disables the algorithms whose slots require it.
# A flag is therefore absent unless the module positively detects it.

# Applies the installation's conditional flags to one backend's component flags.
#
# Args:
#   be: backend name, as in its .def file (e.g. liboqs).
# Results (in the caller's scope): PQH_BACKEND_FLAGS_<be>_<ID> and PQH_<BE>_COMPILE_DEFINITIONS.
function(pqh_refine_backend_flags be)
    string(TOUPPER "${be}" _BE)
    set(_defs ${PQH_${_BE}_COMPILE_DEFINITIONS})
    foreach(_role CLASSICAL PQ)
        foreach(_id IN LISTS PQH_BACKEND_COMPONENTS_${be}_${_role})
            set(_flags ${PQH_BACKEND_FLAGS_${be}_${_id}})
            foreach(_flag IN LISTS PQH_BACKEND_CONDITIONAL_FLAGS_${be}_${_id})
                if(PQH_${_BE}_HAS_${_flag}_${_id})
                    list(APPEND _defs PQH_${_BE}_HAS_${_flag}_${_id})
                else()
                    list(REMOVE_ITEM _flags ${_flag})
                    message(STATUS "${_id}: ${_flag} not provided by the installed ${be}")
                endif()
            endforeach()
            set(PQH_BACKEND_FLAGS_${be}_${_id} ${_flags} PARENT_SCOPE)
        endforeach()
    endforeach()
    set(PQH_${_BE}_COMPILE_DEFINITIONS ${_defs} PARENT_SCOPE)
endfunction()
