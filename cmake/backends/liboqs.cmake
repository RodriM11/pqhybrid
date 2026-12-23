# SPDX-License-Identifier: Apache-2.0
#
# liboqs backend (docs/DESIGN.md, sections 9.2 and 9.3): PQ components (ML-KEM, HQC, ML-DSA,
# SLH-DSA).
# Included when it is the PQ backend, or the interop backend of the tests (then optional: if not
# found, PQH_LIBOQS_FOUND is set OFF). Sets the variables described in cmake/backends.cmake.
#
# The installation used is found through its CMake package (liboqsConfig.cmake); set
# liboqs_ROOT, liboqs_DIR or CMAKE_PREFIX_PATH to choose one. The minimum version (liboqs.def,
# 0.17.0) is enforced three times, as for OpenSSL: here, against the installation found; at
# compile time, against the headers used (#error in liboqs_helpers.h); and in PQH_init(), against
# the library loaded at run time. A development version (e.g. 0.18.0-dev from liboqs main)
# counts as its release number. Components the
# installation does not enable (oqsconfig.h, OQS_ENABLE_KEM_* / OQS_ENABLE_SIG_*) are
# unavailable.

if(PQH_LIBOQS_OPTIONAL)
    find_package(liboqs CONFIG QUIET)
    if(NOT liboqs_FOUND)
        set(PQH_LIBOQS_FOUND OFF)
        return()
    endif()
else()
    find_package(liboqs CONFIG REQUIRED)
endif()

# The version, from the installed header (liboqs's package version file is not relied on).
get_target_property(_oqs_includes OQS::oqs INTERFACE_INCLUDE_DIRECTORIES)
find_file(PQH_OQSCONFIG_H oqs/oqsconfig.h PATHS ${_oqs_includes} NO_DEFAULT_PATH NO_CACHE)
if(NOT PQH_OQSCONFIG_H)
    message(FATAL_ERROR "liboqs: oqs/oqsconfig.h not found in ${_oqs_includes}")
endif()
file(READ "${PQH_OQSCONFIG_H}" _oqsconfig)
string(REGEX MATCH "#define OQS_VERSION_TEXT \"([0-9]+\\.[0-9]+\\.[0-9]+)" _m "${_oqsconfig}")
set(PQH_LIBOQS_VERSION "${CMAKE_MATCH_1}")
if(NOT PQH_LIBOQS_VERSION OR PQH_LIBOQS_VERSION VERSION_LESS PQH_BACKEND_MIN_VERSION_liboqs)
    if(PQH_LIBOQS_OPTIONAL)
        message(STATUS "liboqs ${PQH_LIBOQS_VERSION} is older than "
                       "${PQH_BACKEND_MIN_VERSION_liboqs}: not used for interop tests")
        set(PQH_LIBOQS_FOUND OFF)
        return()
    endif()
    message(FATAL_ERROR "liboqs ${PQH_BACKEND_MIN_VERSION_liboqs} or later is required; found "
                        "'${PQH_LIBOQS_VERSION}' (${PQH_OQSCONFIG_H}). Set liboqs_DIR.")
endif()

# Components the installation does not enable. liboqs's macro names mix cases
# (OQS_ENABLE_SIG_snova_SNOVA_III_K), so they are compared in lower case.
string(TOLOWER "${_oqsconfig}" _oqsconfig_lower)
foreach(_role PQ CLASSICAL)
    foreach(_comp IN LISTS PQH_BACKEND_COMPONENTS_liboqs_${_role})
        string(TOLOWER "${_comp}" _alg)
        # liboqs names pure SLH-DSA slh_dsa_pure_<parameter set>
        string(REGEX REPLACE "^slh_dsa_" "slh_dsa_pure_" _alg "${_alg}")
        # and prefixes some round 3 signatures with their family: snova_SNOVA_III_K,
        # uov_ov_III_pkc_skc, mqom_mqom3_..., qruov_3q31L10shake (matched without case below)
        string(REGEX REPLACE "^snova_" "snova_snova_" _alg "${_alg}")
        string(REGEX REPLACE "^ov_" "uov_ov_" _alg "${_alg}")
        string(REGEX REPLACE "^mqom3_" "mqom_mqom3_" _alg "${_alg}")
        string(REGEX REPLACE "^(qruov_.*)_shake$" "\\1shake" _alg "${_alg}")
        if(PQH_COMP_TYPE_${_comp} STREQUAL "KEM")
            set(_macro "OQS_ENABLE_KEM_${_alg}")
        else()
            set(_macro "OQS_ENABLE_SIG_${_alg}")
        endif()
        string(TOLOWER "${_macro}" _macro)
        if(NOT _oqsconfig_lower MATCHES "#define ${_macro} 1")
            list(APPEND PQH_LIBOQS_UNAVAILABLE ${_comp})
        endif()
    endforeach()
endforeach()

# The minimum as a number: MMmmpp (major * 10000 + minor * 100 + patch).
string(REPLACE "." ";" _v "${PQH_BACKEND_MIN_VERSION_liboqs}")
list(GET _v 0 _major)
list(GET _v 1 _minor)
list(GET _v 2 _patch)
math(EXPR _num "${_major} * 10000 + ${_minor} * 100 + ${_patch}")
set(PQH_LIBOQS_COMPILE_DEFINITIONS "PQH_LIBOQS_MIN_VERSION_NUMBER=${_num}"
                                   "PQH_LIBOQS_MIN_VERSION_TEXT=\"${PQH_BACKEND_MIN_VERSION_liboqs}\"")
set(PQH_LIBOQS_LIBRARIES OQS::oqs)
set(PQH_LIBOQS_SOURCES common/backend/liboqs_helpers.c)
if(PQ_ENTRIES_LIBOQS)
    list(APPEND PQH_LIBOQS_SOURCES
        common/component_kem/pq/liboqs/kem_liboqs.c
        common/component_sig/pq/liboqs/sig_liboqs.c
        common/component_sig/pq/liboqs/sig_mldsa_liboqs.c
        common/component_sig/pq/liboqs/sig_slhdsa_liboqs.c
        common/component_sig/pq/liboqs/sig_onramp_liboqs.c)
endif()
