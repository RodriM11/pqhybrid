# SPDX-License-Identifier: Apache-2.0
#
# OpenSSL backend (docs/DESIGN.md, sections 9.2 and 9.3): classical components, symmetric
# primitives and the 'openssl' random source. Included when a role or the random source selects
# it; sets PQH_OPENSSL_SOURCES, the backend's sources relative to src/,
# PQH_OPENSSL_COMPILE_DEFINITIONS and PQH_OPENSSL_LIBRARIES (cmake/backends.cmake). Its PQ
# entries (ML-KEM, ML-DSA, SLH-DSA) are compiled when it is the PQ backend or the interop backend.
#
# The installation used is found by CMake's FindOpenSSL; set OPENSSL_ROOT_DIR to choose one.
#
# The minimum version (openssl.def) is enforced three times: here, at configure time; by an
# #error in openssl_helpers.h against the headers compiled with; and by PQH_init() against the
# libcrypto loaded at run time, which can differ from the one built against.

find_package(OpenSSL REQUIRED COMPONENTS Crypto)
set(PQH_OPENSSL_LIBRARIES OpenSSL::Crypto)
if(OPENSSL_VERSION VERSION_LESS PQH_BACKEND_MIN_VERSION_openssl)
    message(FATAL_ERROR "OpenSSL ${PQH_BACKEND_MIN_VERSION_openssl} or later is required; found "
                        "${OPENSSL_VERSION} (${OPENSSL_CRYPTO_LIBRARY}). Set OPENSSL_ROOT_DIR to "
                        "a newer installation.")
endif()

# The minimum as an OPENSSL_VERSION_NUMBER (0xMNN00PP0L, OpenSSL 3 layout).
string(REPLACE "." ";" _v "${PQH_BACKEND_MIN_VERSION_openssl}")
list(GET _v 0 _major)
list(GET _v 1 _minor)
list(GET _v 2 _patch)
math(EXPR _num "(${_major} << 28) | (${_minor} << 20) | (${_patch} << 4)" OUTPUT_FORMAT HEXADECIMAL)
set(PQH_OPENSSL_COMPILE_DEFINITIONS "PQH_OPENSSL_MIN_VERSION_NUMBER=${_num}L"
                                    "PQH_OPENSSL_MIN_VERSION_TEXT=\"${PQH_BACKEND_MIN_VERSION_openssl}\"")
if(PQH_OPENSSL_ERROR_MARKS)
    list(APPEND PQH_OPENSSL_COMPILE_DEFINITIONS PQH_OPENSSL_ERROR_MARKS)
endif()

set(PQH_OPENSSL_SOURCES common/backend/openssl_helpers.c)
if(PQH_CLASSICAL_BACKEND STREQUAL "openssl")
    list(APPEND PQH_OPENSSL_SOURCES
        common/component_kem/classical/openssl/kem_ecdh_openssl.c
        common/component_kem/classical/openssl/kem_xdh_openssl.c
        common/component_sig/classical/openssl/sig_ecdsa_openssl.c
        common/component_sig/classical/openssl/sig_eddsa_openssl.c)
endif()
if(PQ_ENTRIES_OPENSSL)
    list(APPEND PQH_OPENSSL_SOURCES
        common/component_kem/pq/openssl/kem_mlkem_openssl.c
        common/component_sig/pq/openssl/sig_pq_openssl.c
        common/component_sig/pq/openssl/sig_mldsa_openssl.c
        common/component_sig/pq/openssl/sig_slhdsa_openssl.c)
endif()
if(PQH_SYMMETRIC_BACKEND STREQUAL "openssl")
    list(APPEND PQH_OPENSSL_SOURCES
        common/symmetric/digest/openssl/sha2_openssl.c
        common/symmetric/digest/openssl/sha3_openssl.c
        common/symmetric/kdf/openssl/hkdf_openssl.c
        common/symmetric/kdf/openssl/kmac_openssl.c)
endif()
if(PQH_RAND_SOURCE STREQUAL "openssl")
    list(APPEND PQH_OPENSSL_SOURCES common/rand/rand_openssl.c)
endif()
