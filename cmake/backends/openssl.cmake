# SPDX-License-Identifier: Apache-2.0
#
# OpenSSL backend (docs/DESIGN.md, sections 9.2 and 9.3): classical components, symmetric
# primitives and the 'openssl' random source. Included when a role or the random source selects
# it; sets PQH_OPENSSL_SOURCES, the backend's sources relative to src/.
#
# The installation used is found by CMake's FindOpenSSL; set OPENSSL_ROOT_DIR to choose one.

find_package(OpenSSL ${PQH_BACKEND_MIN_VERSION_openssl} REQUIRED COMPONENTS Crypto)
if(OPENSSL_VERSION VERSION_LESS PQH_BACKEND_MIN_VERSION_openssl)
    message(FATAL_ERROR "OpenSSL ${PQH_BACKEND_MIN_VERSION_openssl} or later is required; found "
                        "${OPENSSL_VERSION} (${OPENSSL_CRYPTO_LIBRARY}). Set OPENSSL_ROOT_DIR.")
endif()

set(PQH_OPENSSL_SOURCES common/backend/openssl_helpers.c)
if(PQH_CLASSICAL_BACKEND STREQUAL "openssl")
    list(APPEND PQH_OPENSSL_SOURCES
        common/component_kem/classical/openssl/kem_ecdh_openssl.c
        common/component_kem/classical/openssl/kem_xdh_openssl.c
        common/component_sig/classical/openssl/sig_ecdsa_openssl.c
        common/component_sig/classical/openssl/sig_eddsa_openssl.c)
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
