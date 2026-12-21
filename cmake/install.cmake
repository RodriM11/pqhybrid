# SPDX-License-Identifier: Apache-2.0
#
# Installation: library, public headers, CMake package and pkg-config file.

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

install(TARGETS pqhybrid
        EXPORT pqhybridTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
        INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(DIRECTORY include/pqhybrid DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(FILES "${PROJECT_BINARY_DIR}/include/pqhybrid/pqhybrid_config.h"
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/pqhybrid)

install(EXPORT pqhybridTargets
        NAMESPACE pqhybrid::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/pqhybrid)

configure_package_config_file(cmake/pqhybridConfig.cmake.in
                              "${PROJECT_BINARY_DIR}/pqhybridConfig.cmake"
                              INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/pqhybrid)
write_basic_package_version_file("${PROJECT_BINARY_DIR}/pqhybridConfigVersion.cmake"
                                 COMPATIBILITY SameMinorVersion)
install(FILES "${PROJECT_BINARY_DIR}/pqhybridConfig.cmake"
              "${PROJECT_BINARY_DIR}/pqhybridConfigVersion.cmake"
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/pqhybrid)

if(PQH_THREADS_IMPL STREQUAL "pthread")
    set(PQH_PC_LIBS_PRIVATE "-lpthread")
else()
    set(PQH_PC_LIBS_PRIVATE "")
endif()
set(PQH_PC_REQUIRES_PRIVATE "libcrypto >= ${PQH_BACKEND_MIN_VERSION_openssl}")
if("liboqs" IN_LIST PQH_USED_BACKENDS)
    string(APPEND PQH_PC_REQUIRES_PRIVATE ", liboqs >= ${PQH_BACKEND_MIN_VERSION_liboqs}")
endif()
configure_file(cmake/pqhybrid.pc.in "${PROJECT_BINARY_DIR}/pqhybrid.pc" @ONLY)
install(FILES "${PROJECT_BINARY_DIR}/pqhybrid.pc" DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
