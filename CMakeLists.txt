# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.22)

project(pqhybrid VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

include(GNUInstallDirs)

include(options)
include(compiler)
include(backends)
include(alg_support)

# The size maxima (cmake/maxima.cmake) are evaluated from headers that include the configuration
# header: a copy without them is written for that evaluation, so that the real header is written
# once (and unchanged configurations do not rebuild).
set(PQH_MAXIMA_DEFINES "")
configure_file(cmake/pqhybrid_config.h.cmake
               "${PROJECT_BINARY_DIR}/CMakeFiles/pqh_maxima/include/pqhybrid/pqhybrid_config.h")
include(maxima)
configure_file(cmake/pqhybrid_config.h.cmake
               "${PROJECT_BINARY_DIR}/include/pqhybrid/pqhybrid_config.h")

add_subdirectory(src)
add_subdirectory(tools)

if(PQH_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

include(install)
include(summary)
