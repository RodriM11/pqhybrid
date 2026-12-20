# SPDX-License-Identifier: Apache-2.0
#
# Compiler flags shared by every pqhybrid target, exposed through the pqh_compile_options
# interface library.

add_library(pqh_compile_options INTERFACE)

if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(pqh_compile_options INTERFACE
        -Wall -Wextra -Wpedantic -Wshadow -Wstrict-prototypes -Wmissing-prototypes
        -Wformat=2 -Wundef -Wcast-qual -Wvla
        $<$<CONFIG:Release>:-O3>)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        # Doc comments must name the parameters of the function they document (CONTRIBUTING.md).
        target_compile_options(pqh_compile_options INTERFACE -Wdocumentation)
    endif()
    if(PQH_WERROR)
        target_compile_options(pqh_compile_options INTERFACE -Werror)
    endif()
    if(PQH_OPT_TARGET STREQUAL "auto")
        target_compile_options(pqh_compile_options INTERFACE -march=native)
    endif()
else()
    message(FATAL_ERROR "Unsupported compiler '${CMAKE_C_COMPILER_ID}': use GCC or Clang")
endif()

if(PQH_USE_SANITIZER)
    set(_pqh_san_flags "")
    foreach(_san IN LISTS PQH_USE_SANITIZER)
        string(TOLOWER "${_san}" _san)
        if(_san STREQUAL "address")
            list(APPEND _pqh_san_flags -fsanitize=address)
        elseif(_san STREQUAL "undefined")
            list(APPEND _pqh_san_flags -fsanitize=undefined -fno-sanitize-recover=undefined)
        else()
            message(FATAL_ERROR "Unknown sanitizer '${_san}' in PQH_USE_SANITIZER")
        endif()
    endforeach()
    target_compile_options(pqh_compile_options INTERFACE ${_pqh_san_flags} -fno-omit-frame-pointer)
    target_link_options(pqh_compile_options INTERFACE ${_pqh_san_flags})
endif()

# Threads (PQH_THREADS): resolved to PQH_THREADS_IMPL = pthread or c11.
if(PQH_THREADS STREQUAL "c11")
    set(PQH_THREADS_IMPL c11)
else()
    set(THREADS_PREFER_PTHREAD_FLAG ON)
    if(PQH_THREADS STREQUAL "pthread")
        find_package(Threads REQUIRED)
    else()
        find_package(Threads)
    endif()
    if(Threads_FOUND AND CMAKE_USE_PTHREADS_INIT)
        set(PQH_THREADS_IMPL pthread)
    elseif(PQH_THREADS STREQUAL "pthread")
        message(FATAL_ERROR "PQH_THREADS=pthread, but POSIX threads were not found")
    else()
        set(PQH_THREADS_IMPL c11)
    endif()
endif()
if(PQH_THREADS_IMPL STREQUAL "pthread")
    set(PQH_THREADS_DEFINE "#define PQH_THREADS_PTHREAD")
else()
    set(PQH_THREADS_DEFINE "#define PQH_THREADS_C11")
endif()
