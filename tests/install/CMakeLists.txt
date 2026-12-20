# SPDX-License-Identifier: Apache-2.0
# Consumer project checking that an installed pqhybrid is usable through find_package().
cmake_minimum_required(VERSION 3.22)
project(pqhybrid_consumer LANGUAGES C)
find_package(pqhybrid REQUIRED)
add_executable(consumer consumer.c)
target_link_libraries(consumer PRIVATE pqhybrid::pqhybrid)
