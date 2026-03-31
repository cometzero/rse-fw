#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

add_library(bl1_main_test_suite_integration)

target_sources(bl1_main_test_suite_integration
    PRIVATE
        ./bl1_main_integration_tests.c
)

target_include_directories(bl1_main_test_suite_integration
    PUBLIC
        .
    PRIVATE
        ${CMAKE_SOURCE_DIR}/bl1/bl1_main/lib/interface
)

target_link_libraries(bl1_main_test_suite_integration
    PRIVATE
        tfm_test_framework_common
        bl1_main_shared_lib_interface
        platform_region_defs
        platform_bl1_main_interface
        ${BL1_MAIN_PLATFORM_SPECIFIC_LINK_LIBRARIES}
)
