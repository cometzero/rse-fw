#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

if(NOT EXTRA_BL1_MAIN_TEST_SUITE_PATH)
    return()
endif()

add_library(tfm_test_suite_extra_bl1_main STATIC)

target_include_directories(tfm_test_suite_extra_bl1_main
    PUBLIC
        .
)

target_compile_definitions(tfm_test_suite_extra_bl1_main
    INTERFACE
        EXTRA_BL1_MAIN_TEST_SUITE
)

target_link_libraries(tfm_test_suite_extra_bl1_main
    PRIVATE
        tfm_test_framework_common
        platform_bl1_main_interface
        ${BL1_MAIN_PLATFORM_SPECIFIC_LINK_LIBRARIES}
)

target_link_libraries(bl1_main_tests
    PUBLIC
        tfm_test_suite_extra_bl1_main
)

include(extra_bl1_main_tests_config.cmake)
