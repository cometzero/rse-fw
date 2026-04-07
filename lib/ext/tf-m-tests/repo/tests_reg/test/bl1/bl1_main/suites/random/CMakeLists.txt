#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

add_library(bl1_main_test_suite_random)

target_sources(bl1_main_test_suite_random
    PRIVATE
        ./bl1_main_random_generation_tests.c
)

target_include_directories(bl1_main_test_suite_random
    PUBLIC
        .
)

target_link_libraries(bl1_main_test_suite_random
    PRIVATE
        tfm_test_framework_common
        bl1_main_shared_lib_interface
        platform_bl1_main_interface
        ${BL1_MAIN_PLATFORM_SPECIFIC_LINK_LIBRARIES}
)
