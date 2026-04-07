#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

add_library(bl1_main_test_suite_crypto)

target_sources(bl1_main_test_suite_crypto
    PRIVATE
        ./bl1_main_crypto_tests.c
)

target_include_directories(bl1_main_test_suite_crypto
    PUBLIC
        .
)

target_link_libraries(bl1_main_test_suite_crypto
    PRIVATE
        tfm_test_framework_common
        bl1_main_shared_lib_interface
        platform_bl1_main_interface
        ${BL1_MAIN_PLATFORM_SPECIFIC_LINK_LIBRARIES}
)
