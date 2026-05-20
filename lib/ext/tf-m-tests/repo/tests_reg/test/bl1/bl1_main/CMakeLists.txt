#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

if(NOT TEST_BL1_MAIN)
    return()
endif()

add_library(bl1_main_tests STATIC)

set(LOG_SOURCE_ROOT ${TFM_TESTS_ROOT_DIR}/lib/log)

add_library(bl1_main_log INTERFACE)

target_sources(bl1_main_log
    INTERFACE
        ${LOG_SOURCE_ROOT}/tfm_log_raw.c
)

target_include_directories(bl1_main_log
    INTERFACE
        ${LOG_SOURCE_ROOT}
)

target_link_libraries(tfm_test_framework_common
    INTERFACE
        bl1_main_log
)
add_subdirectory(suites/crypto)
add_subdirectory(suites/random)
add_subdirectory(suites/integration)
add_subdirectory(suites/extra)

target_sources(bl1_main_tests
    PRIVATE
        ./bl1_main_suites.c
)

target_include_directories(bl1_main_tests
    PUBLIC
        interface
)

target_compile_definitions(bl1_main_tests
    PRIVATE
        $<$<BOOL:${TEST_BL1_MAIN_CRYPTO}>:TEST_BL1_MAIN_CRYPTO>
        $<$<BOOL:${TEST_BL1_MAIN_RANDOM}>:TEST_BL1_MAIN_RANDOM>
        $<$<BOOL:${TEST_BL1_MAIN_INTEGRATION}>:TEST_BL1_MAIN_INTEGRATION>
        $<$<BOOL:${TEST_BL1_MAIN_EXTRA}>:TEST_BL1_MAIN_EXTRA>
)

target_link_libraries(bl1_main_tests
    PRIVATE
        tfm_test_framework_common
        bl1_main_shared_lib_interface
        platform_bl1_main_interface
        $<$<BOOL:${TEST_BL1_MAIN_CRYPTO}>:bl1_main_test_suite_crypto>
        $<$<BOOL:${TEST_BL1_MAIN_RANDOM}>:bl1_main_test_suite_random>
        $<$<BOOL:${TEST_BL1_MAIN_INTEGRATION}>:bl1_main_test_suite_integration>
        ${BL1_MAIN_PLATFORM_SPECIFIC_LINK_LIBRARIES}
)
