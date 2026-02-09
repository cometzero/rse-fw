#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

if(NOT TEST_S_ITS)
    return()
endif()

add_library(tfm_test_suite_its_s STATIC EXCLUDE_FROM_ALL)

target_sources(tfm_test_suite_its_s
    PRIVATE
        ../its_tests_common.c
        psa_its_s_interface_testsuite.c
        psa_its_s_reliability_testsuite.c
        $<$<BOOL:${ALIASED_ITS_TEST_NV_COUNTERS}>:aliased_its_rollback_protection_testsuite.c>
)

target_sources(tfm_psa_rot_partition_its
    PRIVATE
        $<$<BOOL:${ALIASED_ITS_TEST_NV_COUNTERS}>:${CMAKE_CURRENT_LIST_DIR}/../../ps/secure/nv_counters/test_ps_nv_counters.c>
)

target_include_directories(tfm_test_suite_its_s
    PRIVATE
        $<$<BOOL:${ALIASED_ITS_TEST_NV_COUNTERS}>:${CMAKE_CURRENT_LIST_DIR}/../../ps/secure/nv_counters>
        $<$<BOOL:${ALIASED_ITS_TEST_NV_COUNTERS}>:${CMAKE_CURRENT_LIST_DIR}/..>
        $<$<BOOL:${ALIASED_ITS_TEST_NV_COUNTERS}>:${CMAKE_CURRENT_LIST_DIR}/../../ps/service>
    PUBLIC
        .
)

target_compile_definitions(tfm_test_suite_its_s
    INTERFACE
        TEST_S_ITS
)

target_link_libraries(tfm_test_suite_its_s
    PRIVATE
        tfm_sprt
        tfm_test_framework_s
        platform_region_defs
        tfm_app_rot_partition_secure_client_2
        platform_s
)

target_link_libraries(tfm_s_tests
    PRIVATE
        tfm_test_suite_its_s
)
