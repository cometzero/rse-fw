#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

cmake_policy(SET CMP0079 NEW)

target_sources(tfm_test_suite_extra_bl1_main
    PRIVATE
        ./bl1_main_test.c
        $<$<BOOL:${TEST_BL1_MAIN_CAVP}>:${CMAKE_CURRENT_SOURCE_DIR}/test_cavp_target_shim.c>
        ./rse_provisioning_tests.c
        ./rse_provisioning_test_keys.c
        ./test_state_transitions.c
        ./test_bl1_rse_kmu_keys.c
        $<$<BOOL:${TEST_BL1_MAIN_CAVP}>:${CMAKE_SOURCE_DIR}/lib/ext/cavp/repo/target/src/cavp_target_shim.c>
        $<$<BOOL:${TEST_BL1_MAIN_CAVP}>:${CMAKE_SOURCE_DIR}/lib/ext/cavp/repo/target/src/cavp_target_tests.c>
        $<$<BOOL:${TEST_BL1_MAIN_CAVP}>:${CMAKE_SOURCE_DIR}/lib/ext/cavp/repo/serialization/src/serialization.c>
        $<$<OR:$<BOOL:${RSE_SKU_ENABLED}>,$<BOOL:${RSE_HAS_SE_DEV_SOFT_LCS}>>:${CMAKE_CURRENT_SOURCE_DIR}/test_bl1_rse_sku_se_dev.c>
        ../rse_test_common.c
)

target_include_directories(tfm_test_suite_extra_bl1_main
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/..
        ${CMAKE_SOURCE_DIR}/platform/ext/target/arm/rse/common/provisioning
        $<$<BOOL:${TEST_BL1_MAIN_CAVP}>:${CMAKE_SOURCE_DIR}/lib/ext/cavp/repo/target/src>
        $<$<BOOL:${TEST_BL1_MAIN_CAVP}>:${CMAKE_SOURCE_DIR}/lib/ext/cavp/repo/target/include>
        $<$<BOOL:${TEST_BL1_MAIN_CAVP}>:${CMAKE_SOURCE_DIR}/lib/ext/cavp/repo/serialization/include>
)

target_link_libraries(tfm_test_suite_extra_bl1_main
    PRIVATE
        $<$<BOOL:${TEST_CC3XX}>:bl1_cc3xx_tests>
        bl1_main_shared_lib_interface
        driver_kmu_tests
        bl1_common_tests
        bl1_native_driver_tests
)

if (RSE_HAS_SE_DEV_SOFT_LCS)
    set(PLAT_RSE_SKU_SE_DEV_DEFS
        PLAT_RSE_DCU_SE_DEV_ENABLE0_VALUE=0x54555555
        PLAT_RSE_DCU_SE_DEV_ENABLE1_VALUE=0xAAAAAAAA
        PLAT_RSE_DCU_SE_DEV_ENABLE2_VALUE=0x01234567
        PLAT_RSE_DCU_SE_DEV_ENABLE3_VALUE=0x89ABCDEF
    )
endif()

target_compile_definitions(tfm_test_suite_extra_bl1_main
    PRIVATE
        ${PLAT_RSE_SKU_SE_DEV_DEFS}
        $<$<BOOL:${TEST_BL1_MAIN_CAVP}>:TEST_BL1_MAIN_CAVP>
)

target_compile_definitions(bl1_main_tests
    PRIVATE
        $<$<BOOL:${TEST_BL1_MAIN_CAVP}>:TEST_BL1_MAIN_CAVP>
)

target_include_directories(bl1_main_tests
    PRIVATE
        $<$<BOOL:${TEST_BL1_MAIN_CAVP}>:${CMAKE_CURRENT_SOURCE_DIR}>
)

add_subdirectory(
    ${CMAKE_CURRENT_SOURCE_DIR}/../native_drivers/
    ${CMAKE_CURRENT_BINARY_DIR}/native_drivers/tests
)

add_subdirectory(
    ${CMAKE_CURRENT_SOURCE_DIR}/../common/
    ${CMAKE_CURRENT_BINARY_DIR}/common/tests
)

add_subdirectory(
    ${CMAKE_SOURCE_DIR}/platform/ext/target/arm/drivers/kmu/tests
    ${CMAKE_CURRENT_BINARY_DIR}/drivers/tests
)

if (TEST_SAM_DRV)
    add_subdirectory(
        ${CMAKE_SOURCE_DIR}/platform/ext/target/arm/drivers/sam/tests
        ${CMAKE_CURRENT_BINARY_DIR}/sam/tests
    )

    target_link_libraries(tfm_test_suite_extra_bl1_main
        PRIVATE
            bl1_sam_drv_tests
    )
endif()
