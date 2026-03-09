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
        ./rse_provisioning_tests.c
        ./test_state_transitions.c
        ./test_bl1_rse_kmu_keys.c
        $<$<OR:$<BOOL:${RSE_SKU_ENABLED}>,$<BOOL:${RSE_HAS_SE_DEV_SOFT_LCS}>>:${CMAKE_CURRENT_SOURCE_DIR}/test_bl1_rse_sku_se_dev.c>
        ../rse_test_common.c
)

target_include_directories(tfm_test_suite_extra_bl1_main
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/..
)

target_link_libraries(tfm_test_suite_extra_bl1_main
    PRIVATE
        $<$<BOOL:${TEST_CC3XX}>:bl1_cc3xx_tests>
        bl1_main_shared_lib_interface
        driver_kmu_tests
        bl1_common_tests
        bl1_native_driver_tests
)

if (RSE_SKU_ENABLED)
    set(PLAT_RSE_SKU_SE_DEV_DEFS
        RSE_OTP_HAS_PS_FC
        RSE_OTP_HAS_FEATURE_CONTROL
        RSE_OTP_PS_FC_HANDLERS_NUM=3
    )
endif()

if (RSE_HAS_SE_DEV_SOFT_LCS)
    set(PLAT_RSE_SKU_SE_DEV_DEFS
        ${PLAT_RSE_SKU_SE_DEV_DEFS}
        RSE_OTP_HAS_SE_DEV_CONTROL
        PLAT_RSE_DCU_SE_DEV_ENABLE0_VALUE=0x54555555
        PLAT_RSE_DCU_SE_DEV_ENABLE1_VALUE=0xAAAAAAAA
        PLAT_RSE_DCU_SE_DEV_ENABLE2_VALUE=0x01234567
        PLAT_RSE_DCU_SE_DEV_ENABLE3_VALUE=0x89ABCDEF
    )
endif()

target_compile_definitions(tfm_test_suite_extra_bl1_main
    PRIVATE
        ${PLAT_RSE_SKU_SE_DEV_DEFS}
)

foreach(bl1_main_target IN LISTS RSE_PLATFORM_BL1_MAIN_TARGETS)
    target_compile_definitions(${bl1_main_target}
        PRIVATE
            ${PLAT_RSE_SKU_SE_DEV_DEFS}
    )
endforeach()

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

if (TEST_DCSU_DRV)
    add_subdirectory(
        ${CMAKE_SOURCE_DIR}/platform/ext/target/arm/drivers/dcsu/tests
        ${CMAKE_CURRENT_BINARY_DIR}/dcsu/tests
    )

    target_link_libraries(tfm_test_suite_extra_bl1_main
        PRIVATE
            bl1_dcsu_drv_tests
    )
endif()
