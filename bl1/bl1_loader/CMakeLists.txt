#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

find_package(Python3)

add_executable(bl1_loader)

if (NOT PLATFORM_DIR)
    set(PLATFORM_DIR ${CMAKE_SOURCE_DIR}/platform)
endif()
set(RSE_COMMON_DIR ${PLATFORM_DIR}/ext/target/arm/rse/common)
set(BL1_CC3XX_DRIVER_PATH
    ${PLATFORM_DIR}/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx
    CACHE PATH "BL1 CC3XX Crypto driver path")

set_target_properties(bl1_loader
    PROPERTIES
        SUFFIX ".axf"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
)

add_convert_to_bin_target(bl1_loader)

target_link_options(bl1_loader
    PRIVATE
        $<$<C_COMPILER_ID:GNU,Clang>:LINKER:-Map=${CMAKE_BINARY_DIR}/bin/bl1_loader.map>
        $<$<C_COMPILER_ID:ARMClang>:--map>
        $<$<C_COMPILER_ID:IAR>:--map\;${CMAKE_BINARY_DIR}/bin/bl1_loader.map>
    PUBLIC
        ${BL1_LINKER_CP_OPTION}
)

target_compile_options(bl1_loader
    PUBLIC
        ${BL1_COMPILER_CP_FLAG}
)

target_add_scatter_file(bl1_loader
    $<$<C_COMPILER_ID:GNU>:${CMAKE_CURRENT_SOURCE_DIR}/gcc/bl1_loader.ld>
)

add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/bl1_main_hash_rom.c
           ${CMAKE_CURRENT_BINARY_DIR}/bl1_main_hash_rom.h
    DEPENDS ${CMAKE_BINARY_DIR}/bin/bl1_main_hash.bin bl1_main_hash_bin
    COMMAND ${Python3_EXECUTABLE} ${RSE_COMMON_DIR}/bl1/scripts/bin_to_c_array.py
            --input ${CMAKE_BINARY_DIR}/bin/bl1_main_hash.bin
            --output-c ${CMAKE_CURRENT_BINARY_DIR}/bl1_main_hash_rom.c
            --output-h ${CMAKE_CURRENT_BINARY_DIR}/bl1_main_hash_rom.h
            --symbol bl1_main_hash_rom
)

add_custom_target(bl1_main_hash_rom_gen
    DEPENDS ${CMAKE_CURRENT_BINARY_DIR}/bl1_main_hash_rom.c
            ${CMAKE_CURRENT_BINARY_DIR}/bl1_main_hash_rom.h
)

add_dependencies(bl1_loader bl1_main_hash_rom_gen)


set(BL1_LOADER_INIT_STDIO OFF)
set(BL1_LOADER_LINK_STDIO OFF)
set(BL1_LOADER_LOG_LEVEL LOG_LEVEL_NONE)

if (NOT "${TFM_BL1_LOG_LEVEL}" STREQUAL "LOG_LEVEL_NONE")
    if (RSE_USE_LOCAL_UART OR RSE_HAS_EXPANSION_PERIPHERALS)
        set(BL1_LOADER_LINK_STDIO ON)
    endif()

    if (RSE_USE_LOCAL_UART OR (RSE_HAS_EXPANSION_PERIPHERALS AND NOT RSE_USE_HOST_UART))
        set(BL1_LOADER_INIT_STDIO ON)
        set(BL1_LOADER_LOG_LEVEL ${TFM_BL1_LOG_LEVEL})
    endif()
endif()

target_include_directories(bl1_loader
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}
        ${CMAKE_CURRENT_BINARY_DIR}
        ${RSE_COMMON_DIR}
        ${RSE_COMMON_DIR}/bl1
        ${RSE_COMMON_DIR}/cmsis_drivers/config
        ${RSE_COMMON_DIR}/device/config
        ${RSE_COMMON_DIR}/device/include
        ${RSE_COMMON_DIR}/native_drivers
        $<$<BOOL:${RSE_ENABLE_BRINGUP_HELPERS}>:${RSE_COMMON_DIR}/bringup_helpers>
        ${RSE_COMMON_DIR}/bl1/cc3xx
        ${RSE_SUBPLATFORM_PAL_CONFIG_DIR}
        ${PLATFORM_DIR}/include
        ${PLATFORM_DIR}/ext/target/arm/drivers/counter/armv8m
        ${PLATFORM_DIR}/ext/target/arm/drivers/mpc_sie
        ${PLATFORM_DIR}/ext/target/arm/drivers/ppc
        ${PLATFORM_DIR}/ext/target/arm/drivers/sam
        ${PLATFORM_DIR}/ext/target/arm/drivers/timer/armv8m
        ${PLATFORM_DIR}/ext/target/arm/drivers/dma/dma350
        ${PLATFORM_DIR}/ext/target/arm/drivers/kmu
        ${PLATFORM_DIR}/ext/target/arm/drivers/lcm
        ${BL1_CC3XX_DRIVER_PATH}/low_level_driver/include
        ${BL1_CC3XX_DRIVER_PATH}/common
        ${PLATFORM_DIR}/ext/target/arm/drivers/gpio/pl061
        ${PLATFORM_DIR}/ext/target/arm/drivers/watchdog
        ${CMAKE_SOURCE_DIR}/interface/include
)

target_sources(bl1_loader
    PRIVATE
        main.c
        startup_bl1_loader.c
        ${RSE_COMMON_DIR}/sam_interrupts.c
        $<$<BOOL:${PLATFORM_PSA_ADAC_SECURE_DEBUG}>:${RSE_COMMON_DIR}/rse_debug.c>
        $<$<BOOL:${PLATFORM_PSA_ADAC_SECURE_DEBUG}>:${RSE_COMMON_DIR}/rse_device_status.c>
        ${RSE_COMMON_DIR}/rse_attack_tracking_counter.c
        ${RSE_COMMON_DIR}/rse_persistent_data.c
        ${RSE_COMMON_DIR}/rse_sam_config.c
        ${RSE_COMMON_DIR}/rse_security_state.c
        ${RSE_COMMON_DIR}/tfm_hal_platform_reset.c
        $<$<AND:$<BOOL:${CONFIG_TFM_BOOT_STORE_MEASUREMENTS}>,$<NOT:$<BOOL:${CONFIG_TFM_BOOT_STORE_ENCODED_MEASUREMENTS}>>>:${RSE_COMMON_DIR}/platform_shared_measurement_data.c>
        ${RSE_COMMON_DIR}/otp_lcm.c
        ${RSE_COMMON_DIR}/rse_zero_count.c
        ${RSE_COMMON_DIR}/rse_zero_count_regions.c
        ${RSE_COMMON_DIR}/device/source/device_definition.c
        ${RSE_COMMON_DIR}/device/source/system_core_init.c
        ${RSE_COMMON_DIR}/native_drivers/integrity_checker_drv.c
        ${PLATFORM_DIR}/ext/target/arm/drivers/kmu/kmu_drv.c
        ${PLATFORM_DIR}/ext/target/arm/drivers/lcm/lcm_drv.c
        ${PLATFORM_DIR}/ext/target/arm/drivers/sam/sam_drv.c
        ${RSE_COMMON_DIR}/platform_fatal_error.c
        ${RSE_COMMON_DIR}/lfsr_delay.c
        $<$<BOOL:${RSE_ROM_BL1_LOGGING}>:${PLATFORM_DIR}/ext/common/tfm_fatal_error.c>
        ${PLATFORM_DIR}/ext/common/tfm_assert.c
        $<$<BOOL:${CONFIG_GNU_SYSCALL_STUB_ENABLED}>:${CMAKE_SOURCE_DIR}/platform/ext/common/syscalls_stub.c>
        ${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_memcmp.c
        ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memset.c
        ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memcpy.c
        ${CMAKE_CURRENT_BINARY_DIR}/bl1_main_hash_rom.c
        $<$<BOOL:${RSE_ENABLE_BRINGUP_HELPERS}>:${RSE_COMMON_DIR}/bringup_helpers/rse_bringup_helpers.c>
        $<$<BOOL:${RSE_ENABLE_BRINGUP_HELPERS}>:${PLATFORM_DIR}/ext/target/arm/drivers/gpio/pl061/gpio_pl061_drv.c>
        $<$<BOOL:${BL1_LOADER_LINK_STDIO}>:${PLATFORM_DIR}/ext/common/uart_stdout.c>
        $<$<C_COMPILER_ID:GNU,Clang>:${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_start.c>
)

target_compile_definitions(bl1_loader
    PUBLIC
        $<$<BOOL:${BL1_LOADER_INIT_STDIO}>:BL1_LOADER_INIT_STDIO>
        BL1_LOADER
        LOG_LEVEL=${BL1_LOADER_LOG_LEVEL}
        $<$<AND:$<BOOL:${CONFIG_TFM_BOOT_STORE_MEASUREMENTS}>,$<NOT:$<BOOL:${CONFIG_TFM_BOOT_STORE_ENCODED_MEASUREMENTS}>>>:TFM_MEASURED_BOOT_API>
        $<$<AND:$<BOOL:${TFM_LOG_FATAL_ERRORS}>,$<NOT:$<STREQUAL:${BL1_LOADER_LOG_LEVEL},"LOG_LEVEL_NONE">>>:LOG_FATAL_ERRORS>
        $<$<AND:$<BOOL:${TFM_LOG_NONFATAL_ERRORS}>,$<NOT:$<STREQUAL:${BL1_LOADER_LOG_LEVEL},"LOG_LEVEL_NONE">>>:LOG_NONFATAL_ERRORS>
        $<$<BOOL:${RSE_OTP_HAS_BL1_MAIN_HASH}>:RSE_OTP_HAS_BL1_MAIN_HASH>
        $<$<BOOL:${PLATFORM_PSA_ADAC_SECURE_DEBUG}>:PLATFORM_PSA_ADAC_SECURE_DEBUG>
        LFSR_DELAY_NO_RESEED
)

add_library(bl1_loader_psa_crypto_interface INTERFACE)
add_library(bl1_loader_psa_crypto STATIC)

target_include_directories(bl1_loader_psa_crypto_interface
    INTERFACE
        ${CMAKE_SOURCE_DIR}/interface/include
        ${CMAKE_SOURCE_DIR}/interface/include/psa
        ${CMAKE_SOURCE_DIR}/platform/include
        ${CMAKE_CURRENT_SOURCE_DIR}/crypto
        ${RSE_SUBPLATFORM_PAL_CONFIG_DIR}
        ${TF_PSA_CRYPTO_PATH}/core
        ${TF_PSA_CRYPTO_PATH}/dispatch
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/src
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/include
)

target_link_libraries(bl1_loader_psa_crypto_interface
    INTERFACE
        psa_interface
)

target_compile_definitions(bl1_loader_psa_crypto_interface
    INTERFACE
        # This is the base TF-PSA-Crypto configuration file for all platforms,
        # platforms may extend or override it by setting TF_PSA_CRYPTO_USER_CONFIG_FILE
        # to the platform-specific configuration file.
        TF_PSA_CRYPTO_CONFIG_FILE="${CMAKE_CURRENT_SOURCE_DIR}/crypto/tf_psa_crypto_base_config.h"

        # Workaround for https://github.com/ARMmbed/mbedtls/issues/1077
        $<$<OR:$<STREQUAL:${CMAKE_SYSTEM_ARCHITECTURE},armv8-m.base>,$<STREQUAL:${CMAKE_SYSTEM_ARCHITECTURE},armv6-m>>:MULADDC_CANNOT_USE_R7>
)

target_sources(bl1_loader_psa_crypto
    PRIVATE
        ${CMAKE_SOURCE_DIR}/lib/ext/thin-psa-crypto-core/thin_psa_crypto_core.c
        ${TF_PSA_CRYPTO_PATH}/platform/platform_util.c
        ${TF_PSA_CRYPTO_PATH}/core/psa_util.c
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/src/psa_crypto_hash.c
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/src/sha512.c
)

target_link_libraries(bl1_loader_psa_crypto
    PUBLIC
        bl1_loader_psa_crypto_interface
)

target_compile_options(bl1_loader_psa_crypto
    PUBLIC
        ${BL1_COMPILER_CP_FLAG}
)

target_link_libraries(bl1_loader
    PRIVATE
        platform_region_defs
        bl1_loader_psa_crypto_interface
        bl1_loader_psa_crypto
        $<$<BOOL:${RSE_ROM_BL1_LOGGING}>:tfm_log>
        $<$<BOOL:${RSE_ROM_BL1_LOGGING}>:tfm_vprintf>
        $<$<NOT:$<BOOL:${RSE_ROM_BL1_LOGGING}>>:tfm_log_headers>
        cmsis_stack_override
        cmsis
        tfm_helper_lib
        bl1_build_flags
)
