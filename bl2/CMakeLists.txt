#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

cmake_minimum_required(VERSION 3.21)

project("Bootloader" VERSION 0.1.0 LANGUAGES C ASM)

set(BL2_CC3XX_DRIVER_PATH
    ${CMAKE_SOURCE_DIR}/platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx
    CACHE PATH "BL2 CC3XX Crypto driver path"
)

############################### BL2_CRYPTO_CONFIG ##############################

if(NOT MCUBOOT_USE_PSA_CRYPTO)
    message(FATAL_ERROR
        "BL2 requires MCUBOOT_USE_PSA_CRYPTO to be enabled.")
endif()

if(MCUBOOT_SIGNATURE_TYPE MATCHES "^EC-P(256|384)$")
    string(REGEX REPLACE "^EC-P" "" SIG_LEN "${MCUBOOT_SIGNATURE_TYPE}")
else()
    message(FATAL_ERROR
        "BL2 only supports EC signature validation. "
        "Unsupported MCUBOOT_SIGNATURE_TYPE='${MCUBOOT_SIGNATURE_TYPE}'.")
endif()

add_library(bl2_crypto_config INTERFACE)

target_compile_definitions(bl2_crypto_config
    INTERFACE
        TF_PSA_CRYPTO_CONFIG_FILE="${MCUBOOT_PSA_CRYPTO_CONFIG_FILEPATH}"
        TF_PSA_CRYPTO_ACCELERATOR_CONFIG_FILE="${CMAKE_SOURCE_DIR}/platform/ext/target/arm/rse/common/psa/tf_psa_crypto_accelerator_config_bl2.h"
        MCUBOOT_SIGN_EC${SIG_LEN}
        MCUBOOT_USE_PSA_CRYPTO
        $<$<BOOL:${MCUBOOT_IMAGE_BINDING}>:MCUBOOT_IMAGE_BINDING>
        $<$<BOOL:${MCUBOOT_ENC_IMAGES}>:MCUBOOT_ENC_IMAGES>
)

target_include_directories(bl2_crypto_config
    INTERFACE
        ${CMAKE_SOURCE_DIR}/interface/include
        ${CMAKE_SOURCE_DIR}/platform/ext/target/arm/rse/common
        # Workaround: needed for private headers in drivers/builtin/include/mbedtls/private
        # which are included by some of the TF-PSA-Crypto interface headers.
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/include
)

############################### BL2_CRYPTO #####################################

set(is_384_bit_curve "$<STREQUAL:${SIG_LEN},384>")
set(build_sha_384    "$<BOOL:${is_384_bit_curve}>")
set(build_sha_256    "$<NOT:${build_sha_384}>")

list(APPEND BL2_CRYPTO_SRC
    ${CMAKE_SOURCE_DIR}/lib/ext/thin-psa-crypto-core/thin_psa_crypto_core.c
    ${TF_PSA_CRYPTO_PATH}/drivers/builtin/src/aes.c
    ${TF_PSA_CRYPTO_PATH}/platform/platform.c
    ${TF_PSA_CRYPTO_PATH}/platform/platform_util.c
    ${TF_PSA_CRYPTO_PATH}/platform/memory_buffer_alloc.c
    ${TF_PSA_CRYPTO_PATH}/drivers/builtin/src/psa_crypto_hash.c
    $<${build_sha_256}:${TF_PSA_CRYPTO_PATH}/drivers/builtin/src/sha256.c>
    $<${build_sha_384}:${TF_PSA_CRYPTO_PATH}/drivers/builtin/src/sha512.c>
    ${TF_PSA_CRYPTO_PATH}/core/psa_util.c
    $<$<BOOL:${MCUBOOT_ENCRYPT_KW}>:${TF_PSA_CRYPTO_PATH}/extras/nist_kw.c>
    $<$<BOOL:${MCUBOOT_ENCRYPT_KW}>:${TF_PSA_CRYPTO_PATH}/utilities/constant_time.c>
)

add_library(bl2_crypto STATIC ${BL2_CRYPTO_SRC})

set(CC3XX_PLATFORM_INTERFACE platform_bl2)
set(CC3XX_TARGET_PREFIX bl2_)
set(SAVED_BUILD_TYPE ${CMAKE_BUILD_TYPE})
set(CMAKE_BUILD_TYPE ${TF_PSA_CRYPTO_BUILD_TYPE})
add_subdirectory(
    ${BL2_CC3XX_DRIVER_PATH}
    ${CMAKE_CURRENT_BINARY_DIR}/${CC3XX_TARGET_PREFIX}cc3xx
)
set(CMAKE_BUILD_TYPE ${SAVED_BUILD_TYPE})

target_compile_definitions(bl2_crypto
    PRIVATE
        $<$<BOOL:${MCUBOOT_ROTPK_SIGN_POLICY}>:MCUBOOT_ROTPK_SIGN_POLICY>
        MAX_KEYS_PER_IMAGE=${MCUBOOT_ROTPK_MAX_KEYS_PER_IMAGE}
)

target_include_directories(bl2_crypto
    PUBLIC
        ${TF_PSA_CRYPTO_PATH}/core
        ${TF_PSA_CRYPTO_PATH}/include
        ${TF_PSA_CRYPTO_PATH}/dispatch
        ${TF_PSA_CRYPTO_PATH}/utilities
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/include
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/src
        ${CMAKE_CURRENT_SOURCE_DIR}/ext/mcuboot/include
)

target_compile_options(bl2_crypto
    PRIVATE
        ${BL2_COMPILER_CP_FLAG}
)

target_link_libraries(bl2_crypto
    PUBLIC
        bootutil
        bl2_crypto_config
        ${CC3XX_TARGET_PREFIX}cc3xx_psa_driver_api
)

target_link_libraries(${CC3XX_TARGET_PREFIX}cc3xx_psa_driver_api
    PUBLIC
        bl2_crypto_config
)

string(TOLOWER "${CMAKE_BUILD_TYPE}" BUILD_TYPE_LOWER)
# IAR only allows 1 optimization option for the compilation unit
if (${BUILD_TYPE_LOWER} STREQUAL "debug" AND NOT ${CMAKE_C_COMPILER_ID} STREQUAL "IAR")
    set_source_files_properties(${BL2_CRYPTO_SRC}
        PROPERTIES COMPILE_FLAGS -Os
    )
endif()

############################### BL2 ############################################

add_executable(bl2
    src/flash_map.c
    $<$<C_COMPILER_ID:GNU,Clang>:
        ${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_start.c
        ${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_memcmp.c
        ${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_strlen.c
        ${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_memchr.c
        ${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_strrchr.c
        ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memmove.c
        ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memset.c
        ${CMAKE_SOURCE_DIR}/secure_fw/shared/crt_memcpy.c
    >
    $<$<BOOL:${DEFAULT_MCUBOOT_SECURITY_COUNTERS}>:src/security_cnt.c>
    $<$<BOOL:${DEFAULT_MCUBOOT_FLASH_MAP}>:src/default_flash_map.c>
    $<$<BOOL:${MCUBOOT_DATA_SHARING}>:src/shared_data.c>
    $<$<BOOL:${CONFIG_GNU_SYSCALL_STUB_ENABLED}>:${CMAKE_SOURCE_DIR}/platform/ext/common/syscalls_stub.c>
)

target_sources(bl2 PRIVATE src/mbedcrypto_stubs.c)

set_target_properties(bl2
    PROPERTIES
        SUFFIX ".axf"
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin"
        ADDITIONAL_CLEAN_FILES "${CMAKE_BINARY_DIR}/generated;${CMAKE_BINARY_DIR}/bin/bl2.map"
)

add_subdirectory(ext/mcuboot)

target_include_directories(bl2
    PRIVATE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${MCUBOOT_PATH}/boot/bootutil/src>
)

target_link_libraries(bl2
    PRIVATE
        tfm_boot_status
        $<$<BOOL:${TEST_BL2}>:mcuboot_tests>
    PUBLIC
        bl2_crypto
        $<$<BOOL:${RSE_FDT_SUPPORT}>:libfdt>
)

target_compile_options(bl2
    PRIVATE
        ${BL2_COMPILER_CP_FLAG}
)

target_link_options(bl2
    PRIVATE
        $<$<C_COMPILER_ID:GNU>:-Wl,-Map=${CMAKE_BINARY_DIR}/bin/bl2.map>
        $<$<C_COMPILER_ID:ARMClang>:--map>
        $<$<C_COMPILER_ID:IAR>:--map\;${CMAKE_BINARY_DIR}/bin/bl2.map>
        $<$<C_COMPILER_ID:Clang>:LINKER:-Map=${CMAKE_BINARY_DIR}/bin/bl2.map>
        ${BL2_LINKER_CP_OPTION}
)

target_compile_definitions(bl2
    PRIVATE
        $<$<BOOL:${DEFAULT_MCUBOOT_FLASH_MAP}>:DEFAULT_MCUBOOT_FLASH_MAP>
        $<$<BOOL:${PLATFORM_PSA_ADAC_SECURE_DEBUG}>:PLATFORM_PSA_ADAC_SECURE_DEBUG>
        $<$<BOOL:${PSA_ADAC_AS_TFM_RUNTIME_SERVICE}>:PSA_ADAC_AS_TFM_RUNTIME_SERVICE>
        $<$<BOOL:${TFM_BL2_MINIMAL}>:TFM_BL2_MINIMAL>
        $<$<BOOL:${TEST_BL2}>:TEST_BL2>
        $<$<BOOL:${TFM_PARTITION_FIRMWARE_UPDATE}>:TFM_PARTITION_FIRMWARE_UPDATE>
        $<$<AND:$<BOOL:${CONFIG_TFM_BOOT_STORE_MEASUREMENTS}>,$<NOT:$<BOOL:${CONFIG_TFM_BOOT_STORE_ENCODED_MEASUREMENTS}>>>:TFM_MEASURED_BOOT_API>
        $<$<BOOL:${MCUBOOT_BUILTIN_KEY}>:MCUBOOT_BUILTIN_KEY>
        $<$<BOOL:${MCUBOOT_ENC_IMAGES}>:MCUBOOT_ENC_IMAGES>
)

target_link_libraries(bl2 PRIVATE bl2_build_flags)

add_convert_to_bin_target(bl2)

############################### BOOT HAL # #####################################

add_library(bl2_hal INTERFACE)

target_include_directories(bl2_hal
    INTERFACE
        include
)

############################### CODE SHARING ###################################

if (TFM_CODE_SHARING)
    target_share_symbols(bl2 ${CMAKE_CURRENT_SOURCE_DIR}/bl2_shared_symbols.txt)

    if (NOT EXISTS ${TF_PSA_CRYPTO_PATH}/drivers/code_share.c)
        message(FATAL_ERROR "File ${TF_PSA_CRYPTO_PATH}/drivers/code_share.c does not exist.
        Have the patch ${CMAKE_SOURCE_DIR}/lib/ext/tf-psa-crypto/0002-Enable-crypto-code-sharing-between-independent-binar.patch
        been applied to the tf-psa-crypto repo at ${TF_PSA_CRYPTO_PATH}?
        Hint: The command might be `cd ${TF_PSA_CRYPTO_PATH} && git apply ${CMAKE_SOURCE_DIR}/lib/ext/tf-psa-crypto/*.patch`")
    endif()
endif()
