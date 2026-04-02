#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

add_library(bl1_main_shared_lib STATIC)
add_library(bl1_main_shared_lib_interface INTERFACE)
add_library(bl1_main_psa_crypto STATIC)
add_library(bl1_main_psa_crypto_interface INTERFACE)

target_include_directories(bl1_main_shared_lib_interface
    INTERFACE
        ${CMAKE_SOURCE_DIR}/bl1/bl1_main/include
        ${CMAKE_SOURCE_DIR}/interface/include
        ${CMAKE_SOURCE_DIR}/platform/include
        ${CMAKE_SOURCE_DIR}/platform/ext/target/arm/rse/common/bl1
)

target_link_libraries(bl1_main_shared_lib_interface
    INTERFACE
        psa_interface
        tfm_fih_headers
        tfm_log_headers
        bl1_main_psa_crypto_interface
        $<$<BOOL:${TFM_BL1_MAIN_ENABLE_MLDSA}>:mldsa_native>
)

target_sources(bl1_main_shared_lib
    PRIVATE
        ${CMAKE_SOURCE_DIR}/secure_fw/partitions/lib/runtime/crt_memcmp.c
        $<$<BOOL:${TFM_BL1_DEFAULT_OTP}>:${CMAKE_CURRENT_LIST_DIR}/../otp_default.c>
)

target_compile_options(bl1_main_shared_lib_interface
    INTERFACE
        # Prevent warnings caused by C99 static assert workaround
        $<$<C_COMPILER_ID:GNU>:-Wno-unused-local-typedefs>
        $<$<C_COMPILER_ID:ARMClang>:-Wno-unused-local-typedefs>
)

target_compile_definitions(bl1_main_shared_lib_interface
    INTERFACE
        $<$<BOOL:${TEST_BL1_MAIN}>:TEST_BL1_MAIN>
        $<$<BOOL:${TFM_BL1_FIH_ENABLE}>:TFM_FIH_PROFILE_ON>
        $<$<BOOL:${TFM_BL1_FIH_ENABLE}>:TFM_FIH_PROFILE_CUSTOM_FILE="bl1_fih_config.h">
        $<$<BOOL:${TFM_BL1_MAIN_ENABLE_LMS}>:TFM_BL1_MAIN_ENABLE_LMS>
        $<$<BOOL:${TFM_BL1_MAIN_ENABLE_MLDSA}>:TFM_BL1_MAIN_ENABLE_MLDSA>
)

target_link_libraries(bl1_main_shared_lib
    PUBLIC
        bl1_main_shared_lib_interface
        bl1_main_psa_crypto
        tfm_log
        tfm_vprintf
)

target_include_directories(bl1_main_psa_crypto_interface
    INTERFACE
        ${CMAKE_SOURCE_DIR}/bl1/bl1_main/crypto
        ${CMAKE_SOURCE_DIR}/interface/include
        ${CMAKE_SOURCE_DIR}/interface/include/psa
        ${TF_PSA_CRYPTO_PATH}/core
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/src
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/include
)

target_compile_definitions(bl1_main_psa_crypto_interface
    INTERFACE
        # Base Mbed TLS configuration file for all platforms.
        TF_PSA_CRYPTO_CONFIG_FILE="${CMAKE_CURRENT_SOURCE_DIR}/../crypto/tf_psa_crypto_base_config.h"

        # Workaround for https://github.com/ARMmbed/mbedtls/issues/1077
        $<$<OR:$<STREQUAL:${CMAKE_SYSTEM_ARCHITECTURE},armv8-m.base>,$<STREQUAL:${CMAKE_SYSTEM_ARCHITECTURE},armv6-m>>:MULADDC_CANNOT_USE_R7>
)

target_sources(bl1_main_psa_crypto
    PRIVATE
        ${CMAKE_SOURCE_DIR}/lib/ext/thin-psa-crypto-core/thin_psa_crypto_core.c
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/src/platform_util.c
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/src/psa_util.c

        # CryptoCell does not support sha384 and sha512
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/src/psa_crypto_hash.c
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/src/sha512.c

        # LMS-specific
        $<$<BOOL:${TFM_BL1_MAIN_ENABLE_LMS}>:${CMAKE_SOURCE_DIR}/bl1/bl1_main/pq_crypto/pq_crypto_psa.c>
        $<$<BOOL:${TFM_BL1_MAIN_ENABLE_LMS}>:${TF_PSA_CRYPTO_PATH}/drivers/builtin/src/lmots.c>
        $<$<BOOL:${TFM_BL1_MAIN_ENABLE_LMS}>:${TF_PSA_CRYPTO_PATH}/drivers/builtin/src/lms.c>

        # MLDSA-specific
        $<$<BOOL:${TFM_BL1_MAIN_ENABLE_MLDSA}>:${CMAKE_SOURCE_DIR}/bl1/bl1_main/pq_crypto/mldsa_crypto_psa.c>

)

target_link_libraries(bl1_main_psa_crypto
    PUBLIC
        bl1_main_shared_lib_interface
)

target_compile_options(bl1_main_psa_crypto
    PUBLIC
        ${BL1_COMPILER_CP_FLAG}
)
