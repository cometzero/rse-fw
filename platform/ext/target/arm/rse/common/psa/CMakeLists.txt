#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

target_compile_definitions(bl1_main_psa_crypto_interface
    INTERFACE
        # This platform-specific configuration file extends the base configuration file for BL1_main
        TF_PSA_CRYPTO_USER_CONFIG_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tf_psa_crypto_extra_config.h"

        # PSA Crypto accelerator configurations for BL1_main
        TF_PSA_CRYPTO_ACCELERATOR_CONFIG_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tf_psa_crypto_accelerator_config.h"
)

target_include_directories(bl1_loader_psa_crypto_interface
    INTERFACE
        ${CC3XX_DRIVER_PATH}/psa_driver_api/include
)

target_include_directories(bl1_main_psa_crypto_interface
    INTERFACE
        ${CC3XX_DRIVER_PATH}/psa_driver_api
        ${CC3XX_DRIVER_PATH}/psa_driver_api/include
        ${CMAKE_CURRENT_SOURCE_DIR}/../cc3xx/opaque-keys
        # Workaround: needed for private headers in drivers/builtin/include/mbedtls/private
        # which are included by some of the TF-PSA-Crypto interface headers.
        ${TF_PSA_CRYPTO_PATH}/drivers/builtin/include
)

target_sources(bl1_main_psa_crypto
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/../cc3xx/opaque-keys/crypto_opaque_keys.c
)
target_link_libraries(bl1_main_psa_crypto
    PUBLIC
        bl1_cc3xx_psa_driver_api
)

target_link_libraries(bl1_cc3xx_psa_driver_api
    PUBLIC
        bl1_main_psa_crypto_interface
)

if (BL2)
    target_sources(platform_bl2
        PRIVATE
            ${CMAKE_CURRENT_LIST_DIR}/../cc3xx/opaque-keys/crypto_opaque_keys.c
    )

    target_include_directories(platform_bl2
        PRIVATE
            ${CMAKE_CURRENT_LIST_DIR}
        INTERFACE
            ${CMAKE_SOURCE_DIR}/interface/include
            ${CMAKE_SOURCE_DIR}/interface/include/psa
            ${CMAKE_CURRENT_SOURCE_DIR}/../cc3xx/opaque-keys
    )
endif()

if(TFM_BL1_MAIN_IMAGE_BINDING)
    if(TARGET bl1_main)
        target_sources(bl1_main
            PRIVATE
                ${CMAKE_CURRENT_LIST_DIR}/../cc3xx/opaque-keys/crypto_opaque_keys.c
        )
    endif()
endif()

target_sources(platform_s
    PRIVATE
        ${CMAKE_CURRENT_LIST_DIR}/../cc3xx/opaque-keys/crypto_opaque_keys.c
)

target_include_directories(platform_s
        INTERFACE
            ${CMAKE_CURRENT_SOURCE_DIR}/../cc3xx/opaque-keys
    )

if(TFM_PARTITION_INTERNAL_TRUSTED_STORAGE AND NOT INTERNAL_FLASH_AVAILABLE)
    target_include_directories(tfm_psa_rot_partition_its_psa_crypto_interface
        INTERFACE
            ${CC3XX_DRIVER_PATH}/psa_driver_api
            ${CC3XX_DRIVER_PATH}/psa_driver_api/include
            ${TF_PSA_CRYPTO_PATH}/core
            ${TF_PSA_CRYPTO_PATH}/drivers/builtin/include
            ${TF_PSA_CRYPTO_PATH}/drivers/builtin/src
    )

    target_compile_definitions(tfm_psa_rot_partition_its_psa_crypto_interface
        INTERFACE
            # PSA Crypto accelerator configurations for ITS aliasing
            TF_PSA_CRYPTO_ACCELERATOR_CONFIG_FILE="${CMAKE_CURRENT_SOURCE_DIR}/tf_psa_crypto_accelerator_config_its_aliasing.h"
)
endif()
