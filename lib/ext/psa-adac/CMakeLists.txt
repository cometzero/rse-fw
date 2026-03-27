#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------
set(PLATFORM_PSA_ADAC_SOURCE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/repo CACHE PATH "Path to PSA ADAC")

set(PSA_ADAC_TARGET "trusted-firmware-m")
set(PSA_ADAC_MBEDTLS_INCLUDE "${CMAKE_SOURCE_DIR}/interface/include")
set(PSA_ADAC_TOOLCHAIN    FALSE    CACHE BOOL "Whether to use psa-adac toolchain." FORCE)

add_subdirectory(${PLATFORM_PSA_ADAC_SOURCE_PATH} ${CMAKE_CURRENT_BINARY_DIR}/psa_adac)

if (TARGET psa_adac_psa_crypto)
    target_link_libraries(psa_adac_psa_crypto
        PRIVATE
            psa_crypto_config
    )
endif()

if (TARGET trusted-firmware-m-psa-adac AND TARGET platform_s)
    target_link_libraries(trusted-firmware-m-psa-adac
        PRIVATE
            platform_s
    )
endif()

