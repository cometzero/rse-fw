#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------
set(PLATFORM_PSA_ADAC_SOURCE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/repo CACHE PATH "Path to PSA ADAC")

set(PSA_ADAC_TARGET "trusted-firmware-m")
set(PSA_ADAC_MBEDTLS_INCLUDE "${MBEDTLS_PATH}/include")
set(PSA_ADAC_TOOLCHAIN    FALSE    CACHE BOOL "Whether to use psa-adac toolchain." FORCE)

add_subdirectory(${PLATFORM_PSA_ADAC_SOURCE_PATH} ${CMAKE_CURRENT_BINARY_DIR}/psa_adac)
