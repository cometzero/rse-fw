#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------
add_subdirectory(qcbor)
add_subdirectory(tf-psa-crypto)
add_subdirectory(mcuboot)
add_subdirectory(t_cose)
add_subdirectory(cmsis)
add_subdirectory(efi_soft_crc)
if (${PLATFORM_PSA_ADAC_SECURE_DEBUG})
    add_subdirectory(psa-adac)
endif()

add_subdirectory(tf-m-extras)
add_subdirectory(tf-m-tests)

if (${TFM_PARTITION_DTPM_CLIENT})
    add_subdirectory(eventlog)
    add_subdirectory(dtpm)
endif()

if (${RSE_FDT_SUPPORT})
    add_subdirectory(libfdt)
endif()

# BL1 main has a fixed ROM budget, so keep mldsa-native size-optimised
# when a Debug build was explicitly requested.
set(SAVED_BUILD_TYPE ${CMAKE_BUILD_TYPE})
string(TOLOWER "${CMAKE_BUILD_TYPE}" CMAKE_BUILD_TYPE_LOWER)
if(CMAKE_BUILD_TYPE_LOWER STREQUAL "debug")
    set(CMAKE_BUILD_TYPE "RelWithDebInfo")
endif()
add_subdirectory(mldsa-native)
set(CMAKE_BUILD_TYPE ${SAVED_BUILD_TYPE})
