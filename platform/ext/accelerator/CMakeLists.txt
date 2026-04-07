#-------------------------------------------------------------------------------
# Copyright (c) 2020-2023, Arm Limited. All rights reserved.
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

if (TFM_PARTITION_CRYPTO)
    add_library(crypto_service_crypto_hw STATIC)
endif()

message(STATUS "[Platform] Crypto HW accelerator type: ${CRYPTO_HW_ACCELERATOR_TYPE}")
add_subdirectory(${CRYPTO_HW_ACCELERATOR_TYPE})

############################ Crypto Service ####################################

if (TFM_PARTITION_CRYPTO)
    target_include_directories(crypto_service_crypto_hw
        PUBLIC
            interface
    )
endif()
