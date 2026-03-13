#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

if (NOT TFM_PARTITION_PROTECTED_STORAGE)
    return()
endif()

cmake_minimum_required(VERSION 3.21)

add_library(tfm_app_rot_partition_ps STATIC)

add_dependencies(tfm_app_rot_partition_ps manifest_tool)

target_include_directories(tfm_app_rot_partition_ps
    INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
    PRIVATE
        ${CMAKE_BINARY_DIR}/generated/secure_fw/partitions/protected_storage
)
target_include_directories(tfm_partitions
    INTERFACE
        ${CMAKE_BINARY_DIR}/generated/secure_fw/partitions/protected_storage
)

# Configure aliasing policy (ON = native ITS, OFF = ITS aliasing)
if(INTERNAL_FLASH_AVAILABLE)
    include("${CMAKE_CURRENT_LIST_DIR}/no_aliasing.cmake")
else()
    include("${CMAKE_CURRENT_LIST_DIR}/its_aliasing.cmake")
endif()

# The generated sources
target_sources(tfm_app_rot_partition_ps
    PRIVATE
        ${CMAKE_BINARY_DIR}/generated/secure_fw/partitions/protected_storage/auto_generated/intermedia_tfm_protected_storage.c
)
target_sources(tfm_partitions
    INTERFACE
        ${CMAKE_BINARY_DIR}/generated/secure_fw/partitions/protected_storage/auto_generated/load_info_tfm_protected_storage.c
)

target_link_libraries(tfm_app_rot_partition_ps
    PRIVATE
        secure_fw
        platform_s
        tfm_config
        tfm_sprt
        psa_crypto_config
)

############################ Partition Defs ####################################

target_link_libraries(tfm_partitions
    INTERFACE
        tfm_app_rot_partition_ps
)

target_compile_definitions(tfm_config
    INTERFACE
        TFM_PARTITION_PROTECTED_STORAGE
)
