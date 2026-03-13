#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

if (NOT TFM_PARTITION_INTERNAL_TRUSTED_STORAGE)
    return()
endif()

cmake_minimum_required(VERSION 3.21)

add_library(tfm_psa_rot_partition_its STATIC)

add_dependencies(tfm_psa_rot_partition_its manifest_tool)

target_include_directories(tfm_psa_rot_partition_its
    PRIVATE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
        ${CMAKE_BINARY_DIR}/generated/secure_fw/partitions/internal_trusted_storage
    PUBLIC
        # Required for ps_object_defs.h
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../protected_storage>
)
target_include_directories(tfm_partitions
    INTERFACE
        ${CMAKE_BINARY_DIR}/generated/secure_fw/partitions/internal_trusted_storage
)

# Configure aliasing policy (ON = native ITS, OFF = ITS aliasing)
if(INTERNAL_FLASH_AVAILABLE)
    include("${CMAKE_CURRENT_LIST_DIR}/no_aliasing.cmake")
else()
    include("${CMAKE_CURRENT_LIST_DIR}/its_aliasing.cmake")
endif()

# The generated sources
target_sources(tfm_psa_rot_partition_its
    PRIVATE
        ${CMAKE_BINARY_DIR}/generated/secure_fw/partitions/internal_trusted_storage/auto_generated/intermedia_tfm_internal_trusted_storage.c
)
target_sources(tfm_partitions
    INTERFACE
        ${CMAKE_BINARY_DIR}/generated/secure_fw/partitions/internal_trusted_storage/auto_generated/load_info_tfm_internal_trusted_storage.c
)

target_link_libraries(tfm_psa_rot_partition_its
    PRIVATE
        platform_s
        tfm_config
        tfm_sprt
)

target_compile_definitions(tfm_psa_rot_partition_its
    PUBLIC
        PS_CRYPTO_AEAD_ALG=${PS_CRYPTO_AEAD_ALG}
        $<$<BOOL:${ITS_ENCRYPTION}>:ITS_ENCRYPTION>
)

################ Display the configuration being applied #######################

include(utils)
    dump_options("Storage config"
    "
        PS_CRYPTO_AEAD_ALG;
    "
    )

############################ Partition Defs ####################################

target_link_libraries(tfm_partitions
    INTERFACE
        tfm_psa_rot_partition_its
)

target_compile_definitions(tfm_config
    INTERFACE
        TFM_PARTITION_INTERNAL_TRUSTED_STORAGE
)
