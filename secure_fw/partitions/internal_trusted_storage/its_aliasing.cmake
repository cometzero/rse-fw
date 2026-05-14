#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

target_sources(tfm_psa_rot_partition_its
    PRIVATE
        tfm_its_req_mngr.c

        ${CMAKE_CURRENT_LIST_DIR}/../protected_storage/tfm_ps_req_mngr.c
        ${CMAKE_CURRENT_LIST_DIR}/../protected_storage/tfm_protected_storage.c
        ${CMAKE_CURRENT_LIST_DIR}/../protected_storage/ps_object_system.c
        ${CMAKE_CURRENT_LIST_DIR}/../protected_storage/ps_object_table.c
        ${CMAKE_CURRENT_LIST_DIR}/../protected_storage/ps_utils.c
        ${CMAKE_CURRENT_LIST_DIR}/../protected_storage/crypto/ps_crypto_interface.c
        ${CMAKE_CURRENT_LIST_DIR}/../protected_storage/ps_encrypted_object.c
        ${CMAKE_CURRENT_LIST_DIR}/../protected_storage/ps_filesystem_interface.c
        # The test_ps_nv_counters.c will be used instead, when ITS secure test is ON
        # and ALIASED_ITS_TEST_NV_COUNTERS is ON
        $<$<NOT:$<AND:$<BOOL:${TEST_S_ITS}>,$<BOOL:${ALIASED_ITS_TEST_NV_COUNTERS}>>>:${CMAKE_CURRENT_LIST_DIR}/../protected_storage/nv_counters/ps_nv_counters.c>

        tfm_internal_trusted_storage.c
        its_utils.c

        flash/its_flash.c
        flash/its_flash_nand.c
        flash/its_flash_nor.c
        flash/its_flash_ram.c
        flash_fs/its_flash_fs.c
        flash_fs/its_flash_fs_dblock.c
        flash_fs/its_flash_fs_mblock.c
)

# In aliasing mode where ITS acts as the backend, the Internal Trusted Storage
# partition hosts the object system, NV counters, and the AEAD layer originally
# used by Protected Storage. AEAD is provided via the thin PSA crypto core to
# avoid any circular dependency.
#
# In the ITS aliasing case, the Protected Storage partition is a thin shim:
# it never performs encryption or rollback protection itself.
#
# Therefore, when aliasing is enabled, encryption and rollback protection must
# always be enabled in the ITS partition.
# PS_ENCRYPTION needs to be defined
# PS_ROLLBACK_PROTECTION needs to be set to 1
target_compile_definitions(tfm_psa_rot_partition_its
    PRIVATE
        PS_ENCRYPTION
        PS_ROLLBACK_PROTECTION=1
        # When aliasing is enabled, some files and functions are shared between the
        # PS and ITS partitions. In this scenario, INTERNAL_FLASH_AVAILABLE cannot be
        # used to reliably distinguish whether the PS or ITS partition is being built
        # during compilation.
        # Therefore, a new preprocessor symbol, ALIASED_ITS_PARTITION_IS_BEING_BUILT,
        # is introduced to indicate that the ITS partition is currently being built.
        ALIASED_ITS_PARTITION_IS_BEING_BUILT
)

add_library(tfm_psa_rot_partition_its_psa_crypto_interface INTERFACE)

target_compile_definitions(tfm_psa_rot_partition_its_psa_crypto_interface
    INTERFACE
        # This is the base TF-PSA-Crypto configuration file for all platforms,
        # platforms may extend or override it by setting TF_PSA_CRYPTO_USER_CONFIG_FILE
        # to the platform-specific configuration file.
        TF_PSA_CRYPTO_CONFIG_FILE="${CMAKE_CURRENT_LIST_DIR}/tf_psa_crypto_base_config_its_aliasing.h"
        PLATFORM_WORD_COPY=dpa_hardened_word_copy
        PLATFORM_INCLUDE_FILE="dpa_hardened_word_copy.h"
)

target_include_directories(tfm_psa_rot_partition_its_psa_crypto_interface
    INTERFACE
        ${CMAKE_SOURCE_DIR}/interface/include
        ${CMAKE_SOURCE_DIR}/lib/ext/thin-psa-crypto-core
        ${CMAKE_SOURCE_DIR}/platform/ext/target/arm/rse/common
        ${TF_PSA_CRYPTO_PATH}/dispatch
)

add_library(tfm_psa_rot_partition_its_psa_crypto STATIC)

target_sources(tfm_psa_rot_partition_its_psa_crypto
    PRIVATE
        ${CMAKE_SOURCE_DIR}/lib/ext/thin-psa-crypto-core/thin_psa_crypto_core.c
)

target_compile_definitions(tfm_psa_rot_partition_its_psa_crypto
    PRIVATE
        ALIASED_ITS_PARTITION_IS_BEING_BUILT
)

target_link_libraries(tfm_psa_rot_partition_its_psa_crypto
    PUBLIC
        tfm_psa_rot_partition_its_psa_crypto_interface
    PRIVATE
        platform_s
)

target_link_libraries(tfm_psa_rot_partition_its
    PRIVATE
        tfm_psa_rot_partition_its_psa_crypto
)

if(ALIASED_ITS_TEST_NV_COUNTERS)
    # Provide an include-only target that external test repos
    # can link against to get access to alias_ps_partition_rename.h.
    add_library(tfm_aliased_its_test_includes INTERFACE)

    target_include_directories(tfm_aliased_its_test_includes
        INTERFACE
            ${CMAKE_CURRENT_LIST_DIR}
    )
endif()
