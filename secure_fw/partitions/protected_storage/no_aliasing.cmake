#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

# This file is used when INTERNAL_FLASH_AVAILABLE is set to ON
# In such a case native Protected Storage (PS) implementation is used
# There is no ITS aliasing

target_sources(tfm_app_rot_partition_ps
    PRIVATE
        tfm_ps_req_mngr.c
        tfm_protected_storage.c
        ps_object_system.c
        ps_object_table.c
        ps_utils.c
        $<$<BOOL:${PS_ENCRYPTION}>:crypto/ps_crypto_interface.c>
        $<$<BOOL:${PS_ENCRYPTION}>:ps_encrypted_object.c>
        # The test_ps_nv_counters.c will be used instead, when PS secure test is
        # ON and PS_TEST_NV_COUNTERS is ON
        $<$<NOT:$<AND:$<BOOL:${TEST_S_PS}>,$<BOOL:${PS_TEST_NV_COUNTERS}>>>:nv_counters/ps_nv_counters.c>
)

if (NOT TFM_PARTITION_INTERNAL_TRUSTED_STORAGE)
    set(PS_FILESYSTEM_SOURCE_PATH ${CMAKE_CURRENT_SOURCE_DIR}/../internal_trusted_storage)

    target_include_directories(tfm_app_rot_partition_ps
        PRIVATE
            ${PS_FILESYSTEM_SOURCE_PATH}
    )

    target_sources(tfm_app_rot_partition_ps
        PRIVATE
            ps_filesystem_interface.c
            ${PS_FILESYSTEM_SOURCE_PATH}/tfm_internal_trusted_storage.c
            ${PS_FILESYSTEM_SOURCE_PATH}/its_utils.c
            ${PS_FILESYSTEM_SOURCE_PATH}/flash/its_flash.c
            ${PS_FILESYSTEM_SOURCE_PATH}/flash/its_flash_nand.c
            ${PS_FILESYSTEM_SOURCE_PATH}/flash/its_flash_nor.c
            ${PS_FILESYSTEM_SOURCE_PATH}/flash/its_flash_ram.c
            ${PS_FILESYSTEM_SOURCE_PATH}/flash_fs/its_flash_fs.c
            ${PS_FILESYSTEM_SOURCE_PATH}/flash_fs/its_flash_fs_dblock.c
            ${PS_FILESYSTEM_SOURCE_PATH}/flash_fs/its_flash_fs_mblock.c
    )
endif()

target_compile_definitions(tfm_app_rot_partition_ps
    PRIVATE
        $<$<BOOL:${TFM_PARTITION_INTERNAL_TRUSTED_STORAGE}>:TFM_PARTITION_INTERNAL_TRUSTED_STORAGE>
)
