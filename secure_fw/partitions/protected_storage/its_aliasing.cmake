#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

target_sources(tfm_app_rot_partition_ps
    PRIVATE
        tfm_ps_req_mngr.c
        tfm_protected_storage.c
        ps_object_system.c
        ps_object_table.c
        ps_utils.c
)

# In aliasing mode where PS is only a thin shim, encryption and rollback
# protection are handled entirely by the ITS partition. PS itself performs neither.
#
# Ensure TFM_PARTITION_INTERNAL_TRUSTED_STORAGE is enabled so the (aliased) ITS
# partition is built and can serve as the flash-filesystem backend.
#
# PS_ROLLBACK_PROTECTION needs to be set to 0
# PS_ENCRYPTION should not be defined
target_compile_definitions(tfm_app_rot_partition_ps
    PRIVATE
        TFM_PARTITION_INTERNAL_TRUSTED_STORAGE
        PS_ROLLBACK_PROTECTION=0
)
