#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

# IAR is currently not supported for RSE due to a lack of scatter files
tfm_invalid_config(${CMAKE_C_COMPILER_ID} STREQUAL IAR)

# CPU (Cortex-M55) is only supported in Armclang version 6.14 or newer
tfm_invalid_config(${CMAKE_C_COMPILER_ID} STREQUAL ARMClang AND ${CMAKE_C_COMPILER_VERSION} VERSION_LESS "6.14")

# Only GCC is supported for using ROM library from SRAM
tfm_invalid_config(RSE_SUPPORT_ROM_LIB_RELOCATION AND NOT ${CMAKE_C_COMPILER_ID} STREQUAL "GNU")

# RSE requires BL1
tfm_invalid_config(NOT BL1)

# RSE requires BL2 if RSE_XIP enabled
tfm_invalid_config(RSE_XIP AND NOT BL2)

# RSE requires one of either RBS or BL2
tfm_invalid_config(NOT BL2 AND NOT TFM_PARTITION_RSE_BOOTLOADER_SERVICE)

# RSE requires crypto accelerator
tfm_invalid_config(NOT CRYPTO_HW_ACCELERATOR)

# RSE uses MCUBOOT_BUILTIN_KEY to enable having full keys in OTP.
tfm_invalid_config(NOT MCUBOOT_HW_KEY AND NOT MCUBOOT_BUILTIN_KEY)
tfm_invalid_config(MCUBOOT_BUILTIN_KEY AND TFM_BL1_MAIN_EMBED_ROTPK_IN_IMAGE)
tfm_invalid_config(NOT MCUBOOT_BUILTIN_KEY AND NOT TFM_BL1_MAIN_EMBED_ROTPK_IN_IMAGE)

tfm_invalid_config(MEASURED_BOOT_HASH_ALG STREQUAL SHA384 AND NOT MCUBOOT_SIGNATURE_TYPE STREQUAL EC-P384)

# Provisioning features which require the provisioning comms to receive messages
tfm_invalid_config((RSE_DM_CHAINED_PROVISIONING OR TFM_PARTITION_RUNTIME_PROVISIONING
                    OR RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING
                    OR RSE_ENABLE_CHIP_OUTPUT_DATA)
                    AND NOT RSE_ENABLE_DCSU_PROVISIONING_COMMS)

# Provisioning features which require asymmetric signature verification
tfm_invalid_config((RSE_NON_ENDORSED_DM_PROVISIONING OR RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING
                    OR RSE_DM_CHAINED_PROVISIONING)
                    AND RSE_SYMMETRIC_PROVISIONING)

# In case of XIP the copy regions are read only and cannot be reused as stack
tfm_invalid_config(CONFIG_TFM_REUSE_COPY_AREA_FOR_SP_STACKS AND RSE_XIP)

# XIP is not supported with a new boot flow as the loader needs to copy BL1 main to RAM to run it,
# and VM area is not large enough to fit BL1 main with XIP enabled
tfm_invalid_config(RSE_XIP)

# Image binding requires RAM loading
tfm_invalid_config(MCUBOOT_IMAGE_BINDING AND NOT CONFIG_BOOT_RAM_LOAD)

# Caliptra needs boot measurements
tfm_invalid_config(RSE_HAS_CALIPTRA AND NOT TFM_MEASURED_BOOT_API)

########################## Attestation #########################################

get_property(TFM_ATTESTATION_SCHEME_LIST CACHE TFM_ATTESTATION_SCHEME PROPERTY STRINGS)
tfm_invalid_config(NOT TFM_ATTESTATION_SCHEME IN_LIST TFM_ATTESTATION_SCHEME_LIST)

########################## Tests ###############################################

# The SCMI comms tests use the same timer interrupt as the IRQ tests
tfm_invalid_config(TEST_S_SCMI_COMMS AND (TEST_NS_SLIH_IRQ OR TEST_NS_FLIH_IRQ))

# Test TP mode must be either TCI or PCI
tfm_invalid_config(DEFINED RSE_TESTS_TP_MODE AND NOT (RSE_TESTS_TP_MODE STREQUAL "TCI"
                                                    OR RSE_TESTS_TP_MODE STREQUAL "PCI"))

########################## RSE Image Verification ##############################

tfm_invalid_config(TFM_PARTITION_RSE_IMAGE_VERIFICATION AND NOT PSA_FRAMEWORK_HAS_MM_IOVEC)
tfm_invalid_config(TFM_PARTITION_RSE_IMAGE_VERIFICATION AND NOT TFM_PARTITION_MEASURED_BOOT)

########################## RSE Bootloader Service ##############################

tfm_invalid_config(TFM_PARTITION_RSE_BOOTLOADER_SERVICE AND NOT TFM_PARTITION_RSE_IMAGE_VERIFICATION)

############################## Firmware Update #################################

tfm_invalid_config(TFM_PARTITION_FIRMWARE_UPDATE AND NOT ${RSE_XIP} STREQUAL "OFF")

