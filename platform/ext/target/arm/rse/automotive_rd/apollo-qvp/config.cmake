#-------------------------------------------------------------------------------
# SPDX-License-Identifier: BSD-3-Clause
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#-------------------------------------------------------------------------------

# Note: Cached varaibles always take the first value set, while normal
# variables always take the last.

set(ATTEST_KEY_BITS                     256      CACHE STRING  "The size of the initial attestation key in bits")
set(CONFIG_TFM_BOOT_STORE_MEASUREMENTS  ON       CACHE BOOL    "Store measurement values from all the boot stages")
set(CONFIG_TFM_SPM_BACKEND              IPC      CACHE STRING  "The SPM backend")
set(MCUBOOT_IMAGE_NUMBER                5        CACHE STRING  "Number of images supported by MCUBoot")
if (TFM_PARTITION_FIRMWARE_UPDATE)
    set(PLATFORM_DEFAULT_BL1_MAIN_IMAGE_SELECT OFF CACHE BOOL "Use default BL1 main image selection implementation")
endif()
set(DEFAULT_MCUBOOT_SECURITY_COUNTERS   OFF      CACHE BOOL    "Whether to use the default security counter configuration defined by TF-M project")
set(PLATFORM_DEFAULT_BL2_ENC_KEY_SELECT OFF      CACHE BOOL    "Use default BL2 image encryption key selection implementation")
set(MCUBOOT_ENC_IMAGES                  ON       CACHE BOOL    "Enable image encryption")
set(MCUBOOT_ENCRYPT_KW                  ON       CACHE BOOL    "Enable Key Wrapping encryption")
set(MCUBOOT_ENCRYPT_AES                 ON       CACHE BOOL    "Enable AES encryption")
set(MCUBOOT_SIGNATURE_TYPE              "EC-P256" CACHE STRING "Algorithm to use for signature validation [RSA-2048, RSA-3072, EC-P256, EC-P384]")
set(MCUBOOT_ROTPK_HASH_ALG              SHA256   CACHE STRING  "Algorithm to use to hash mcuboot ROTPKs")
set(MULTI_RSE_TOPOLOGY_FILE             ${CMAKE_CURRENT_LIST_DIR}/sfcp/sfcp_topology.tgf CACHE STRING "Topology file for RSE to RSE BL1 communication")
set(PLATFORM_DEFAULT_MEASUREMENT_SLOTS  OFF      CACHE BOOL    "Use default Measured Boot slots")
set(PLATFORM_HAS_BOOT_DMA               OFF      CACHE BOOL    "Enable dma support for memory transactions for bootloader")
set(PLATFORM_HAS_PS_NV_OTP_COUNTERS     ON       CACHE BOOL    "Platform supports nvm counters for PS in OTP")
set(PLATFORM_HOST_HAS_SI_CL             ON       CACHE BOOL    "Enable Safety Island Cluster (SI CL) support")
set(PLATFORM_RSE_HAS_ATU_OWNERSHIP      ON       CACHE BOOL    "Enable RSE ATU ownership")
set(PLAT_MHU_VERSION                    3        CACHE STRING  "Supported MHU version by platform")
set(RSE_HAS_EXPANSION_PERIPHERALS       ON       CACHE BOOL    "Whether RSE has sub-platform specific peripherals in the expansion layer")
set(RSE_SUBPLATFORM_BOOT_MEASUREMENTS   ON       CACHE BOOL    "Use RSE subplatform boot measurement slot definition")
set(RSE_USE_HOST_FLASH                  OFF      CACHE BOOL    "Enable RSE using the host flash.")
set(RSE_USE_HOST_UART                   ON       CACHE BOOL    "Whether RSE should use the UART from the host system (opposed to dedicated UART private to RSE)")
set(RSE_USE_LOCAL_UART                  OFF      CACHE BOOL    "Whether RSE should use the local UART dedicated to RSE")
set(RSE_FPGA_CPU_HOST_COPY              OFF      CACHE BOOL    "Use CPU copies for SPM host buffers on RTL FPGA")
set(TFM_ATTESTATION_SCHEME              "DPE"    CACHE STRING  "Attestation scheme to use [OFF, PSA, CCA, DPE, AP_NS]")
set(DPE_USE_DEFAULT_CONTEXT             ON       CACHE BOOL    "Initialize the root context as the default context")
set(TFM_BL1_MEMORY_MAPPED_FLASH         OFF      CACHE BOOL    "Whether BL1 can directly access flash content")
set(TFM_EXTRAS_REPO_EXTRA_MANIFEST_LIST "partitions/dice_protection_environment/dpe_manifest_list.yaml" CACHE STRING "List of extra secure partition manifests")
set(TFM_EXTRAS_REPO_EXTRA_PARTITIONS    "dice_protection_environment;scmi"   CACHE STRING "List of extra secure partition directory name(s)")
set(TFM_LOAD_NS_IMAGE                   OFF      CACHE BOOL    "Whether to load an NS image")
set(TFM_MANIFEST_LIST                   "${CMAKE_CURRENT_LIST_DIR}/manifest/tfm_manifest_list.yaml" CACHE PATH "Platform specific Secure Partition manifests file")
set(TFM_PARTITION_INTERNAL_TRUSTED_STORAGE ON    CACHE BOOL    "Enable Internal Trusted Storage partition")
set(INTERNAL_FLASH_AVAILABLE            OFF      CACHE BOOL    "Trusted internal flash exists for ITS. OFF: ITS aliasing enabled. In this case, the ITS partition handles encryption and replay protection. ON: native ITS (aliasing disabled).")
set(TFM_PARTITION_PROTECTED_STORAGE     ON       CACHE BOOL    "Enable Protected Storage partition")
set(SFCP_ATU_REGION_SIZE                0x20000  CACHE STRING  "The size of the carveout region")
set(TFM_PARTITION_SCMI_COMMS            ON       CACHE BOOL    "Enable SCMI Comms partition")
set(SFCP_NUMBER_NODES                   3        CACHE STRING  "Amount of nodes in the SFCP system, by default equal to number of RSEs")
set(RSE_COMMS_ATU_REGION_SIZE           0x20000  CACHE STRING  "The size of the carveout region")
set(RSE_COMMS_NUMBER_NODES              3        CACHE STRING  "Amount of nodes in the RSE comms system, by default equal to number of RSEs")
set(RSE_MBIST_SOURCE                    ""       CACHE FILEPATH "Optional path to SI MBIST implementation source")
set(RSE_MBIST_LIB                       ""       CACHE FILEPATH "Optional path to a licensed SI MBIST static library")
set(RSE_MBIST_CONFIG_INCLUDE_PATH       ""       CACHE PATH     "Optional path to platform-tuned MBIST config headers")
set(RSE_MBIST_API_INCLUDE_PATH          ""       CACHE PATH     "Optional path to MBIST API headers")
set(PLATFORM_HAS_FIRMWARE_UPDATE_SUPPORT ON      CACHE BOOL    "Whether the platform has firmware update support")
set(TFM_PARTITION_FIRMWARE_UPDATE       ON       CACHE BOOL    "Enable firmware update partition")
set(TFM_FWU_BOOTLOADER_LIB              "${CMAKE_SOURCE_DIR}/platform/ext/target/arm/rse/automotive_rd/apollo-qvp/fwu" CACHE STRING "Bootloader configure file for Firmware Update partition")
set(FWU_DEVICE_CONFIG_FILE              "${CMAKE_BINARY_DIR}/generated/interface/include/psa/fwu_config.h" CACHE STRING "The device configuration file for Firmware Update partition")
set(NR_OF_FW_BANKS                      2        CACHE STRING  "Number of firmware banks")
set(NR_OF_IMAGES_IN_FW_BANK             5        CACHE STRING  "Number of images per firmware bank")
set(FWU_SUPPORT_TRIAL_STATE             ON       CACHE BOOL    "Device support TRIAL component state.")
set(TFM_CONFIG_FWU_MAX_WRITE_SIZE       4096     CACHE STRING  "The maximum permitted size for block in psa_fwu_write, in bytes.")
set(FWU_DEVICE_IMPL_INFO_DEF_FILE       "${CMAKE_CURRENT_LIST_DIR}/fwu/tfm_fwu_impl_info.h"    CACHE STRING    "The platform specific header file defining psa_fwu_impl_info_t structure")

if (TFM_PLATFORM_VARIANT STREQUAL "fvp")
    set(PLATFORM_HAS_STRATA_FLASH        ON       CACHE BOOL    "Whether the platform has a Strata flash or a simple memory model flash")
else()
    set(PLATFORM_HAS_STRATA_FLASH        OFF      CACHE BOOL    "Whether the platform has a Strata flash or a simple memory model flash")
endif()

# Once all cache options are set, set common options as fallback
include(${CMAKE_CURRENT_LIST_DIR}/../../common/config.cmake)

# common/config.cmake appends the generic tf-m-extras SCMI manifest unconditionally.
# Apollo QVP uses the platform SCMI manifest from TFM_MANIFEST_LIST instead.
list(REMOVE_ITEM TFM_EXTRAS_REPO_EXTRA_MANIFEST_LIST
    "partitions/scmi/scmi_comms_manifest_list.yaml")
