#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

######################### Subplatform ##########################################

set(RSE_XIP                             OFF        CACHE BOOL     "Whether to run runtime firmware XIP via the SIC")

set(RSE_USE_HOST_UART                   ON         CACHE BOOL     "Whether RSE should setup to use the UART from the host system")
set(RSE_USE_LOCAL_UART                  OFF        CACHE BOOL     "Whether RSE should setup to use the UART local to the RSE subsystem")
set(RSE_HAS_EXPANSION_PERIPHERALS       OFF        CACHE BOOL     "Whether RSE has sub-platform specific peripherals in the expansion layer")

set(RSE_ENABLE_DCSU_PROVISIONING_COMMS  OFF        CACHE BOOL     "Whether the RSE uses the DCSU provisioning comms")
set(RSE_SOC_FAMILY_ID_FROM_REGISTER     OFF        CACHE BOOL     "Whether the SoC family ID is stored in a register instead of OTP")
set(RSE_IEEE_ECID_FROM_REGISTER         OFF        CACHE BOOL     "Whether the IEEE ECID is stored in a register instead of OTP")

set(RSE_SUBPLATFORM_PLL_CONFIG_HOOK     OFF        CACHE BOOL "Provide a subplatform-specific SYSPLL configuration hook used by rse_clock_config()")

# By default, rse_clock_config() re-runs the subplatform SYSPLL setup after a
# normal cold reset, even when the retained clock state says a previous attempt
# reached the SYSPLL-ready state. Provisioning-resume resets are handled
# separately because the ILCU registers are retained during secure
# provisioning. Enable this only for subplatforms where the SYSPLL
# configuration and lock state are guaranteed to survive cold reset, and where
# reselecting the ILCU divided SYSPLL path is sufficient.
set(RSE_SUBPLATFORM_SKIP_PLL_RELOCK_ON_COLD_RESET
                                            OFF        CACHE BOOL "Skip subplatform SYSPLL relocking after cold reset if the last attempt completed")

# Clock divider selection for the RSE clock path:
# 0: 1/1    (No division)
# 1: 1/2
# 2: 1/3
# 3: 1/4
set(RSE_CLOCK_DIVIDER_SELECT            0          CACHE STRING "RSE clock divider select field (0=1/1,1=1/2,2=1/3,3=1/4)")

# Clock divider for the Crypto block clock path:
# 0: 1/1    (No division)
# 1: 1/2
# 2: 1/3
# 3: 1/4
set(CC3XX_CLOCK_DIVIDER_SELECT          0          CACHE STRING "CC3XX clock divider select field (0=1/1,1=1/2,2=1/3,3=1/4)")

# Clock divider for the Caliptra clock path:
# 0: 1/1    (No division)
# 1: 1/2
# 2: 1/3
# 3: 1/4
set(CALIPTRA_CLOCK_DIVIDER_SELECT       0          CACHE STRING "Caliptra clock divider select field (0=1/1,1=1/2,2=1/3,3=1/4)")

set(RSE_USE_DEFAULT_RUNTIME_ATU_CONFIG      ON     CACHE BOOL "Use default runtime ATU config")

set(RSE_SUBPLATFORM_PAL_PERSISTENT_DATA     OFF            CACHE BOOL      "Include subplatform-specific segment in the persistent data block")
set(RSE_SUBPLATFORM_PAL_DEFAULT_NV_COUNTERS ON             CACHE BOOL      "Use default subplatform PAL nv counters mapping")
set(RSE_SUBPLATFORM_PAL_DEFAULT_ROTPK       ON             CACHE BOOL      "Use default subplatform PAL rotpk mapping")
set(RSE_SUBPLATFORM_PAL_CONFIG_DIR "${CMAKE_CURRENT_LIST_DIR}/subplatform_pal_default_config/default_rse_100" CACHE PATH "path where subplatform PAL config headers can be found")

set(RSE_BIT_PROGRAMMABLE_OTP            ON         CACHE BOOL "Whether RSE OTP words can be programmed bit by bit, or whole words must be programmed at once")

set(PLAT_MHU_VERSION                    2          CACHE STRING  "Supported MHU version by platform")

set(RSE_AMOUNT                          1          CACHE STRING  "Amount of RSEes in the system")
set(SFCP_NUMBER_NODES                   ${RSE_AMOUNT}      CACHE STRING "Amount of nodes in the SFCP system, by default equal to number of RSEs")

set(RSE_TP_MODE                         TCI        CACHE STRING "Whether system is in Test or Production mode")

set(TFM_NS_NV_COUNTER_AMOUNT            3          CACHE STRING   "How many NS NV counters are enabled")
set(TFM_ISOLATION_LEVEL                 2          CACHE STRING   "Isolation level")

set(TFM_DEBUG_OPTIMISATION              ON         CACHE BOOL      "Add basic -Og optimisation when CMAKE_BUILD_TYPE is Debug. Note that non Debug builds specify their own optimisation")

set(RSE_SUBPLATFORM_PAL_DEFAULT_IOCTL   OFF        CACHE BOOL      "Enable subplatform specific IOCTL service implementation")
if (RSE_AMOUNT STREQUAL "1")
    set(RSE_PROVISION_RSE_ID                OFF        CACHE BOOL      "Enable subplatform specific RSE ID")
else()
    set(RSE_PROVISION_RSE_ID                ON         CACHE BOOL      "Enable subplatform specific RSE ID")
endif()

set(RSE_SUBPLATFORM_BOOT_HAL_HOOKS              OFF        CACHE BOOL      "Call subplatform-specific Boot HAL hooks from the common RSE platform Boot HAL hooks")
set(RSE_SUBPLATFORM_FLASH_READY_HOOK            OFF        CACHE BOOL      "Provide a subplatform-specific BL1 flash-ready hook implementation")
set(RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS  OFF        CACHE BOOL      "Provide a subplatform-specific BL1 hook to override the debug state")

set(RSE_SUBPLATFORM_OVERRIDE_SAM_EVENT_RESPONSES        OFF        CACHE BOOL      "Provide a subplatform-specific table to override SAM event responses")

set(LCM_VERSION                         0          CACHE STRING    "The version of the LCM driver to use [0 (RSE100/RSE1.5), 1 (RSE1.6)]")
set(RSE_ILCU_VERSION                    0          CACHE STRING    "The ILCU register layout version [0 (RSE100/RSE1.5), 1 (RSE1.6)]")

set(PLATFORM_DEFAULT_BL2_ENC_KEY_SELECT ON         CACHE BOOL      "Use default BL2 image encryption key selection implementation")

set(RSE_HAS_LSIO_ATU                    OFF        CACHE BOOL       "Whether the RSE LSIO subsystem is behind an ATU that needs to be configured")

set(RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION    OFF        CACHE BOOL       "Whether debug requests to open high-value DCU ports must be authenticated")
set(RSE_HIGH_VALUE_DCU_MASK
    "0x00000000;0x00000000;0x00000000;0x00005545"
    CACHE STRING
    "Raw OTP words for DCU ports that require high-value debug authentication")
set(RSE_OTP_AREA_AUTHENTICATION            OFF        CACHE BOOL       "Whether selected OTP area zero-count words include CMAC authentication tags")

################# Partitions ###################################################

set(TFM_PARTITION_CRYPTO                ON         CACHE BOOL     "Enable Crypto partition")
set(TFM_PARTITION_PROTECTED_STORAGE     OFF        CACHE BOOL     "Enable Protected Storage partition")
set(TFM_PARTITION_INTERNAL_TRUSTED_STORAGE OFF     CACHE BOOL     "Enable Internal Trusted Storage partition")
set(PS_CRYPTO_KEY_DERIVATION_ALG        PSA_ALG_SP800_108_COUNTER_CMAC CACHE STRING   "PSA key-derivation algorithm for Protected Storage")
set(TFM_PARTITION_PLATFORM              ON         CACHE BOOL     "Enable Platform partition")
set(TFM_PARTITION_SCMI_COMMS            OFF        CACHE BOOL     "Enable SCMI Comms partition")

################# ATTESTATION ##################################################

set(TFM_ATTESTATION_SCHEME              "PSA"      CACHE STRING "Attestation scheme to use [OFF, PSA, CCA, DPE, AP_NS]")

set(MEASURED_BOOT_HASH_ALG              SHA256     CACHE STRING "Hash algorithm used by Measured boot services")

set(RSE_BATCH_NUMBER                    0          CACHE STRING "RSE hardware revision index")
set(RSE_DM_NUMBER                       0          CACHE STRING "RSE DM index")

if (TFM_ATTESTATION_SCHEME      STREQUAL "PSA")
    set(TFM_PARTITION_INITIAL_ATTESTATION   ON      CACHE BOOL  "Enable Initial Attestation partition")
    set(TFM_PARTITION_DELEGATED_ATTESTATION OFF     CACHE BOOL  "Enable Delegated Attestation partition")
    set(TFM_PARTITION_DPE                   OFF     CACHE BOOL  "Enable DICE Protection Environment partition")
    set(TFM_PARTITION_MEASURED_BOOT         OFF     CACHE BOOL  "Enable Measured Boot partition")
elseif (TFM_ATTESTATION_SCHEME  STREQUAL "CCA")
    set(TFM_PARTITION_INITIAL_ATTESTATION   ON      CACHE BOOL  "Enable Initial Attestation partition")
    set(TFM_PARTITION_DELEGATED_ATTESTATION ON      CACHE BOOL  "Enable Delegated Attestation partition")
    set(TFM_PARTITION_DPE                   OFF     CACHE BOOL  "Enable DICE Protection Environment partition")
    set(TFM_PARTITION_MEASURED_BOOT         ON      CACHE BOOL  "Enable Measured Boot partition")
elseif (TFM_ATTESTATION_SCHEME  STREQUAL "DPE")
    set(TFM_PARTITION_INITIAL_ATTESTATION   OFF     CACHE BOOL  "Enable Initial Attestation partition")
    set(TFM_PARTITION_DELEGATED_ATTESTATION OFF     CACHE BOOL  "Enable Delegated Attestation partition")
    set(TFM_PARTITION_DPE                   ON      CACHE BOOL  "Enable DICE Protection Environment partition")
    set(DPE_USE_DEFAULT_CONTEXT             OFF     CACHE BOOL  "Initialize the root context as the default context")
    set(TFM_PARTITION_MEASURED_BOOT         OFF     CACHE BOOL  "Enable Measured Boot partition")
    if (NOT DPE_USE_DEFAULT_CONTEXT)
        set(RSE_USE_SDS_LIB                 ON)
    endif()
    # Temporarily only 256-bit IAK is allowed when DPE is enabled
    set(ATTEST_KEY_BITS                     256     CACHE STRING    "The size of the initial attestation key in bits" FORCE)
elseif (TFM_ATTESTATION_SCHEME  STREQUAL "AP_NS")
    set(TFM_PARTITION_INITIAL_ATTESTATION   ON      CACHE BOOL  "Enable Initial Attestation partition")
    set(TFM_PARTITION_DELEGATED_ATTESTATION OFF     CACHE BOOL  "Enable Delegated Attestation partition")
    set(TFM_PARTITION_DPE                   OFF     CACHE BOOL  "Enable DICE Protection Environment partition")
    set(TFM_PARTITION_MEASURED_BOOT         ON      CACHE BOOL  "Enable Measured Boot partition")
else()
    # Disable attestation
    set(TFM_PARTITION_INITIAL_ATTESTATION   OFF     CACHE BOOL  "Enable Initial Attestation partition")
    set(TFM_PARTITION_DELEGATED_ATTESTATION OFF     CACHE BOOL  "Enable Delegated Attestation partition")
    set(TFM_PARTITION_DPE                   OFF     CACHE BOOL  "Enable DICE Protection Environment partition")
    set(TFM_PARTITION_MEASURED_BOOT         OFF     CACHE BOOL  "Enable Measured Boot partition")
    set(CONFIG_TFM_BOOT_STORE_MEASUREMENTS  OFF     CACHE BOOL  "Store measurement values from all the boot stages. Used for initial attestation token.")
    set(CONFIG_TFM_BOOT_STORE_ENCODED_MEASUREMENTS  OFF CACHE BOOL  "Enable storing of encoded measurements in boot.")
endif()

if (TFM_PARTITION_MEASURED_BOOT OR TFM_PARTITION_DPE)
    set(CONFIG_TFM_BOOT_STORE_ENCODED_MEASUREMENTS  OFF CACHE BOOL  "Enable storing of encoded measurements in boot.")
    set(MCUBOOT_DATA_SHARING                        ON)
endif()

set(ATTEST_KEY_BITS                     384        CACHE STRING   "The size of the initial attestation key in bits")
set(PSA_INITIAL_ATTEST_MAX_TOKEN_SIZE   0x1050     CACHE STRING   "The maximum possible size of a token")

################# Decryption ###################################################
set(TFM_RUNTIME_DECRYPTION              ON         CACHE BOOL     "Enable runtime decryption")

######################### BL1 ##################################################

set(RSE_OTP_HAS_BL1_MAIN_HASH       ON         CACHE BOOL   "OTP layout has BL1 main hash area")
set(RSE_XIP                         OFF        CACHE BOOL   "Whether to run runtime firmware XIP via the SIC")
set(RSE_SUPPORT_ROM_LIB_RELOCATION  OFF        CACHE BOOL   "Whether shared ROM code supports being copied to SRAM and then executed")

set(RSE_USE_OTP_EMULATION_IN_SRAM       OFF        CACHE BOOL "Whether to use the OTP emulation in the SRAM instead of the OTP itself")
set(TFM_BL1_MEMORY_MAPPED_FLASH         ON         CACHE BOOL "Whether BL1 can directly access flash content")
set(TFM_BL1_FIH_ENABLE                  OFF        CACHE BOOL "Whether BL1 enables FIH config items from bl1_fih_config.h")

set(TFM_BL1_MAIN_MEASUREMENT_HASH_ALG ${MEASURED_BOOT_HASH_ALG} CACHE STRING "Algorithm to use for measurement")
set(TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES     ON         CACHE STRING    "Whether to allow individual key signing policies for the BL1 main image")

set(RSE_DMA_ICS_CONFIG_PATH             ${CMAKE_CURRENT_LIST_DIR}/bl1/scripts/dma_config.yaml CACHE FILEPATH "Path to DMA ICS config")
set(RSE_ENABLE_ROM_SELF_TESTS           ON         CACHE BOOL "Whether the ROM will run the self tests early during boot")
set(RSE_ENABLE_ECDSA_SELF_TEST          ON         CACHE BOOL "Whether the ECDSA self test is enabled when RSE_ENABLE_ROM_SELF_TESTS is set")
set(RSE_ENABLE_MLDSA_SELF_TEST          ON         CACHE BOOL "Whether the MLDSA self test is enabled when RSE_ENABLE_ROM_SELF_TESTS is set")
set(RSE_ENABLE_KDF_CMAC_SELF_TEST       ON         CACHE BOOL "Whether the AES-CMAC KDF self test is enabled when RSE_ENABLE_ROM_SELF_TESTS is set")
set(RSE_ENABLE_CHIP_OUTPUT_DATA         OFF        CACHE BOOL "Whether the Chip Output Data (COD) is produced during CM provisioning")
set(RSE_HAS_SE_DEV_SOFT_LCS             OFF        CACHE BOOL "Whether RSE has support for software defined SE-DEV LCS")
set(RSE_SKU_ENABLED                     OFF        CACHE BOOL "Enable stock keeping unit based feature control")
set(RSE_HAS_CALIPTRA                    OFF        CACHE BOOL "Whether RSE has Caliptra integrated or not")
######################### BL2 ##################################################

set(MCUBOOT_IMAGE_NUMBER              4          CACHE STRING   "Number of images supported by MCUBoot")
set(MCUBOOT_USE_PSA_CRYPTO            ON               CACHE BOOL      "Enable the cryptographic abstraction layer to use PSA Crypto APIs")
set(MCUBOOT_SIGNATURE_TYPE            "EC-P384"        CACHE STRING    "Algorithm to use for signature validation [RSA-2048, RSA-3072, EC-P256, EC-P384]")
set(MCUBOOT_ENC_IMAGES                OFF              CACHE BOOL      "Enable image encryption")
set(MCUBOOT_ENCRYPT_KW                OFF              CACHE BOOL      "Enable Key Wrapping encryption")
set(MCUBOOT_ENCRYPT_AES               ON              CACHE BOOL      "Enable AES encryption")

set(MCUBOOT_HW_KEY                    ON               CACHE BOOL      "Whether to embed the entire public key in the image metadata instead of the hash only")
set(MCUBOOT_BUILTIN_KEY               OFF              CACHE BOOL      "Use builtin key(s) for validation, no public key data is embedded into the image metadata")
set(CONFIG_BOOT_RAM_LOAD              ON               CACHE BOOL      "Whether to enable RAM load support")

set(RSE_USE_HOST_FLASH                  ON         CACHE BOOL     "Enable RSE using the host flash.")
set(TFM_LOAD_NS_IMAGE                   ON         CACHE BOOL     "Whether to load an RSE NSPE image")
set(RSE_BL2_ENABLE_IMAGE_STAGING        OFF        CACHE BOOL     "Whether to enable staging of the images to be loaded by BL2")
set(MCUBOOT_IMAGE_MULTI_SIG_SUPPORT     OFF        CACHE BOOL     "Whether to enable multi-signature support in MCUBoot")
set(MCUBOOT_IMAGE_BINDING               OFF        CACHE BOOL     "Whether to enable image binding support in MCUBoot")
set(PLATFORM_DEFAULT_IMAGE_ENCRYPTION        OFF         CACHE BOOL "Whether to use platform-specific code encryption keys")

set(RSE_BL1_LOAD_IMAGE_USE_INSECURE_KEY ON          CACHE BOOL      "Use the insecure zero-key to encrypt the BL2 image")
set(RSE_BL1_LOAD_IMAGE_INSECURE         OFF         CACHE BOOL      "Enable the insecure zero-key image flag for BL2")

set(RSE_INSECURE_IMAGE_ENCRYPTION_KEY_PATH "${CMAKE_CURRENT_LIST_DIR}/development_keys/zero_image_enc_key.bin" CACHE FILEPATH "Key to encrypt insecure CM and DM images with")

if (RSE_BL1_LOAD_IMAGE_INSECURE OR RSE_BL1_LOAD_IMAGE_USE_INSECURE_KEY)
    set(RSE_CM_IMAGE_ENCRYPTION_KEY_PATH "${RSE_INSECURE_IMAGE_ENCRYPTION_KEY_PATH}" CACHE FILEPATH "Key to encrypt CM images with")
    set(RSE_DM_IMAGE_ENCRYPTION_KEY_PATH "${RSE_INSECURE_IMAGE_ENCRYPTION_KEY_PATH}" CACHE FILEPATH "Key to encrypt DM images with")
else()
    set(RSE_CM_IMAGE_ENCRYPTION_KEY_PATH "${CMAKE_CURRENT_LIST_DIR}/development_keys/cm_image_enc_key.bin" CACHE FILEPATH "Key to encrypt CM images with")
    set(RSE_DM_IMAGE_ENCRYPTION_KEY_PATH "${CMAKE_CURRENT_LIST_DIR}/development_keys/dm_image_enc_key.bin" CACHE FILEPATH "Key to encrypt DM images with")
endif()

set(TFM_BL2_ENCRYPTION_KEY_PATH ${RSE_CM_IMAGE_ENCRYPTION_KEY_PATH} CACHE FILEPATH "" FORCE)
set(MCUBOOT_KEY_ENC ${CMAKE_BINARY_DIR}/bin/keys/rse_cm_image_encryption_key_mcuboot.b64 CACHE FILEPATH "" FORCE)
set(MCUBOOT_KEY_ENC_NS ${CMAKE_BINARY_DIR}/bin/keys/rse_dm_image_encryption_key_mcuboot.b64 CACHE FILEPATH "" FORCE)

######################### Provisioning #########################################

if (RSE_TP_MODE STREQUAL TCI)
    if (LCM_VERSION EQUAL 1)
        # RSE1.6 uses a non-zero dummy TCI key which is accessible in the same way as the
        # PCI key
        set(RSE_RTL_KEY_PATH ${CMAKE_CURRENT_LIST_DIR}/provisioning/keys/krtl/tci_krtl_lcmv1.bin CACHE FILEPATH "Path to binary RTL key for encrypting provisioning bundles")
    else ()
        # For pre-RSE1.6 LCM, TCI key is not accessible and zero key is used instead
        set(RSE_RTL_KEY_PATH ${CMAKE_CURRENT_LIST_DIR}/provisioning/keys/krtl/tci_krtl_lcmv0.bin CACHE FILEPATH "Path to binary RTL key for encrypting provisioning bundles")
    endif()
endif()

set(RSE_PROVISIONING_CM_ENCRYPT_CODE_DATA      OFF        CACHE BOOL "Whether CM Provisioning blobs build should have encrypted code and data")
set(RSE_PROVISIONING_DM_ENCRYPT_CODE_DATA      OFF        CACHE BOOL "Whether DM Provisioning blobs build should have encrypted code and data")

set(RSE_PROVISIONING_CM_DEBUG_CLOSED           OFF        CACHE BOOL "Whether debug is open by default in CM LCS")
set(RSE_PROVISIONING_REQUIRE_AUTHENTICATION_FOR_TCI OFF   CACHE BOOL "Whether TCI mode requires authentication to set")

set(RSE_NON_ENDORSED_DM_PROVISIONING           OFF        CACHE BOOL "Whether to allow non endorsed DM provisioning")
set(RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING   OFF        CACHE BOOL "Whether to allow endorsement certificate provisioning")
set(RSE_DM_CHAINED_PROVISIONING                OFF        CACHE BOOL "Whether to use DM bundle chained provisioning flow")
set(RSE_BOOT_IN_DM_LCS                         OFF        CACHE BOOL "Whether to boot as far as possible in DM state")
set(RSE_ROTPK_REVOCATION                       OFF        CACHE BOOL "Whether to allow ROTPK revocation")

set(TFM_PARTITION_RUNTIME_PROVISIONING         OFF        CACHE BOOL "Whether to enable runtime secure provisioning partition")

set(RSE_CM_BLOB_VERSION                        0          CACHE STRING "Version of CM blob")
set(RSE_DM_BLOB_VERSION                        0          CACHE STRING "Version of DM blob")
set(RSE_TP_MODE_BLOB_VERSION                   0          CACHE STRING "Version of TP mode blob")

set(RSE_OTP_CM_POLICIES_FEATURE_CONTROL_BITS   0          CACHE STRING "Feature control bitfield of cm_policies")

# Specific BL1 provisioning tests configuration
if (TEST_BL1_MAIN)
    # This is distinct from RSE_TP_MODE in that RSE_TP_MODE sets the default TP mode for the ROM binary. This leaves the ROM binary the same
    # and only modifies the TP mode that the RSE enters before running the tests
    set(RSE_TESTS_TP_MODE                          TCI    CACHE STRING "Whether to use Test or Production mode when running RSE tests")
    set(RSE_PROVISIONING_ENABLE_AES_SIGNATURES     ON     CACHE BOOL "Allow AES signatures")
    if(RSE_MLDSA_PROVISIONING)
        set(RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES   ON    CACHE BOOL "Allow MLDSA signatures")
    else()
        set(RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES   ON     CACHE BOOL "Allow ECDSA signatures")
    endif()
    set(RSE_PROVISIONING_CURVE                     P384   CACHE STRING "Curve used to validate blobs")
    set(RSE_PROVISIONING_HASH_ALG                  SHA384 CACHE STRING "Hash algorithm used to validate blobs")
    set(RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_HASH_ALG ${RSE_PROVISIONING_HASH_ALG} CACHE STRING "Algorithm to use for DM provisioning ROTPK comparison")
endif()

set(RSE_SYMMETRIC_PROVISIONING                     OFF    CACHE BOOL "Whether provisioning should be symmetric or asymmetric")
set(RSE_MLDSA_PROVISIONING                         OFF    CACHE BOOL "Use MLDSA in Blob verification")


if (RSE_SYMMETRIC_PROVISIONING)
    # Sign and encrypt using AES
    set(RSE_PROVISIONING_SIGN_ALG                   AES_CCM    CACHE STRING "Algorithm used to validate blobs")
    set(RSE_PROVISIONING_ENABLE_AES_SIGNATURES      ON      CACHE BOOL "Allow AES signatures")
    set(RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES    OFF    CACHE BOOL "Allow ECDSA signatures")
    set(RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES    OFF    CACHE BOOL "Allow MLDSA signatures")
    set(RSE_PROVISIONING_CM_SIGNATURE_CONFIG        KRTL_DERIVATIVE     CACHE STRING "Signature configuration to use to validate CM blob signature [KRTL_DERIVATE, ROTPK_IN_ROM]")
    set(RSE_PROVISIONING_DM_SIGNATURE_CONFIG        KRTL_DERIVATIVE     CACHE STRING "Signature configuration to use to validate DM blob signature [KRTL_DERIVATE, ROTPK_IN_ROM, ROTPK_NOT_IN_ROM]")
else()
    if(RSE_MLDSA_PROVISIONING)
        set(RSE_PROVISIONING_SIGN_ALG                   MLDSA      CACHE STRING "Algorithm used to validate blobs")
        set(RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES    ON    CACHE BOOL "Allow MLDSA signatures")
        set(RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES    OFF    CACHE BOOL "Allow ECDSA signatures")
        set(RSE_CM_PROVISIONING_SIGNING_KEY         "${CMAKE_SOURCE_DIR}/bl1/bl1_main/bl1_dummy_mldsa_rotpk.pub" CACHE FILEPATH "Path to provisioning root key")
        set(RSE_PROVISIONING_HASH_ALG                   SHA256    CACHE STRING "Hash algorithm used to validate blobs [SHA256, SHA384]")
    else()
        set(RSE_PROVISIONING_SIGN_ALG                   ECDSA      CACHE STRING "Algorithm used to validate blobs")
        set(RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES    ON    CACHE BOOL "Allow ECDSA signatures")
        set(RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES    OFF    CACHE BOOL "Allow MLDSA signatures")
        set(RSE_PROVISIONING_CURVE                      P256       CACHE STRING "Curve used to validate blobs [P256, P384]")
        # Use same number of bits for SHA and curve
        string(REGEX MATCH "P([0-9]+)" _match "${RSE_PROVISIONING_CURVE}")
        set(RSE_PROVISIONING_HASH_ALG                   SHA${CMAKE_MATCH_1}     CACHE STRING "Hash algorithm used to validate blobs [SHA256, SHA384]")

        # Specify the key to use for signing
        if (RSE_TP_MODE STREQUAL TCI)
            set(RSE_CM_PROVISIONING_SIGNING_KEY         "${CMAKE_SOURCE_DIR}/bl2/ext/mcuboot/root-EC-${RSE_PROVISIONING_CURVE}.pem" CACHE FILEPATH "Path to provisioning root key")
        endif()
    endif()
    set(RSE_PROVISIONING_ENABLE_AES_SIGNATURES      OFF      CACHE BOOL "Allow AES signatures")
    set(RSE_PROVISIONING_ENCRYPTION_ALG             AES_CTR    CACHE STRING "Algorithm used to encrypt blobs")
    set(RSE_PROVISIONING_CM_SIGNATURE_CONFIG        ROTPK_IN_ROM     CACHE STRING "Signature configuration to use to validate CM blob signature [KRTL_DERIVATE, ROTPK_IN_ROM]")
    set(RSE_PROVISIONING_DM_SIGNATURE_CONFIG        ROTPK_IN_ROM     CACHE STRING "Signature configuration to use to validate DM blob signature [KRTL_DERIVATE, ROTPK_IN_ROM, ROTPK_NOT_IN_ROM]")
    if (${RSE_PROVISIONING_DM_SIGNATURE_CONFIG} STREQUAL ROTPK_NOT_IN_ROM
        OR RSE_NON_ENDORSED_DM_PROVISIONING OR RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING)
        # For asymmetric provisioning with ROTPK_NOT_IN_ROM, specify the index of the CM ROTPK to use.
        # This will be used to write the RSE_CM_PROVISIONING_SIGNING_KEY to the CM ROTPK in the OTP
        set(RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_IDX           2       CACHE STRING "In the case of using the CM_ROTPK, the index of the key to use")
        # Use same ROTPK hash algorithm as provisioning hash algorithm by default
        set(RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_HASH_ALG      ${RSE_PROVISIONING_HASH_ALG}    CACHE STRING "Algorithm to use for DM provisioning ROTPK comparison")
    endif()
endif()

set(RSE_PROVISION_TRNG_CONFIG               ON  CACHE BOOL   "Whether the TRNG configuration is provisioned in OTP")
# Default config values do not matter on FVP, keep 0 and 32 minimum subsampling
set(RSE_TRNG_DEFAULT 0 32 32 32 32)
set(RSE_TRNG_CONFIG "${RSE_TRNG_DEFAULT}"       CACHE STRING "[0]: ROSC in use [1-4]: Subsample count for each ROSC, Maximum 4 ROSCs")

set(RSE_PROVISION_SP800_90B_ENTROPY_PARAMS  OFF CACHE BOOL   "Whether the SP800-90B entropy test thresholds are provisioned in OTP")
# Default config values do not matter on FVP, assume H = 0.5 bits/sample for consistency
set(RSE_ENTROPY_DEFAULT 821 81)
set(RSE_ENTROPY_PARAMS "${RSE_ENTROPY_DEFAULT}" CACHE STRING "[0]: high_threshold, [1]: repetition_count")

################# Generic TFM platform (Do not change) #########################

if (RSE_XIP)
    set(PLATFORM_DEFAULT_IMAGE_SIGNING      OFF        CACHE BOOL     "Use default image signing implementation")

    set(MCUBOOT_S_IMAGE_FLASH_AREA_NUM      10         CACHE STRING   "ID of the flash area containing the primary Secure image")
    set(MCUBOOT_NS_IMAGE_FLASH_AREA_NUM     11         CACHE STRING   "ID of the flash area containing the primary Non-Secure image")
endif()

set(PLATFORM_DEFAULT_OTP                OFF        CACHE BOOL     "Use trusted on-chip flash to implement OTP memory")
set(PLATFORM_DEFAULT_MEASUREMENT_SLOTS  OFF        CACHE BOOL     "Use default Measured Boot slots")
set(RSE_SUBPLATFORM_BOOT_MEASUREMENTS   OFF        CACHE BOOL     "Use RSE subplatform boot measurement slot definition")
set(PLATFORM_DEFAULT_CRYPTO_KEYS        OFF        CACHE BOOL     "Use default crypto keys implementation.")
set(CRYPTO_TFM_OPAQUE_KEYS_DRIVER       ON         CACHE BOOL     "Whether to allow crypto service to use opaque keys. This allows accessing hardware-managed keys, which cannot be read by software")
set(PLATFORM_DEFAULT_ROTPK              OFF        CACHE BOOL     "Use default root of trust public key.")
set(PLATFORM_DEFAULT_SHARED_MEASUREMENT_DATA OFF   CACHE BOOL     "Use default shared measurement data location")
set(TFM_BL1_DEFAULT_OTP                 OFF        CACHE BOOL     "Whether BL1_main will use default OTP memory")
set(PLATFORM_DEFAULT_NV_SEED            OFF        CACHE BOOL     "Use default NV seed implementation.")
set(PLATFORM_DEFAULT_NV_COUNTERS        OFF        CACHE BOOL     "Use default nv counter implementation.")
set(PLATFORM_DEFAULT_ATTEST_HAL         OFF        CACHE BOOL     "Use default attest hal implementation.")
set(PLATFORM_DEFAULT_SYSTEM_RESET_HALT  OFF        CACHE BOOL     "Use default system reset/halt implementation")
set(PLATFORM_HAS_BOOT_DMA               ON         CACHE BOOL     "Enable dma support for memory transactions for bootloader")
set(PLATFORM_BOOT_DMA_MIN_SIZE_REQ      0x40       CACHE STRING   "Minimum transaction size (in bytes) required to enable dma support for bootloader")
set(PLATFORM_SVC_HANDLERS               ON         CACHE BOOL     "Platform supports custom SVC handlers")
set(PLATFORM_ERROR_CODES                ON         CACHE BOOL     "Whether to use platform-specific error codes.")

set(BL1                                 ON         CACHE BOOL     "Whether to build BL1")
set(PLATFORM_DEFAULT_BL1                ON         CACHE STRING   "Whether to use default BL1 or platform-specific one")

if ("${TFM_BL1_LOG_LEVEL}" STREQUAL "LOG_LEVEL_NONE")
    # LOG_LEVEL_NONE removes ROM BL1 UART logging and its UART implementation.
    set(RSE_ROM_BL1_LOGGING OFF)
else()
    set(RSE_ROM_BL1_LOGGING ON)
endif()

set(BL2                                 ON         CACHE BOOL     "Whether to build BL2")
set(MCUBOOT_UPGRADE_STRATEGY            "RAM_LOAD" CACHE STRING   "Upgrade strategy when multiple boot images are loaded [OVERWRITE_ONLY, SWAP, DIRECT_XIP, RAM_LOAD]")
set(DEFAULT_MCUBOOT_FLASH_MAP           OFF        CACHE BOOL     "Whether to use the default flash map defined by TF-M project")
set(MCUBOOT_S_IMAGE_FLASH_AREA_NUM      2          CACHE STRING   "ID of the flash area containing the primary Secure image")
set(MCUBOOT_NS_IMAGE_FLASH_AREA_NUM     3          CACHE STRING   "ID of the flash area containing the primary Non-Secure image")
set(TFM_PARTITION_DTPM_CLIENT           OFF          CACHE BOOL   "Enable dTPM client partition")

if (TFM_PARTITION_DTPM_CLIENT)
# Dummy values
    set(TFM_PARTITION_MEASURED_BOOT         ON)
    set(CS_GPIO       25  CACHE STRING "CS GPIO pin number")
    set(MISO_GPIO     23  CACHE STRING "MISO GPIO pin number")
    set(MOSI_GPIO     20  CACHE STRING "MOSI GPIO pin number")
    set(SCLK_GPIO     22  CACHE STRING "SCLK GPIO pin number")
    set(RESET_GPIO    5   CACHE STRING "RESET GPIO pin number")
    set(SPI_MODE      0   CACHE STRING "SPI mode")
    set(SPI_DELAY_US 1000 CACHE STRING "SPI delay (us)")
endif()

set(TFM_TF_PSA_CRYPTO_PLATFORM_EXTRA_CONFIG_PATH   ${CMAKE_CURRENT_LIST_DIR}/tf_psa_crypto_extra_config.h
                                                   CACHE FILEPATH "Config to append to standard TF-PSA-Crypto config, used by platforms to configure cryptographic feature support")

set(TFM_EXTRAS_REPO_EXTRA_PARTITIONS    "dtpm_client;measured_boot;delegated_attestation;dice_protection_environment;\
scmi;adac;runtime_provisioning;rse_image_verification;rse_bootloader_service" CACHE STRING "List of extra secure partition directory name(s)")
# Below TFM_EXTRAS_REPO_EXTRA_MANIFEST_LIST path is relative to tf-m-extras repo
set(TFM_EXTRAS_REPO_EXTRA_MANIFEST_LIST "partitions/measured_boot/measured_boot_manifest_list.yaml;\
partitions/delegated_attestation/delegated_attestation_manifest_list.yaml;partitions/dice_protection_environment/dpe_manifest_list.yaml;partitions/adac/adac_manifest_list.yaml;\
partitions/runtime_provisioning/runtime_provisioning_manifest_list.yaml;\
partitions/rse_image_verification/rse_image_verification_manifest_list.yaml;\
partitions/dtpm_client/dtpm_client_manifest_list.yaml;\
partitions/rse_bootloader_service/rse_bootloader_service_manifest_list.yaml" CACHE STRING "List of extra secure partition manifests")

set(TFM_PLAT_SPECIFIC_MULTI_CORE_COMM   ON         CACHE BOOL     "Whether to use a platform specific inter-core communication instead of mailbox in dual-cpu topology")

set(SFCP_SUPPORT_LEGACY_MSG_PROTOCOL    ON       CACHE BOOL "Whether to support the legacy message protocol in SFCP")
set(SFCP_ENABLE_ENCRYPTION              ON         CACHE BOOL "Whether to enable encryption in SFCP")

set(PLATFORM_HAS_ISOLATION_L3_SUPPORT   ON)
set(TFM_PXN_ENABLE                      ON         CACHE BOOL     "Use Privileged execute never (PXN)")

set(TFM_MANIFEST_LIST                   "${CMAKE_CURRENT_LIST_DIR}/manifest/tfm_manifest_list.yaml" CACHE PATH "Platform specific Secure Partition manifests file")

# Platform-specific configurations
if (TFM_LOAD_NS_IMAGE)
    set(CONFIG_TFM_USE_TRUSTZONE            ON)
else()
    set(CONFIG_TFM_USE_TRUSTZONE            OFF)
endif()

set(TFM_MULTI_CORE_TOPOLOGY             ON)

if (PLATFORM_PSA_ADAC_SECURE_DEBUG)
    set(TFM_PARTITION_ADAC                          ON      CACHE BOOL  "Enable Authenticated Debug partition")
endif()
set(SECURE_DEBUG_ROTPK_HASH_ALG SHA384 CACHE STRING "Algorithm to use for Secure debug")

######################## TEST ##################################################

if (TEST_BL1_MAIN OR TEST_BL1_LOADER)
    set(RSE_BL1_TEST_BINARY                 ON         CACHE BOOL "Create and run a separate BL1 test binary")
endif()

set(TEST_BL1_MAIN_CAVP                     OFF        CACHE BOOL "Build the CAVP target shim as a BL1 main test suite")

if (TEST_BL1_MAIN_CAVP AND NOT TEST_BL1_MAIN)
    message(FATAL_ERROR "TEST_BL1_MAIN_CAVP requires TEST_BL1_MAIN")
endif()

if (TEST_BL1_MAIN)
    set(TEST_BL1_MAIN_CRYPTO               ON         CACHE BOOL "Build the BL1 main crypto test suite")
    set(TEST_BL1_MAIN_RANDOM               ON         CACHE BOOL "Build the BL1 main random generation test suite")
    set(TEST_BL1_MAIN_INTEGRATION          ON         CACHE BOOL "Build the BL1 main integration test suite")
    set(TEST_BL1_MAIN_EXTRA                ON         CACHE BOOL "Build the platform BL1 main extra test suite")
endif()

if (RSE_BL1_TEST_BINARY)
    set(PLATFORM_DEFAULT_BL1_MAIN_TESTS    OFF        CACHE BOOL "Whether to use platform-specific BL1 main testsuite")
    set(BL1_LOADER_PLATFORM_SPECIFIC_LINK_LIBRARIES rse_bl1_tests_platform)
    set(BL1_MAIN_PLATFORM_SPECIFIC_LINK_LIBRARIES rse_bl1_tests_platform)
endif()

if (TEST_BL1_MAIN AND RSE_BL1_TEST_BINARY)
    set(SHARED_SYMBOLS_FILE_PATH ${CMAKE_CURRENT_LIST_DIR}/tests/rse_test_executable/bl1_main_tests_shared_symbols.txt)
else()
    set(SHARED_SYMBOLS_FILE_PATH ${CMAKE_CURRENT_LIST_DIR}/provisioning/bundle/bl1_main_prov_blob_shared_symbols.txt)
endif()
set(BL1_MAIN_SHARED_SYMBOLS_PATH ${SHARED_SYMBOLS_FILE_PATH} CACHE FILEPATH "Path to list of BL1 main symbols that may be referenced externally" FORCE)

if (TEST_BL1_MAIN AND (TEST_BL1_MAIN_EXTRA OR TEST_BL1_MAIN_CAVP))
    set(EXTRA_BL1_MAIN_TEST_SUITE_PATH "${CMAKE_CURRENT_LIST_DIR}/tests/bl1_main" CACHE STRING "path to extra BL1 main testsuite")
endif()
# TODO remove this conditional once we have some extra secure, else this causes an error
if (${TEST_CC3XX})
    set(EXTRA_S_TEST_SUITE_PATH         "${CMAKE_CURRENT_LIST_DIR}/tests/secure" CACHE STRING "path to extra secure testsuite")
endif()

if (TEST_S_SCMI_COMMS)
    list(APPEND TFM_EXTRAS_REPO_EXTRA_MANIFEST_LIST "partitions/scmi/test/secure/scmi_comms_manifest_list.yaml")
else()
    list(APPEND TFM_EXTRAS_REPO_EXTRA_MANIFEST_LIST "partitions/scmi/scmi_comms_manifest_list.yaml")
endif()

################# RSE Bootloader Service #########################

set(RBS_MCUBOOT_RIV_BACKEND_SUPPORT_ENCRYPTED_IMAGES    OFF        CACHE BOOL "Whether to enable encrypted image support in RBS")
set(RBS_MCUBOOT_RIV_BACKEND_SUPPORT_IMAGE_BINDING       OFF        CACHE BOOL "Whether to enable image binding support in RBS")

################################################################################

# Specifying the accepted values for certain configuration options to facilitate
# their later validation.

########################## Attestation #########################################

set_property(CACHE TFM_ATTESTATION_SCHEME PROPERTY STRINGS "OFF;PSA;CCA;DPE;AP_NS")
