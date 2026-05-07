#-------------------------------------------------------------------------------
# SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
#
# SPDX-License-Identifier: BSD-3-Clause
#
#-------------------------------------------------------------------------------

set(BL1_MAIN_CONFIG_DIR ${CMAKE_SOURCE_DIR}/bl1/bl1_main/default_config)

set(TFM_BL2_ENCRYPTION_KEY_PATH         ${CMAKE_SOURCE_DIR}/bl1/bl1_main/bl2_dummy_encryption_key.bin CACHE FILEPATH "Path to binary key to use for encrypting BL2")
set(TFM_GUK_PATH                        ${CMAKE_SOURCE_DIR}/bl1/bl1_main/dummy_guk.bin             CACHE FILEPATH "Path to binary GUK key file to provision")
set(TFM_BL2_IMAGE_FLASH_AREA_NUM        0                                                          CACHE STRING   "Which flash area BL2 is stored in")

set(TFM_GENERATE_BL1_MAIN_CM_SIGNING_KEY OFF CACHE BOOL "Generate bl2 signing CM key")
set(TFM_GENERATE_BL1_MAIN_DM_SIGNING_KEY OFF CACHE BOOL "Generate bl2 signing DM key")

set(TFM_BL1_MAIN_CM_SIGNING_ALG           "LMS"       CACHE STRING "Algorithm to use for BL2 signing")
if (TFM_BL1_MAIN_CM_SIGNING_ALG STREQUAL "LMS")
    set(TFM_BL1_MAIN_CM_SIGNING_KEY_SOURCE_PATH "${CMAKE_SOURCE_DIR}/bl1/bl1_main/bl1_dummy_lms_rotpk.pub")
    set(TFM_BL1_MAIN_CM_SIGNING_KEY_SOURCE_PATH_PRV "${CMAKE_SOURCE_DIR}/bl1/bl1_main/bl1_dummy_lms_rotpk.prv")
    set(TFM_BL1_MAIN_CM_SIGNING_KEY_STAGING_PATH "${CMAKE_BINARY_DIR}/bin/bl1_dummy_lms_rotpk.pub")
    set(TFM_BL1_MAIN_CM_SIGNING_KEY_STAGING_PATH_PRV "${CMAKE_BINARY_DIR}/bin/bl1_dummy_lms_rotpk.prv")

    file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    configure_file("${TFM_BL1_MAIN_CM_SIGNING_KEY_SOURCE_PATH}" "${TFM_BL1_MAIN_CM_SIGNING_KEY_STAGING_PATH}" COPYONLY)
    configure_file("${TFM_BL1_MAIN_CM_SIGNING_KEY_SOURCE_PATH_PRV}" "${TFM_BL1_MAIN_CM_SIGNING_KEY_STAGING_PATH_PRV}" COPYONLY)

    set(TFM_BL1_MAIN_CM_SIGNING_KEY_PATH "${TFM_BL1_MAIN_CM_SIGNING_KEY_STAGING_PATH}" CACHE FILEPATH "Path to binary BL2 signing private key" FORCE)

elseif(TFM_BL1_MAIN_CM_SIGNING_ALG STREQUAL "MLDSA")
    set(TFM_BL1_MAIN_CM_SIGNING_KEY_PATH "${CMAKE_SOURCE_DIR}/bl1/bl1_main/bl1_dummy_mldsa_rotpk.pub" CACHE FILEPATH "Path to binary BL2 signing private key")
else()
    set(TFM_BL1_MAIN_ECDSA_CURVE          "P256" CACHE STRING "Curve to use for BL1 main ECDSA validation")
    set(TFM_BL1_MAIN_CM_SIGNING_KEY_PATH   "${CMAKE_SOURCE_DIR}/bl2/ext/mcuboot/root-EC-${TFM_BL1_MAIN_ECDSA_CURVE}.pem" CACHE FILEPATH "Path to binary BL2 signing private key")
endif()

set(TFM_BL1_MAIN_DM_SIGNING_ALG           "LMS"       CACHE STRING "Algorithm to use for BL2 signing")
if (TFM_BL1_MAIN_DM_SIGNING_ALG STREQUAL "LMS")
    set(TFM_BL1_MAIN_DM_SIGNING_KEY_SOURCE_PATH "${CMAKE_SOURCE_DIR}/bl1/bl1_main/bl1_dummy_lms_1.pub")
    set(TFM_BL1_MAIN_DM_SIGNING_KEY_SOURCE_PATH_PRV "${CMAKE_SOURCE_DIR}/bl1/bl1_main/bl1_dummy_lms_1.prv")
    set(TFM_BL1_MAIN_DM_SIGNING_KEY_STAGING_PATH "${CMAKE_BINARY_DIR}/bin/bl1_dummy_lms_1.pub")
    set(TFM_BL1_MAIN_DM_SIGNING_KEY_STAGING_PATH_PRV "${CMAKE_BINARY_DIR}/bin/bl1_dummy_lms_1.prv")

    file(MAKE_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
    configure_file("${TFM_BL1_MAIN_DM_SIGNING_KEY_SOURCE_PATH}" "${TFM_BL1_MAIN_DM_SIGNING_KEY_STAGING_PATH}" COPYONLY)
    configure_file("${TFM_BL1_MAIN_DM_SIGNING_KEY_SOURCE_PATH_PRV}" "${TFM_BL1_MAIN_DM_SIGNING_KEY_STAGING_PATH_PRV}" COPYONLY)

    set(TFM_BL1_MAIN_DM_SIGNING_KEY_PATH "${TFM_BL1_MAIN_DM_SIGNING_KEY_STAGING_PATH}" CACHE FILEPATH "Path to binary BL2 signing private key" FORCE)

elseif(TFM_BL1_MAIN_DM_SIGNING_ALG STREQUAL "MLDSA")
    set(TFM_BL1_MAIN_DM_SIGNING_KEY_PATH "${CMAKE_SOURCE_DIR}/bl1/bl1_main/bl1_dummy_mldsa_rotpk.pub" CACHE FILEPATH "Path to binary BL2 signing private key")
else()
    set(TFM_BL1_MAIN_ECDSA_CURVE          "P256" CACHE STRING "Curve to use for BL1 main ECDSA validation")
    set(TFM_BL1_MAIN_DM_SIGNING_KEY_PATH   "${CMAKE_SOURCE_DIR}/bl2/ext/mcuboot/root-EC-${TFM_BL1_MAIN_ECDSA_CURVE}_1.pem" CACHE FILEPATH "Path to binary BL2 signing private key")
endif()

if (TFM_BL1_MAIN_ECDSA_CURVE STREQUAL "P384")
    set(TFM_BL1_MAIN_MEASUREMENT_HASH_ALG "SHA384" CACHE STRING "Algorithm to use for measurement")
else()
    set(TFM_BL1_MAIN_MEASUREMENT_HASH_ALG "SHA256" CACHE STRING "Algorithm to use for measurement")
endif()

set(TFM_BL1_MEMORY_MAPPED_FLASH         ON          CACHE BOOL      "Whether BL1 can directly access flash content")
set(TFM_BL1_MAIN_IMAGE_BINDING             OFF         CACHE BOOL      "Enable BL2 image binding with AES-CMAC")
set(TFM_BL1_MAIN_VERSION_MAJOR          0           CACHE STRING    "Major version reported for BL1 main measured boot")
set(TFM_BL1_MAIN_VERSION_MINOR          0           CACHE STRING    "Minor version reported for BL1 main measured boot")
set(TFM_BL1_MAIN_PATCH_VERSION          0           CACHE STRING    "Patch revision provisioned for BL1 main")

set(TFM_BL1_LOG_LEVEL                   LOG_LEVEL_INFO CACHE STRING "The level of BL1 logging to uart")
set(TFM_BL1_DEFAULT_OTP                 ON          CACHE BOOL      "Whether BL1_main will use default OTP memory")
set(TFM_BL1_SOFTWARE_CRYPTO             OFF          CACHE BOOL      "Whether BL1_main will use software crypto")
set(TFM_BL1_FIH_ENABLE                  OFF         CACHE BOOL      "Whether BL1_main enables FIH config items from bl1_fih_config.h")

if (TFM_BL1_MAIN_CM_SIGNING_ALG STREQUAL "LMS")
    set(TFM_BL1_MAIN_ENABLE_LMS                ON          CACHE BOOL      "Enable ECDSA crypto for BL2 verification")
elseif(TFM_BL1_MAIN_CM_SIGNING_ALG STREQUAL "MLDSA")
    set(TFM_BL1_MAIN_ENABLE_MLDSA              ON          CACHE BOOL      "Enable MLDSA crypto for BL2 verification")
else()
    set(TFM_BL1_MAIN_ENABLE_ECDSA              ON          CACHE BOOL      "Enable LMS PQ crypto for BL2 verification")
endif()

if (TFM_BL1_MAIN_DM_SIGNING_ALG STREQUAL "LMS")
    set(TFM_BL1_MAIN_ENABLE_LMS                ON          CACHE BOOL      "Enable ECDSA crypto for BL2 verification")
elseif(TFM_BL1_MAIN_DM_SIGNING_ALG STREQUAL "MLDSA")
    set(TFM_BL1_MAIN_ENABLE_MLDSA              ON          CACHE BOOL      "Enable MLDSA crypto for BL2 verification")
else()
    set(TFM_BL1_MAIN_ENABLE_ECDSA              ON          CACHE BOOL      "Enable LMS PQ crypto for BL2 verification")
endif()

if (RAK_IS_MLDSA_KEY)
    set(TFM_BL1_MAIN_ENABLE_MLDSA              ON          CACHE BOOL      "Enable MLDSA crypto for BL2 verification")
endif()

# Cached variables are only set once so this make sure to turn off
# any configs that hasn't been explicitly set.
set(TFM_BL1_MAIN_ENABLE_LMS                OFF         CACHE BOOL      "Enable ECDSA crypto for BL2 verification")
set(TFM_BL1_MAIN_ENABLE_ECDSA              OFF         CACHE BOOL      "Enable LMS PQ crypto for BL2 verification")
set(TFM_BL1_MAIN_ENABLE_MLDSA              OFF         CACHE BOOL      "Enable MLDSA PQ crypto for BL2 verification")

set(TFM_BL1_MAIN_IMAGE_ENCRYPTION          ON          CACHE STRING    "Whether to encrypt images loaded by BL1 main")
set(TFM_BL1_MAIN_SIGNER_AMOUNT             1           CACHE STRING    "Maximum amount of possible signatures on BL1 main image")
set(TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES     OFF         CACHE STRING    "Whether to allow individual key signing policies for the BL1 main image")
set(TFM_BL1_MAIN_ROTPK_HASH_ALG            SHA384      CACHE STRING    "Algorithm to use for ROTPK comparison")

set(TFM_BL1_IMAGE_VERSION_BL2           "1.9.0+0"   CACHE STRING    "Image version of BL2 image")
set(TFM_BL1_IMAGE_SECURITY_COUNTER_BL2  1           CACHE STRING    "Security counter value to include with BL2 image")

set(BL1_MAIN_BUILD_TYPE                    ${CMAKE_BUILD_TYPE} CACHE STRING "Build type of BL1 main")

set(PLATFORM_DEFAULT_BL1_TEST_EXECUTION    ON         CACHE BOOL "Whether to use platform-specific mechanism to run BL1 tests")
set(PLATFORM_DEFAULT_BL1_MAIN_TESTS        ON         CACHE BOOL "Whether to use platform-specific BL1 main testsuite")
set(EXTRA_BL1_MAIN_TEST_SUITE_PATH         ""         CACHE STRING "path to extra BL1 main testsuite")
