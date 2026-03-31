/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __TFM_ATTEST_IAT_DEFS_H__
#define __TFM_ATTEST_IAT_DEFS_H__

#ifdef __cplusplus
extern "C" {
#endif

#include "config_tfm.h"

#if ATTEST_TOKEN_PROFILE_PSA_IOT_1

/* In case of the original PSA_IOT_PROFILE_1 */
#define IAT_ARM_RANGE_BASE                 (-75000)
#define IAT_PROFILE_DEFINITION             (IAT_ARM_RANGE_BASE - 0)
#define IAT_CLIENT_ID                      (IAT_ARM_RANGE_BASE - 1)
#define IAT_SECURITY_LIFECYCLE             (IAT_ARM_RANGE_BASE - 2)
#define IAT_IMPLEMENTATION_ID              (IAT_ARM_RANGE_BASE - 3)
#define IAT_BOOT_SEED                      (IAT_ARM_RANGE_BASE - 4)
#define IAT_CERTIFICATION_REFERENCE        (IAT_ARM_RANGE_BASE - 5)
#define IAT_SW_COMPONENTS                  (IAT_ARM_RANGE_BASE - 6)
#define IAT_NO_SW_COMPONENTS               (IAT_ARM_RANGE_BASE - 7)
#define IAT_NONCE                          (IAT_ARM_RANGE_BASE - 8)
#define IAT_INSTANCE_ID                    (IAT_ARM_RANGE_BASE - 9)
#define IAT_VERIFICATION_SERVICE           (IAT_ARM_RANGE_BASE - 10)

/* Indicates that the boot status intentionally (i.e. the bootloader is not
 * capable of producing it) does not contain any SW components' measurement.
 * Required integer value for claim labeled IAT_NO_SW_COMPONENTS.
 */
#define NO_SW_COMPONENT_FIXED_VALUE 1

#elif ATTEST_TOKEN_PROFILE_PSA_2_0_0

/* In case of PSA_2_0_0 (updated PSA profile ) */
#define IAT_NONCE                          10  /* EAT nonce */
#define IAT_INSTANCE_ID                    256 /* EAT ueid */
#define IAT_PROFILE_DEFINITION             265 /* EAT eat_profile */
#define IAT_BOOT_SEED                      268 /* EAT bootseed */
#define IAT_ARM_RANGE_BASE                 (2393)
#define IAT_CLIENT_ID                      (IAT_ARM_RANGE_BASE + 1)
#define IAT_SECURITY_LIFECYCLE             (IAT_ARM_RANGE_BASE + 2)
#define IAT_IMPLEMENTATION_ID              (IAT_ARM_RANGE_BASE + 3)
/* Reserved                                (IAT_ARM_RANGE_BASE + 4) */
#define IAT_CERTIFICATION_REFERENCE        (IAT_ARM_RANGE_BASE + 5)
#define IAT_SW_COMPONENTS                  (IAT_ARM_RANGE_BASE + 6)
#define IAT_VERIFICATION_SERVICE           (IAT_ARM_RANGE_BASE + 7)

#elif ATTEST_TOKEN_PROFILE_ARM_PLATFORM

/* In case of  ARM_PLATFORM profile */
#define IAT_NONCE                          10  /* EAT nonce*/
#define IAT_INSTANCE_ID                    256 /* EAT ueid */
#define IAT_PROFILE_DEFINITION             265 /* EAT eat_profile */
#define IAT_ARM_RANGE_BASE                 (2393)
/* Reserved                                (IAT_ARM_RANGE_BASE + 1) */
#define IAT_SECURITY_LIFECYCLE             (IAT_ARM_RANGE_BASE + 2)
#define IAT_IMPLEMENTATION_ID              (IAT_ARM_RANGE_BASE + 3)
/* Reserved                                (IAT_ARM_RANGE_BASE + 4) */
/* Reserved                                (IAT_ARM_RANGE_BASE + 5) */
#define IAT_SW_COMPONENTS                  (IAT_ARM_RANGE_BASE + 6)
#define IAT_VERIFICATION_SERVICE           (IAT_ARM_RANGE_BASE + 7)
#define IAT_PLATFORM_CONFIG                (IAT_ARM_RANGE_BASE + 8)
#define IAT_PLATFORM_HASH_ALGO_ID          (IAT_ARM_RANGE_BASE + 9)
#define IAT_PLATFORM_ARM_ROTPK             (IAT_ARM_RANGE_BASE + 12)

#define IAT_PLATFORM_CONFIG_DCU            1 /* Key for platform config map */

#else
#error "Attestation token profile is incorrect"
#endif

/*
 * Reference:
 * https://github.com/SimonFrost-Arm/draft-ffm-rats-cca-token/blob/main/cddl/platform/arm-platform-software-components.cddl
 */
#define IAT_SW_COMPONENT_MEASUREMENT_TYPE   (1)
#define IAT_SW_COMPONENT_MEASUREMENT_VALUE  (2)
/* Reserved                                 (3) */
#define IAT_SW_COMPONENT_VERSION            (4)
#define IAT_SW_COMPONENT_SIGNER_ID          (5)
#define IAT_SW_COMPONENT_MEASUREMENT_DESC   (6)
#define IAT_SW_COMPONENT_LIVE_FW_ACTIVATION (7)
#define IAT_SW_COMPONENT_COUNTERSIGNERS     (8)

#define IAT_ARM_ROTPK_HASH_ORIGIN                   (1)
#define IAT_ARM_ROTPK_ACTIVE_ROTPK_ARR              (2)
#define IAT_ARM_ROTPK_IDX_IN_ACTIVE_ROTPK_ARR       (3)
#define IAT_ARM_ROTPK_HASH                          (4)

#ifdef __cplusplus
}
#endif

#endif /* __TFM_ATTEST_IAT_DEFS_H__ */
