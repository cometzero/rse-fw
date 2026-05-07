/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_OTP_BASE_CONFIG_RSE_1_6_H__
#define __RSE_OTP_BASE_CONFIG_RSE_1_6_H__

#include "rse_rotpk_policy.h"

#include <stdint.h>

#define RSE_OTP_CONFIG_MAX_SIZE_OF_THREE(_a, _b, _c) \
    ((_a) > (_b) ? ((_a) > (_c) ? (_a) : (_c)) : ((_b) > (_c) ? (_b) : (_c)))
#define RSE_OTP_CONFIG_HASH_SIZE_FROM_DIGEST_BITS(_bits) ((_bits) / 8)

#define RSE_OTP_SIZE                                     16384

/* The following options control the ROM view of the OTP. They must remain
 * constant for a given ROM
 */
#define RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER
#define RSE_OTP_HAS_DYNAMIC_AREA
#define RSE_OTP_HAS_KRTL_USAGE_COUNTER
#define RSE_OTP_HAS_LFT_COUNTER
#define RSE_OTP_HAS_SECURE_BOOT_PROPERTIES

/* TRNG/Entropy related parameters */
#define RSE_OTP_HAS_CC_TRNG_CONFIG
#define RSE_OTP_HAS_SP800_90B_ENTROPY_PARAMS

#define RSE_OTP_KRTL_COUNTER_MAX_VALUE 64
#define RSE_OTP_LFT_COUNTER_MAX_VALUE  512

#define RSE_OTP_DMA_ICS_SIZE           0x108

/* The following options control the CM area, and can be changed without
 * altering the ROM.
 */
#define RSE_OTP_HAS_CCA_ITEMS
#define RSE_OTP_HAS_CC_TRNG_CONFIG
#define RSE_OTP_HAS_CM_IMAGE_ENCRYPTION_KEYS

/* DCU Debug for DM and debug reset policies */
#define RSE_OTP_HAS_DEBUG_POLICY

/* The COD area can not store the RAK_PUB as it can be a ML-DSA key whose
 * size can't fit the OTP, so it must not define RSE_OTP_HAS_COD_RAK_PUB
 */

#define RSE_OTP_CONFIG_MCUBOOT_ROTPK_HASH_ALG_SIZE RSE_ROTPK_SIZE_FROM_ALG(MCUBOOT_ROTPK_HASH_ALG)

#define RSE_OTP_CM_ROTPK_SIZE                      48
#define RSE_OTP_CM_ROTPK_IS_HASH_NOT_KEY
#define RSE_ROUTING_TABLES_SIZE              0
#define RSE_OTP_CM_RESERVED_SIZE             4
#define RSE_OTP_COD_CMAC_SIZE                16

#define RSE_OTP_CM_IMAGE_ENCRYPTION_KEY_SIZE 32

/* The following options control the BL1_Patch area, and can be changed without
 * altering the ROM.
 */
#define RSE_OTP_BL1_PATCH_MAX_SIZE       0x100
#define RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG 384
#define RSE_OTP_CONFIG_BL1_MAIN_HASH_SIZE \
    RSE_OTP_CONFIG_HASH_SIZE_FROM_DIGEST_BITS(RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG)
#define RSE_OTP_BL1_MAIN_HASH_SIZE RSE_OTP_CONFIG_BL1_MAIN_HASH_SIZE

/* The following options control the DM area, and can be changed without
 * altering the ROM.
 */
#define RSE_OTP_HAS_DM_IMAGE_ENCRYPTION_KEYS

#define RSE_OTP_DM_ROTPK_SIZE 48
#define RSE_OTP_DM_ROTPK_IS_HASH_NOT_KEY
#define RSE_OTP_DM_RESERVED_SIZE             0

#define RSE_OTP_DM_IMAGE_ENCRYPTION_KEY_SIZE 32

/* The following options control the Dynamic area, and can be changed without
 * altering the ROM.
 */
#define RSE_OTP_MAX_REPROVISIONINGS 8
#define RSE_OTP_HAS_ENDORSEMENT_CERTIFICATE
#define RSE_OTP_ENDORSEMENT_CERTIFICATE_SIGNATURE_SIZE  0x60
#define RSE_OTP_ENDORSEMENT_CERTIFICATE_PARAMETERS_SIZE 0x60

#define RSE_OTP_HAS_SE_DEV_CONTROL
#define RSE_OTP_HAS_FEATURE_CONTROL
#define RSE_OTP_HAS_PS_FC
#define RSE_OTP_PS_FC_HANDLERS_NUM 3

/* 4 banks of NV counters are provided. Each bank must be a fixed size, so there
 * can be up to 4 different sizes of NV counters in the unlocked area, but with
 * unlimited amounts of each size of counter.
 */

/* The following options control the SoC area, and cannot be changed without
 * altering the ROM.
 */
#define RSE_OTP_SOC_RESERVED_SIZE 0x12D4

#include "rse_otp_check_config.h"

#endif /* __RSE_OTP_BASE_CONFIG_RSE_1_6_H__ */
