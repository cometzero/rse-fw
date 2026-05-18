/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_OTP_CHECK_CONFIG_H__
#define __RSE_OTP_CHECK_CONFIG_H__

_Static_assert(RSE_OTP_CM_ROTPK_AMOUNT <= 6,
               ">6 ROTPKs overflows allocated space for key types");

_Static_assert(RSE_OTP_DM_ROTPK_AMOUNT <= 6,
               ">6 ROTPKs overflows allocated space for key types");

#if defined(MCUBOOT_HW_KEY) != defined(RSE_OTP_CM_ROTPK_IS_HASH_NOT_KEY)
#error "MCUBOOT_HW_KEY requires RSE_OTP_CM_ROTPK_IS_HASH_NOT_KEY"
#endif

#if defined(MCUBOOT_HW_KEY) != defined(RSE_OTP_DM_ROTPK_IS_HASH_NOT_KEY)
#error "MCUBOOT_HW_KEY requires RSE_OTP_DM_ROTPK_IS_HASH_NOT_KEY"
#endif

#if defined(RSE_OTP_CM_ROTPK_IS_HASH_NOT_KEY) != defined(RSE_OTP_DM_ROTPK_IS_HASH_NOT_KEY)
#error "CM and DM ROTPK OTP layouts must agree on storing hashes versus full keys"
#endif

#if defined(RSE_OTP_HAS_SOC_AREA) && defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
#error "Cannot have separate SoC area and area in header"
#endif

#if defined(RSE_PROVISION_RSE_ID) && !defined(RSE_OTP_HAS_RSE_ID)
#error "RSE ID provisioning requires RSE_OTP_HAS_RSE_ID"
#endif

_Static_assert((RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG == 256) ||
               (RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG == 384) ||
               (RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG == 512),
               "RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG must be 256, 384 or 512");

#if defined(RSE_OTP_AUTHENTICATION)
_Static_assert(((RSE_OTP_CM_ROTPK_AMOUNT * RSE_OTP_CM_ROTPK_SIZE * 8) + 64) < UINT16_MAX,
               "RSE_OTP_AUTHENTICATION limits the size of the CM ROTPKs to (UINT16_MAX / 8) - 32");
#endif

#if defined(RSE_OTP_AUTHENTICATION)
_Static_assert(((RSE_OTP_DM_ROTPK_AMOUNT * RSE_OTP_DM_ROTPK_SIZE * 8) + 64) < UINT16_MAX,
               "RSE_OTP_AUTHENTICATION limits the size of the DM ROTPKs to (UINT16_MAX / 8) - 32");
#endif

#if defined(TFM_BL1_MAIN_IMAGE_ENCRYPTION) && !defined(RSE_OTP_HAS_CM_IMAGE_ENCRYPTION_KEYS)
#error "TFM_BL1_MAIN_IMAGE_ENCRYPTION requires RSE_OTP_HAS_CM_IMAGE_ENCRYPTION_KEYS"
#endif

#if defined(MCUBOOT_ENCRYPT_KW) && \
    !(defined(RSE_OTP_HAS_CM_IMAGE_ENCRYPTION_KEYS) || \
      defined(RSE_OTP_HAS_DM_IMAGE_ENCRYPTION_KEYS))
#error "MCUBOOT_ENCRYPT_KW requires \
RSE_OTP_HAS_CM_IMAGE_ENCRYPTION_KEYS or \
RSE_OTP_HAS_DM_IMAGE_ENCRYPTION_KEYS"
#endif

#if defined(RSE_XIP) && !defined(RSE_OTP_HAS_CM_IMAGE_ENCRYPTION_KEYS)
#error "RSE_XIP requires RSE_OTP_HAS_CM_IMAGE_ENCRYPTION_KEYS"
#endif

#if defined(RSE_XIP) && defined TFM_LOAD_NS_IMAGE && !defined(RSE_OTP_HAS_DM_IMAGE_ENCRYPTION_KEYS)
#error "(RSE_XIP and TFM_LOAD_NS_IMAGE) requires RSE_OTP_HAS_DM_IMAGE_ENCRYPTION_KEYS"
#endif

#if defined(RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS) && !defined(RSE_OTP_HAS_PLATFORM_DEBUG_STATE_OVERRIDE)
#error "RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS requires RSE_OTP_HAS_PLATFORM_DEBUG_STATE_OVERRIDE"
#endif

#if defined(RSE_SKU_ENABLED) && !defined(RSE_OTP_HAS_FEATURE_CONTROL)
#error "RSE_SKU_ENABLED requires RSE_OTP_HAS_FEATURE_CONTROL"
#endif

#if defined(RSE_SKU_ENABLED) && !defined(RSE_OTP_HAS_PS_FC)
#error "RSE_SKU_ENABLED requires RSE_OTP_HAS_PS_FC"
#endif

#if defined(RSE_HAS_SE_DEV_SOFT_LCS) && !defined(RSE_OTP_HAS_SE_DEV_CONTROL)
#error "RSE_HAS_SE_DEV_SOFT_LCS requires RSE_OTP_HAS_SE_DEV_CONTROL"
#endif

#if defined(RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING) && \
    !defined(RSE_OTP_HAS_ENDORSEMENT_CERTIFICATE)
#error "RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING requires RSE_OTP_HAS_ENDORSEMENT_CERTIFICATE"
#endif

#if defined(RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION) && \
    !defined(RSE_OTP_HAS_HIGH_VALUE_DCU_MASK)
#error "RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION requires RSE_OTP_HAS_HIGH_VALUE_DCU_MASK"
#endif

#if defined(RSE_PROVISION_TRNG_CONFIG) && !defined(RSE_OTP_HAS_CC_TRNG_CONFIG)
#error "RSE_PROVISION_TRNG_CONFIG requires RSE_OTP_HAS_CC_TRNG_CONFIG"
#endif

#if defined(RSE_PROVISION_SP800_90B_ENTROPY_PARAMS) && !defined(RSE_OTP_HAS_SP800_90B_ENTROPY_PARAMS)
#error "RSE_PROVISION_SP800_90B_ENTROPY_PARAMS requires RSE_OTP_HAS_SP800_90B_ENTROPY_PARAMS"
#endif

#if defined(RSE_HAS_CALIPTRA) && !defined(RSE_OTP_HAS_CALIPTRA)
#error "RSE_HAS_CALIPTRA requires RSE_OTP_HAS_CALIPTRA"
#endif

#endif /* __RSE_OTP_CHECK_CONFIG_H__ */
