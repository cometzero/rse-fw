/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __DTPM_CLIENT_ARM_SECURITY_CONFIG_H__
#define __DTPM_CLIENT_ARM_SECURITY_CONFIG_H__

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

#include "stdint.h"

#include "tfm_plat_otp.h"

#include "psa/crypto.h"

struct arm_rotpk_data {
    uint8_t   arr_idx;        /*!< Active array index, based on the revocation counter */
    uint8_t   slot_idx;       /*!< Slot number within the active array */
    uint16_t algorithm_id;   /*!< Hash ID (TPM_ALG_ID) implying the size of the digest */
    /*! ROTPK hash read from OTP */
    uint8_t   rotpk_digest[RSE_OTP_CONFIG_MCUBOOT_ROTPK_HASH_ALG_SIZE];
};

struct arm_otp_code {
    uint16_t algorithm_id;   /*!< Hash ID (TPM_ALG_ID) implying the size of the digest */
    uint8_t otp_code_digest[PSA_HASH_LENGTH(MEASURED_BOOT_HASH_ALG)]; /*!< BL1_main hash read from
                                                                       *   OTP
                                                                       */
};

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* ____DTPM_CLIENT_ARM_SECURITY_CONFIG_H__ */
