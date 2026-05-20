/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_DEVICE_STATUS_H__
#define __RSE_DEVICE_STATUS_H__

#include <stdint.h>
#include <stddef.h>
#include "platform_error_codes.h"

#ifdef __cplusplus
extern "C" {
#endif

#define RSE_DEVICE_STATUS_CODE_SHIFT 17u
#define RSE_DEVICE_STATUS_CODE_MASK (0x7FFFu << RSE_DEVICE_STATUS_CODE_SHIFT)
#define RSE_DEVICE_STATUS_CODE_ENCODE(status_code) \
    (((uint32_t)(status_code) & 0x7FFFu) << RSE_DEVICE_STATUS_CODE_SHIFT)
#define RSE_DEVICE_STATUS_CODE_DECODE(device_status) \
    (((device_status) & RSE_DEVICE_STATUS_CODE_MASK) >> RSE_DEVICE_STATUS_CODE_SHIFT)

enum rse_device_status_code {
    RSE_DEBUG_HAS_BEEN_OPENED_AT_LEAST_ONCE = 0x1,
    RSE_CAN_NEVER_BOOT_DUE_TO_OTP_INTEGRITY_CHECK_FAILURE = 0x2,
    RSE_CAN_NEVER_BOOT_DUE_TO_OTP_MODIFIED_BEFORE_CM_PROVISIONING = 0x3,
    RSE_CAN_NEVER_BOOT_DUE_TO_LFT_COUNTER_LIMIT_EXCEEDED = 0x4,
    RSE_CAN_NEVER_BOOT_DUE_TO_SECURITY_COUNTER_EXCEEDED = 0x5,
    RSE_CAN_NEVER_BOOT_DUE_TO_ROTPK_REVOCATIONS_EXCEEDED = 0x6,
    RSE_CAN_NEVER_BOOT_DUE_TO_BL1_MAIN_INTEGRITY_CHECK_FAILURE = 0x7,
};

enum tfm_plat_err_t rse_update_device_status(
                    enum rse_device_status_code device_status_code);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_DEVICE_STATUS_H__ */
