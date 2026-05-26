/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "rse_device_status.h"
#include "platform_error_codes.h"
#include "rse_otp_dev.h"
#include "device_definition.h"

#include <assert.h>

/* Retry until the OTP-backed device status update is persisted so callers do
 * not have to handle transient write/read-back failures.
 */
enum tfm_plat_err_t rse_update_device_status(
                    enum rse_device_status_code device_status_code)
{
    uint32_t device_status;
    enum lcm_error_t lcm_err;

    assert(device_status_code != 0);

    if (device_status_code != RSE_DEBUG_HAS_BEEN_OPENED_AT_LEAST_ONCE) {
        return TFM_PLAT_ERR_SUCCESS;
    }

    device_status = P_RSE_OTP_HEADER->device_status;

    device_status |= RSE_DEVICE_STATUS_CODE_ENCODE(device_status_code);

    lcm_err = lcm_otp_write(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->device_status),
                            sizeof(device_status), (uint8_t *)&device_status);

    return (enum tfm_plat_err_t)lcm_err;
}
