/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_OTP_CONFIG_H__
#define __RSE_OTP_CONFIG_H__

#include "rse_nv_counter_config.h"

#define RSE_OTP_CM_ROTPK_AMOUNT              4
#define RSE_OTP_CM_ROTPK_MAX_REVOCATIONS     3

#define RSE_OTP_DM_ROTPK_AMOUNT              4
#define RSE_OTP_DM_ROTPK_MAX_REVOCATIONS     7

#define RSE_OTP_RESERVED_COUNTER_BYTES       0

#define RSE_OTP_NV_COUNTERS_BANK_0_MAX_VALUE 256
#define RSE_OTP_NV_COUNTERS_BANK_0_AMOUNT    RSE_NV_COUNTER_AMOUNT

#ifndef INTERNAL_FLASH_AVAILABLE /* ITS aliasing */
#define RSE_OTP_NV_COUNTERS_BANK_1_MAX_VALUE 768
#else
#define RSE_OTP_NV_COUNTERS_BANK_1_MAX_VALUE 256
#endif
#define RSE_OTP_NV_COUNTERS_BANK_1_AMOUNT    \
    (RSE_NV_COUNTER_PS_AMOUNT * RSE_NV_COUNTER_PS_LENGTH_MULTIPLIER)

#define RSE_OTP_NV_COUNTERS_BANK_2_MAX_VALUE 0
#define RSE_OTP_NV_COUNTERS_BANK_2_AMOUNT    0

#define RSE_OTP_NV_COUNTERS_BANK_3_MAX_VALUE 0
#define RSE_OTP_NV_COUNTERS_BANK_3_AMOUNT    0

#include "../default_base/rse_otp_base_config_rse_1_6.h"

#endif /* __RSE_OTP_CONFIG_H__ */
