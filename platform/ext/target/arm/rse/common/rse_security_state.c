/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "rse_security_state.h"

#include "device_definition.h"

bool rse_is_in_secure_state(void)
{
    enum lcm_tp_mode_t tp_mode;
    enum lcm_lcs_t lcs;
    enum lcm_bool_t sp_enabled;

    if (lcm_get_tp_mode(&LCM_DEV_S, &tp_mode) != LCM_ERROR_NONE) {
        return true;
    }

    if (lcm_get_lcs(&LCM_DEV_S, &lcs) != LCM_ERROR_NONE) {
        return true;
    }

    if (lcm_get_sp_enabled(&LCM_DEV_S, &sp_enabled) != LCM_ERROR_NONE) {
        return true;
    }

    return (tp_mode != LCM_TP_MODE_TCI) &&
           ((lcs == LCM_LCS_SE) || (sp_enabled == LCM_TRUE));
}
