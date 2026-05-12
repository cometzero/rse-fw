/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "rse_security_state.h"

#include "device_definition.h"
#include "fatal_error.h"
#include "kmu_drv.h"
#include "lcm_drv.h"
#include "rse_debug_config.h"
#include "rse_otp_dev.h"

static bool software_insecure_state;

enum tfm_plat_err_t rse_should_use_test_rotpks(bool *use_test_rotpks)
{
    enum lcm_error_t lcm_err;
    enum lcm_bool_t sp_enabled;
#ifndef RSE_OTP_HAS_SECURE_BOOT_PROPERTIES
    enum tfm_plat_err_t plat_err;
    bool secure_state;
#endif /* !RSE_OTP_HAS_SECURE_BOOT_PROPERTIES */

    if (use_test_rotpks == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_SHOULD_USE_TEST_ROTPKS_INVALID_INPUT);
        return TFM_PLAT_ERR_SHOULD_USE_TEST_ROTPKS_INVALID_INPUT;
    }

    lcm_err = lcm_get_sp_enabled(&LCM_DEV_S, &sp_enabled);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    if (sp_enabled == LCM_TRUE) {
        *use_test_rotpks = false;
        return TFM_PLAT_ERR_SUCCESS;
    }

#ifdef RSE_OTP_HAS_SECURE_BOOT_PROPERTIES
    *use_test_rotpks = (P_RSE_OTP_HEADER->secure_boot_properties &
                        RSE_SECURE_BOOT_PROPERTIES_SBE_ENABLE_MASK) == 0U;
#else
    plat_err = rse_is_in_secure_state(&secure_state);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    *use_test_rotpks = !secure_state;
#endif /* RSE_OTP_HAS_SECURE_BOOT_PROPERTIES */

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_enter_insecure_state(void)
{
    enum lcm_error_t lcm_err;
    enum lcm_bool_t sp_enabled;
    enum kmu_error_t kmu_err;

    if (software_insecure_state) {
        return TFM_PLAT_ERR_SUCCESS;
    }

    lcm_err = lcm_get_sp_enabled(&LCM_DEV_S, &sp_enabled);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    if (sp_enabled == LCM_TRUE) {
        FATAL_ERR(TFM_PLAT_ERR_ENTER_INSECURE_STATE_SP_ENABLED);
        return TFM_PLAT_ERR_ENTER_INSECURE_STATE_SP_ENABLED;
    }

    kmu_err = kmu_invalidate_hardware_keys(&KMU_DEV_S);
    if ((kmu_err != KMU_ERROR_NONE) && (kmu_err != KMU_ERROR_SLOT_INVALIDATED)) {
        return (enum tfm_plat_err_t)kmu_err;
    }

    software_insecure_state = true;

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_is_in_secure_state(bool *secure_state)
{
    enum lcm_error_t lcm_err;
    enum lcm_bool_t sp_enabled;
    uint32_t dcu_state[LCM_DCU_WIDTH_IN_BYTES / sizeof(uint32_t)];
    const uint32_t
        rse_debug_mask[LCM_DCU_WIDTH_IN_BYTES / sizeof(uint32_t)] = RSE_DEBUG_CONFIG_RSE_DEBUG_MASK;
    enum lcm_tp_mode_t tp_mode;
    enum lcm_lcs_t lcs;
    bool rse_debug_enabled = false;

    if (secure_state == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_IS_IN_SECURE_STATE_NULL);
        return TFM_PLAT_ERR_IS_IN_SECURE_STATE_NULL;
    }

    lcm_err = lcm_get_sp_enabled(&LCM_DEV_S, &sp_enabled);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    lcm_err = lcm_dcu_get_enabled(&LCM_DEV_S, (uint8_t *)dcu_state);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    for (uint32_t idx = 0; idx < sizeof(dcu_state) / sizeof(dcu_state[0]); idx++) {
        if ((dcu_state[idx] & rse_debug_mask[idx]) != 0) {
            rse_debug_enabled = true;
            break;
        }
    }

    lcm_err = lcm_get_tp_mode(&LCM_DEV_S, &tp_mode);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    *secure_state = !rse_debug_enabled && !software_insecure_state &&
                    (tp_mode == LCM_TP_MODE_PCI) &&
                    ((lcs == LCM_LCS_SE) || (sp_enabled == LCM_TRUE));

    return TFM_PLAT_ERR_SUCCESS;
}
