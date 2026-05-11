/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#include <string.h>

#include "rse_soc_uid.h"
#include "platform_error_codes.h"
#include "rse_zero_count.h"
#include "rse_otp_dev.h"
#include "rse_persistent_data.h"
#include "psa/crypto.h"
#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
#include "dcsu_drv.h"
#endif /* RSE_ENABLE_DCSU_PROVISIONING_COMMS */
#include "device_definition.h"
#include "fatal_error.h"
#include "lcm_drv.h"
#include "tfm_hal_platform.h"

#if defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
#define RSE_SOC_UID_GENERATION_REQUEST_COOKIE (0x50C01D00)

static inline void flush_soc_uid_generation_request_state(void)
{
    SCB_CleanDCache_by_Addr((void *)RSE_PERSISTENT_DATA, sizeof(*RSE_PERSISTENT_DATA));
    __DSB();
}

static inline bool is_soc_uid_generation_after_reset_requested(void)
{
    return RSE_PERSISTENT_DATA->bl1_data.soc_uid_generation_request_cookie ==
           RSE_SOC_UID_GENERATION_REQUEST_COOKIE;
}

static inline void clear_soc_uid_generation_after_reset_request(void)
{
    RSE_PERSISTENT_DATA->bl1_data.soc_uid_generation_request_cookie = 0;
}

#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
static inline enum dcsu_rx_msg_response_t soc_uid_generation_err_to_dcsu_resp(uint32_t err)
{
    switch (err) {
    case TFM_PLAT_ERR_SUCCESS:
        return DCSU_RX_MSG_RESP_SUCCESS;
    case TFM_PLAT_ERR_SOC_UID_LOCK_UID_NOT_GENERATED:
    case TFM_PLAT_ERR_COD_SOC_UID_NOT_GENERATED:
        return DCSU_RX_MSG_RESP_GENERATE_SOC_UNIQUE_ID_NI;
    case TFM_PLAT_ERR_SOC_UID_GENERATE_ALREADY_GENERATED:
    case TFM_PLAT_ERR_SOC_UID_REQUEST_AFTER_RESET_ALREADY_GENERATED:
    case LCM_ERROR_OTP_WRITE_INVALID_WRITE:
        return DCSU_RX_MSG_RESP_OTP_ALREADY_WRITTEN;
    case LCM_ERROR_OTP_WRITE_HW_KEY_VERIFY_FAIL:
    case LCM_ERROR_OTP_WRITE_NO_HW_KEY_VERIFY_FAIL:
        return DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
    case LCM_ERROR_OTP_WRITE_INVALID_ALIGNMENT:
        return DCSU_RX_MSG_RESP_TOO_LARGE_OFFSET_PARAM;
    case TFM_PLAT_ERR_SOC_UID_IS_GENERATED_NOT_SUPPORTED:
    case TFM_PLAT_ERR_SOC_UID_GENERATE_NOT_SUPPORTED:
    case TFM_PLAT_ERR_SOC_UID_REQUEST_AFTER_RESET_NOT_SUPPORTED:
        return DCSU_RX_MSG_RESP_INVALID_COMMAND;
    default:
        return DCSU_RX_MSG_RESP_GENERIC_ERROR;
    }
}

static enum tfm_plat_err_t respond_to_deferred_soc_uid_generation_request(enum tfm_plat_err_t err)
{
    enum dcsu_error_t dcsu_err;
    dcsu_err = dcsu_respond_to_rx_command(&DCSU_DEV_S, DCSU_RX_COMMAND_GENERATE_SOC_UNIQUE_ID,
                                          soc_uid_generation_err_to_dcsu_resp(err));
    return (enum tfm_plat_err_t)dcsu_err;
}
#endif /* RSE_ENABLE_DCSU_PROVISIONING_COMMS */

enum tfm_plat_err_t rse_handle_soc_uid_generation_after_reset(void)
{
    enum tfm_plat_err_t err;
    enum lcm_error_t lcm_err;
    enum lcm_bool_t sp_enabled;

    if (!is_soc_uid_generation_after_reset_requested()) {
        return TFM_PLAT_ERR_SUCCESS;
    }

    clear_soc_uid_generation_after_reset_request();
    flush_soc_uid_generation_request_state();

    lcm_err = lcm_get_sp_enabled(&LCM_DEV_S, &sp_enabled);
    if (lcm_err != LCM_ERROR_NONE) {
        err = (enum tfm_plat_err_t)lcm_err;
    } else if (sp_enabled != LCM_TRUE) {
        err = TFM_PLAT_ERR_PROVISIONING_INVALID_SP_MODE;
    } else {
        err = rse_generate_soc_uid();
    }

#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
    {
        enum tfm_plat_err_t dcsu_err;

        dcsu_err = respond_to_deferred_soc_uid_generation_request(err);
        if (dcsu_err != TFM_PLAT_ERR_SUCCESS) {
            return dcsu_err;
        }
    }
#endif /* RSE_ENABLE_DCSU_PROVISIONING_COMMS */

    return err == TFM_PLAT_ERR_SOC_UID_GENERATE_ALREADY_GENERATED ? TFM_PLAT_ERR_SUCCESS : err;
}

static enum tfm_plat_err_t rse_lock_soc_uid(void)
{
    enum tfm_plat_err_t err;
    uint32_t zero_count;
    bool soc_uid_generated;

#ifdef RSE_OTP_HAS_SOC_AREA
    if (!P_RSE_OTP_SOC_IS_VALID) {
        FATAL_ERR(TFM_PLAT_ERR_COD_SOC_AREA_NOT_VALID);
        return TFM_PLAT_ERR_COD_SOC_AREA_NOT_VALID;
    }
#endif /* RSE_OTP_HAS_SOC_AREA */

    err = rse_soc_uid_is_generated(&soc_uid_generated);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (!soc_uid_generated) {
        FATAL_ERR(TFM_PLAT_ERR_SOC_UID_LOCK_UID_NOT_GENERATED);
        return TFM_PLAT_ERR_SOC_UID_LOCK_UID_NOT_GENERATED;
    }

    if (P_RSE_OTP_SOC_ID->zero_count_unique_id == 0) {
        err = rse_count_zero_bits((uint8_t *)&P_RSE_OTP_SOC_ID->unique_id,
                                  sizeof(P_RSE_OTP_SOC_ID->unique_id), &zero_count);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        return (enum tfm_plat_err_t)lcm_otp_write(
            &LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_SOC_ID->zero_count_unique_id), sizeof(zero_count),
            (uint8_t *)&zero_count);
    } else {
        return rse_check_zero_bit_count((uint8_t *)&P_RSE_OTP_SOC_ID->unique_id,
                                        sizeof(P_RSE_OTP_SOC_ID->unique_id),
                                        P_RSE_OTP_SOC_ID->zero_count_unique_id);
    }
}

enum tfm_plat_err_t rse_soc_uid_is_generated(bool *generated)
{
    for (uint32_t idx = 0; idx < sizeof(P_RSE_OTP_SOC_ID->unique_id) / sizeof(uint32_t); idx++) {
        if (0x0UL != ((uint32_t *)P_RSE_OTP_SOC_ID->unique_id)[idx]) {
            *generated = true;
            return TFM_PLAT_ERR_SUCCESS;
        }
    }

    *generated = false;
    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_generate_soc_uid(void)
{
    enum tfm_plat_err_t plat_err;
    uint8_t soc_uid[sizeof(P_RSE_OTP_SOC_ID->unique_id)];
    psa_status_t status;
    enum lcm_error_t lcm_err;
    bool soc_uid_generated;

    plat_err = rse_soc_uid_is_generated(&soc_uid_generated);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    if (soc_uid_generated) {
        NONFATAL_ERR(TFM_PLAT_ERR_SOC_UID_GENERATE_ALREADY_GENERATED);
        return TFM_PLAT_ERR_SOC_UID_GENERATE_ALREADY_GENERATED;
    }

    status = psa_generate_random(soc_uid, sizeof(soc_uid));
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_SOC_UID_GENERATE_RANDOM_FAILED);
        return TFM_PLAT_ERR_SOC_UID_GENERATE_RANDOM_FAILED;
    }

    lcm_err = lcm_otp_write(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_SOC_ID->unique_id),
                            sizeof(P_RSE_OTP_SOC_ID->unique_id), (uint8_t *)&soc_uid);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    return rse_lock_soc_uid();
}

enum tfm_plat_err_t rse_request_soc_uid_generation_after_reset(void)
{
    enum tfm_plat_err_t plat_err;
    enum lcm_error_t lcm_err;
    enum lcm_bool_t sp_enabled;
    bool soc_uid_generated;

    plat_err = rse_soc_uid_is_generated(&soc_uid_generated);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    if (soc_uid_generated) {
        NONFATAL_ERR(TFM_PLAT_ERR_SOC_UID_REQUEST_AFTER_RESET_ALREADY_GENERATED);
        return TFM_PLAT_ERR_SOC_UID_REQUEST_AFTER_RESET_ALREADY_GENERATED;
    }

    lcm_err = lcm_get_sp_enabled(&LCM_DEV_S, &sp_enabled);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    RSE_PERSISTENT_DATA->bl1_data.soc_uid_generation_request_cookie =
        RSE_SOC_UID_GENERATION_REQUEST_COOKIE;

    /*
     * The secure provisioning transition may reset the device without going
     * through tfm_hal_system_reset(), so flush retained state explicitly.
     */
    flush_soc_uid_generation_request_state();

    if (sp_enabled != LCM_TRUE) {
        lcm_err = lcm_set_sp_enabled(&LCM_DEV_S);
        if (lcm_err != LCM_ERROR_NONE) {
            clear_soc_uid_generation_after_reset_request();
            flush_soc_uid_generation_request_state();
            return (enum tfm_plat_err_t)lcm_err;
        }
    }

    tfm_hal_system_reset(TFM_PLAT_SWSYN_DEFAULT);
}
#else /* !(RSE_OTP_HAS_SOC_AREA || RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER) */
enum tfm_plat_err_t rse_soc_uid_is_generated(bool *generated)
{
    *generated = false;
    NONFATAL_ERR(TFM_PLAT_ERR_SOC_UID_IS_GENERATED_NOT_SUPPORTED);
    return TFM_PLAT_ERR_SOC_UID_IS_GENERATED_NOT_SUPPORTED;
}

enum tfm_plat_err_t rse_generate_soc_uid(void)
{
    NONFATAL_ERR(TFM_PLAT_ERR_SOC_UID_GENERATE_NOT_SUPPORTED);
    return TFM_PLAT_ERR_SOC_UID_GENERATE_NOT_SUPPORTED;
}

enum tfm_plat_err_t rse_request_soc_uid_generation_after_reset(void)
{
    NONFATAL_ERR(TFM_PLAT_ERR_SOC_UID_REQUEST_AFTER_RESET_NOT_SUPPORTED);
    return TFM_PLAT_ERR_SOC_UID_REQUEST_AFTER_RESET_NOT_SUPPORTED;
}

enum tfm_plat_err_t rse_handle_soc_uid_generation_after_reset(void)
{
    return TFM_PLAT_ERR_SUCCESS;
}
#endif /* RSE_OTP_HAS_SOC_AREA || RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER */
