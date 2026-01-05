/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#include "rse_soc_uid.h"

#include "platform_error_codes.h"
#include "rse_zero_count.h"
#include "rse_otp_dev.h"
#include "cc3xx_rng.h"
#include "device_definition.h"
#include "fatal_error.h"

#include <string.h>

#ifdef RSE_OTP_HAS_SOC_AREA

enum tfm_plat_err_t rse_soc_uid_is_generated(bool *generated)
{
    uint32_t all_zero_uid[sizeof(P_RSE_OTP_SOC->soc_id_area.unique_id) / sizeof(uint32_t)] = {0};

    for (uint32_t idx = 0; idx < sizeof(all_zero_uid) / sizeof(uint32_t); idx++) {
        if (all_zero_uid[idx] != ((uint32_t *)P_RSE_OTP_SOC->soc_id_area.unique_id)[idx]) {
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
    uint8_t soc_uid[sizeof(P_RSE_OTP_SOC->soc_id_area.unique_id)];
    cc3xx_err_t cc_err;
    enum lcm_error_t lcm_err;
    bool soc_uid_generated;

    plat_err = rse_soc_uid_is_generated(&soc_uid_generated);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    if (soc_uid_generated) {
        return TFM_PLAT_ERR_SOC_UID_ALREADY_GENERATED;
    }

    /* FixMe: By moving to PSA Crypto APIs here we could be using a unified HAL */
    cc_err = cc3xx_lowlevel_rng_get_random(soc_uid, sizeof(soc_uid),
                                           CC3XX_RNG_DRBG);
    if (cc_err != CC3XX_ERR_SUCCESS) {
        return (enum tfm_plat_err_t)cc_err;
    }

    lcm_err = lcm_otp_write(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_SOC->soc_id_area.unique_id),
                            sizeof(P_RSE_OTP_SOC->soc_id_area.unique_id), (uint8_t *)&soc_uid);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    return rse_lock_soc_uid();
}

enum tfm_plat_err_t rse_lock_soc_uid(void)
{
    enum tfm_plat_err_t err;
    uint32_t zero_count;
    bool soc_uid_generated;

    err = rse_soc_uid_is_generated(&soc_uid_generated);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (!soc_uid_generated) {
        FATAL_ERR(TFM_PLAT_ERR_SOC_UID_NOT_GENERATED);
        return TFM_PLAT_ERR_SOC_UID_NOT_GENERATED;
    }

    if (P_RSE_OTP_SOC->soc_id_area.zero_count_unique_id == 0) {
        err = rse_count_zero_bits((uint8_t *)&P_RSE_OTP_SOC->soc_id_area.unique_id,
                                  sizeof(P_RSE_OTP_SOC->soc_id_area.unique_id),
                                  &zero_count);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        return (enum tfm_plat_err_t)lcm_otp_write(&LCM_DEV_S,
                                                  OTP_OFFSET(P_RSE_OTP_SOC->soc_id_area.zero_count_unique_id),
                                                  sizeof(zero_count),
                                                  (uint8_t *)&zero_count);
    } else {
        return rse_check_zero_bit_count((uint8_t *)&P_RSE_OTP_SOC->soc_id_area.unique_id,
                                        sizeof(P_RSE_OTP_SOC->soc_id_area.unique_id),
                                        P_RSE_OTP_SOC->soc_id_area.zero_count_unique_id);
    }
}

#else /* !RSE_OTP_HAS_SOC_AREA */

enum tfm_plat_err_t rse_soc_uid_is_generated(bool *generated)
{
    *generated = false;
    return TFM_PLAT_ERR_SOC_UID_NOT_SUPPORTED;
}

enum tfm_plat_err_t rse_generate_soc_uid(void)
{
    return TFM_PLAT_ERR_SOC_UID_NOT_SUPPORTED;
}

enum tfm_plat_err_t rse_lock_soc_uid(void)
{
    return TFM_PLAT_ERR_SOC_UID_NOT_SUPPORTED;
}

#endif /* RSE_OTP_HAS_SOC_AREA */
