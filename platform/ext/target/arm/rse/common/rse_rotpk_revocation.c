/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "rse_rotpk_revocation.h"

#include "rse_otp_layout.h"
#include "tfm_plat_nv_counters.h"
#include "tfm_plat_otp.h"
#include "tfm_utils.h"
#include "fatal_error.h"
#include "rse_otp_dev.h"
#include "rse_zero_count_regions.h"

static enum tfm_plat_err_t get_current_rotpk_idx(enum tfm_nv_counter_t counter_id,
                                                 uint32_t *idx_out)
{
    return tfm_plat_read_nv_counter(counter_id, sizeof(*idx_out), (uint8_t *)idx_out);
}

static enum tfm_plat_err_t revoke_rotpks(enum tfm_nv_counter_t counter_id, bool specify_idx,
                                         uint32_t idx_in, size_t rotpk_array_len, bool reinit_otp)
{
    enum tfm_plat_err_t err;
    uint32_t current_revocation_idx;

    err = get_current_rotpk_idx(counter_id, &current_revocation_idx);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (!specify_idx) {
        idx_in = current_revocation_idx + 1;
    }

    if (idx_in <= current_revocation_idx) {
        FATAL_ERR(TFM_PLAT_ERR_ROTPK_REVOCATION_INDEX_NOT_INCREASING);
        return TFM_PLAT_ERR_ROTPK_REVOCATION_INDEX_NOT_INCREASING;
    }

    if (idx_in >= rotpk_array_len) {
        FATAL_ERR(TFM_PLAT_ERR_ROTPK_REVOCATION_INDEX_TOO_LARGE);
        return TFM_PLAT_ERR_ROTPK_REVOCATION_INDEX_TOO_LARGE;
    }

    err = tfm_plat_set_nv_counter(counter_id, idx_in);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (reinit_otp) {
        /* Now reinit the OTP so that it picks up the new ROTPK area */
        err = tfm_plat_otp_init();
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_revoke_cm_rotpks(bool specify_idx, uint32_t new_idx)
{
    return revoke_rotpks(PLAT_NV_COUNTER_CM_ROTPK_REPROVISIONING, specify_idx, new_idx,
                         RSE_OTP_CM_ROTPK_AMOUNT, true);
}

enum tfm_plat_err_t rse_revoke_dm_rotpks(bool specify_idx, uint32_t new_idx)
{
    return revoke_rotpks(PLAT_NV_COUNTER_DM_ROTPK_REPROVISIONING, specify_idx, new_idx,
                         RSE_OTP_DM_ROTPK_AMOUNT, true);
}

static bool is_otp_area_clean(uint32_t otp_offset, size_t size)
{
    for (size_t i = 0; i < (size / sizeof(uint32_t)); i++) {
        if (((volatile uint32_t *)(OTP_BASE_S + otp_offset))[i] != 0) {
            return false;
        }
    }

    return true;
}

enum tfm_plat_err_t rse_update_cm_rotpks(bool specify_idx, uint32_t new_idx, uint32_t policies,
                                         uint8_t *rotpks, size_t rotpks_len)
{
    enum tfm_plat_err_t err;
    enum lcm_error_t lcm_err;

    if (rotpks_len != RSE_OTP_CM_ROTPK_AMOUNT * RSE_OTP_CM_ROTPK_SIZE) {
        FATAL_ERR(TFM_PLAT_ERR_CM_ROTPK_UPDATE_INVALID_SIZE);
        return TFM_PLAT_ERR_CM_ROTPK_UPDATE_INVALID_SIZE;
    }

    /* Only revoke if either the caller has specified a specific
     * index, or the current ROTPK is provisioned. If not, we are able to
     * write to the current ROTPK array without revoking
     */
    if (specify_idx || (IS_RSE_OTP_AREA_VALID(CM_ROTPK) && (P_RSE_OTP_CM_ROTPK->zero_count != 0))) {
        err = revoke_rotpks(PLAT_NV_COUNTER_CM_ROTPK_REPROVISIONING, specify_idx, new_idx,
                            RSE_OTP_CM_ROTPK_AMOUNT, false);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }
    }

    err = get_current_rotpk_idx(PLAT_NV_COUNTER_CM_ROTPK_REPROVISIONING, &new_idx);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    /* We expect the current CM ROTPK area not to be valid as that indicates that no ROTPKs
     * in this area have yet been written. If they have, we cannot overwrite them */
    if (!is_otp_area_clean(OTP_OFFSET(P_RSE_OTP_CM->rotpk_areas[new_idx]),
                           sizeof(P_RSE_OTP_CM->rotpk_areas[new_idx]))) {
        FATAL_ERR(TFM_PLAT_ERR_CM_ROTPK_UPDATE_INVALID_AREA);
        return TFM_PLAT_ERR_CM_ROTPK_UPDATE_INVALID_AREA;
    }

    const struct lcm_otp_write_req_t write_reqs[] = {
        {
            .offset = OTP_OFFSET(P_RSE_OTP_CM->rotpk_areas[new_idx].cm_rotpk_policies),
            .len = sizeof(policies),
            .buf = (const uint8_t *)&policies,
        },
        {
            .offset = OTP_OFFSET(P_RSE_OTP_CM->rotpk_areas[new_idx].rotpk),
            .len = rotpks_len,
            .buf = rotpks,
        },
    };

    lcm_err = lcm_otp_batch_write(&LCM_DEV_S, write_reqs, ARRAY_SIZE(write_reqs));
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    err = rse_zc_region_write_zero_count(ZC_OTP_CM_ROTPK_AREA_R0 + new_idx);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    /* Now reinit the OTP so that it picks up new keys */
    return tfm_plat_otp_init();
}

enum tfm_plat_err_t rse_update_dm_rotpks(bool specify_idx, uint32_t new_idx, bool allow_revocation,
                                         uint32_t policies, uint8_t *rotpks, size_t rotpks_len)
{
    enum tfm_plat_err_t err;
    enum lcm_error_t lcm_err;

    if (rotpks_len != RSE_OTP_DM_ROTPK_AMOUNT * RSE_OTP_DM_ROTPK_SIZE) {
        FATAL_ERR(TFM_PLAT_ERR_DM_ROTPK_UPDATE_INVALID_SIZE);
        return TFM_PLAT_ERR_DM_ROTPK_UPDATE_INVALID_SIZE;
    }

    /* Only revoke if either the caller has specified a specific
     * index, or the current ROTPK is provisioned. If not, we are able to
     * write to the current ROTPK array without revoking
     */
    if (specify_idx || (IS_RSE_OTP_AREA_VALID(DM_ROTPK) && (P_RSE_OTP_DM_ROTPK->zero_count != 0))) {
        if (!allow_revocation) {
            FATAL_ERR(TFM_PLAT_ERR_DM_ROTPK_UPDATE_REVOCATION_NOT_PERMITTED);
            return TFM_PLAT_ERR_DM_ROTPK_UPDATE_REVOCATION_NOT_PERMITTED;
        }

        err = revoke_rotpks(PLAT_NV_COUNTER_DM_ROTPK_REPROVISIONING, specify_idx, new_idx,
                            RSE_OTP_DM_ROTPK_AMOUNT, false);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }
    }

    err = get_current_rotpk_idx(PLAT_NV_COUNTER_DM_ROTPK_REPROVISIONING, &new_idx);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    /* We expect the current DM ROTPK area not to be valid as that indicates that no ROTPKs
     * in this area have yet been written. If they have, we cannot overwrite them */
    if (!is_otp_area_clean(OTP_OFFSET(P_RSE_OTP_DM->rotpk_areas[new_idx]),
                           sizeof(P_RSE_OTP_DM->rotpk_areas[new_idx]))) {
        FATAL_ERR(TFM_PLAT_ERR_DM_ROTPK_UPDATE_INVALID_AREA);
        return TFM_PLAT_ERR_DM_ROTPK_UPDATE_INVALID_AREA;
    }

    const struct lcm_otp_write_req_t write_reqs[] = {
        {
            .offset = OTP_OFFSET(P_RSE_OTP_DM->rotpk_areas[new_idx].dm_rotpk_policies),
            .len = sizeof(policies),
            .buf = (const uint8_t *)&policies,
        },
        {
            .offset = OTP_OFFSET(P_RSE_OTP_DM->rotpk_areas[new_idx].rotpk),
            .len = rotpks_len,
            .buf = rotpks,
        },
    };

    lcm_err = lcm_otp_batch_write(&LCM_DEV_S, write_reqs, ARRAY_SIZE(write_reqs));
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    err = rse_zc_region_write_zero_count(ZC_OTP_DM_ROTPK_AREA_R0 + new_idx);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    /* Now reinit the OTP so that it picks up new keys */
    return tfm_plat_otp_init();
}
