/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "tfm_plat_otp.h"
#include "rse_provisioning_values.h"
#include "device_definition.h"
#include "rse_kmu_keys.h"
#include "rse_otp_dev.h"
#include "region_defs.h"
#include "tfm_log.h"
#include "rse_provisioning_blob_library.h"
#include "rse_provisioning_message_handler.h"
#include "rse_zero_count_regions.h"

#include <stddef.h>

/* Non secret provisioning values are placed directly after the
 * blob code DATA section
 */
extern uint32_t Image$$DATA$$Limit[];

#ifndef RSE_COMBINED_PROVISIONING_BUNDLES
static struct rse_non_secret_dm_provisioning_values_t *values =
    (struct rse_non_secret_dm_provisioning_values_t *)Image$$DATA$$Limit;

static const struct rse_secret_dm_provisioning_values_t
    *secret_values = (const struct rse_secret_dm_provisioning_values_t *)
        PROVISIONING_BUNDLE_VALUES_START;

/* This is a stub to make the linker happy */
void __Vectors(){}
#else
static struct rse_non_secret_dm_provisioning_values_t *values =
    &((struct rse_non_secret_combined_provisioning_values_t *)Image$$DATA$$Limit)->dm;

static const struct rse_secret_dm_provisioning_values_t
    *secret_values = &((const struct rse_secret_combined_provisioning_values_t *)
                           PROVISIONING_BUNDLE_VALUES_START)
                          ->dm;
#endif /* RSE_COMBINED_PROVISIONING_BUNDLES */

#ifndef RSE_COMBINED_PROVISIONING_BUNDLES
__attribute__((section("DO_PROVISION"))) enum tfm_plat_err_t do_provision(void) {
#else
enum tfm_plat_err_t do_dm_provision(void) {
#endif
    enum tfm_plat_err_t err;
    uint32_t generated_key_buf[32 / sizeof(uint32_t)];
    uint32_t dm_area_offset;
    uint32_t dm_secret_keys_offset;
    uint32_t dm_rotpk_areas_offset;
#ifdef OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE
    uint32_t zero_count;
#endif

    INFO("Generating DM authentication key seed\n");
    err = rse_blob_generate_random_key((uint8_t *)generated_key_buf, sizeof(generated_key_buf));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = (enum tfm_plat_err_t)lcm_otp_write(
        &LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->lcm_hardware_area.kp_dm),
        sizeof(generated_key_buf), (uint8_t *)generated_key_buf);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifdef RSE_OTP_AREA_AUTHENTICATION
    const uint8_t key_label[] = "DM_OTP_AREA_AUTHENTICATION_KEY_DERIVATION";

    err = rse_setup_otp_area_authentication_key_from_seed(
        RSE_KMU_SLOT_DM_OTP_AREA_AUTHENTICATION_KEY, key_label, sizeof(key_label),
        generated_key_buf, sizeof(generated_key_buf));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* RSE_OTP_AREA_AUTHENTICATION */

    /* The OTP system hasn't got the area_infos set up yet, so this has to
     * bypass the OTP HAL and directly use the LCM.
     */
#ifdef OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE
    INFO("Writing DM area info\n");
    err = (enum tfm_plat_err_t)lcm_otp_write(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->dm_area_info),
                                             sizeof(values->dm_area_info),
                                             (uint8_t *)&values->dm_area_info);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
    err = rse_zc_region_write_zero_count(ZC_OTP_HEADER_DM_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#ifdef RSE_OTP_HAS_DYNAMIC_AREA
    INFO("Writing dynamic area info\n");
    err = (enum tfm_plat_err_t)lcm_otp_write(
        &LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->dynamic_area_info),
        sizeof(values->dynamic_area_info), (uint8_t *)&values->dynamic_area_info);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
    err = rse_zc_region_write_zero_count(ZC_OTP_HEADER_DYNAMIC_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* RSE_OTP_HAS_DYNAMIC_AREA */
#endif /* OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE */

#ifdef OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE
    dm_area_offset = OTP_AREA_OFFSET_FROM_VALUES(values, dm);
#else
    dm_area_offset = OTP_OFFSET(*P_RSE_OTP_DM);
#endif

    dm_secret_keys_offset = dm_area_offset + offsetof(struct rse_otp_dm_area_t, secret_keys);
    dm_rotpk_areas_offset = dm_area_offset + offsetof(struct rse_otp_dm_area_t, rotpk_areas);

    if (sizeof(values->dm) != dm_area_info.size) {
        return TFM_PLAT_ERR_DM_PROVISIONING_INVALID_DM_AREA_SIZE;
    }

    if (sizeof(secret_values->secret_keys) != 0) {
        INFO("Generating DM key encryption key\n");
        err = rse_blob_generate_random_key((uint8_t *)generated_key_buf, sizeof(generated_key_buf));
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        err = (enum tfm_plat_err_t)lcm_otp_write(
            &LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->lcm_hardware_area.kce_dm),
            sizeof(generated_key_buf), (uint8_t *)generated_key_buf);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        INFO("Encrypting DM secret keys\n");
        err = rse_blob_encrypt_area(
            (const uint8_t *)&secret_values->secret_keys, sizeof(secret_values->secret_keys),
            (uint8_t *)&values->dm.secret_keys, sizeof(values->dm.secret_keys),
            dm_secret_keys_offset, (const uint8_t *)generated_key_buf, sizeof(generated_key_buf));
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }
    }

    INFO("Writing DM provisioning values\n");
    err = (enum tfm_plat_err_t)lcm_otp_write(&LCM_DEV_S, dm_area_offset,
                                             sizeof(values->dm) - sizeof(values->dm.rotpk_areas),
                                             (uint8_t *)&values->dm);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = rse_zc_region_write_zero_count(ZC_OTP_DM_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifndef RSE_NON_ENDORSED_DM_PROVISIONING
    for (uint32_t idx = 0; idx < RSE_OTP_DM_ROTPK_MAX_REVOCATIONS + 1; idx++) {
        err = rse_blob_check_area_is_empty((uint8_t *)&values->dm.rotpk_areas[idx],
                                           sizeof(values->dm.rotpk_areas[idx]));
        if (err == TFM_PLAT_ERR_SUCCESS) {
            continue;
        }

        INFO("Writing DM ROTPK values\n");
        err = (enum tfm_plat_err_t)lcm_otp_write(
            &LCM_DEV_S, dm_rotpk_areas_offset + idx * sizeof(values->dm.rotpk_areas[idx]),
            sizeof(values->dm.rotpk_areas[idx]), (uint8_t *)&values->dm.rotpk_areas[idx]);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        err = rse_zc_region_write_zero_count(ZC_OTP_DM_ROTPK_AREA_R0 + idx);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }
    }
#else
    (void)dm_rotpk_areas_offset;
#endif /* RSE_NON_ENDORSED_DM_PROVISIONING */

    message_handling_status_report_continue(
        PROVISIONING_REPORT_STEP_MANDATORY_EARLY_DM_PROVISIONING);

    INFO("Transitioning to SE LCS\n");
    err = (enum tfm_plat_err_t)lcm_set_lcs(&LCM_DEV_S, LCM_LCS_SE, 0);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    message_provisioning_finished(PROVISIONING_REPORT_STEP_RUN_BLOB);

    return err;
}
