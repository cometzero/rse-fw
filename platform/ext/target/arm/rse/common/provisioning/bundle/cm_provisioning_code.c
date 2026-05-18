/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */
#include "device_definition.h"
#include "rse_kmu_keys.h"
#include "rse_otp_dev.h"
#include "rse_device_status.h"
#include "rse_provisioning_blob_library.h"
#include "rse_provisioning_message_handler.h"
#include "rse_provisioning_values.h"
#include "region_defs.h"
#include "rse_zero_count_regions.h"
#include "tfm_log.h"
#include "tfm_plat_nv_counters.h"

#include <stddef.h>

/* Non secret provisioning values are placed directly after the
 * blob code DATA section
 */
extern uint32_t Image$$DATA$$Limit[];

#ifndef RSE_COMBINED_PROVISIONING_BUNDLES
static struct rse_non_secret_cm_provisioning_values_t *values =
    (struct rse_non_secret_cm_provisioning_values_t *)Image$$DATA$$Limit;

static const struct rse_secret_cm_provisioning_values_t *secret_values =
    (const struct rse_secret_cm_provisioning_values_t *)PROVISIONING_BUNDLE_VALUES_START;

/* This is a stub to make the linker happy */
void __Vectors(){}
#else
static struct rse_non_secret_cm_provisioning_values_t *values =
    &((struct rse_non_secret_combined_provisioning_values_t *)Image$$DATA$$Limit)->cm;

static const struct rse_secret_cm_provisioning_values_t *secret_values =
    &((const struct rse_secret_combined_provisioning_values_t *)PROVISIONING_BUNDLE_VALUES_START)->cm;
#endif /* RSE_COMBINED_PROVISIONING_BUNDLES */

/*
 * The maximum possible value for the KRTL usage counter is 64. As per the current CC3XX
 * driver implementation, a key derivation reads from KRTL three times per derivation.
 * This define sets the acceptable number of derivations using KRTL to 2, i.e. sets the upper
 * limit of usages to 6 (2 x 3 reads each). And any CM provisoning on a chip with more than
 * this acceptable limit should raise an error. Platforms can override this value.
 *
 * Ideally, CM provisioning should be done on a chip with KRTL usage as zero.
 */
#ifndef RSE_ACCEPTABLE_MAX_KRTL_USAGE_VALUE
#define RSE_ACCEPTABLE_MAX_KRTL_USAGE_VALUE (6)
#endif /* RSE_ACCEPTABLE_MAX_KRTL_USAGE_VALUE */

#ifndef RSE_COMBINED_PROVISIONING_BUNDLES
__attribute__((section("DO_PROVISION"))) enum tfm_plat_err_t do_provision(void) {
#else
enum tfm_plat_err_t do_cm_provision(void) {
#endif
    enum tfm_plat_err_t err;
    struct rse_otp_area_info_t bl1_patch_area_info;
    uint32_t generated_key_buf[32 / sizeof(uint32_t)];
    uint32_t krtl_usage_counter;

    if (P_RSE_OTP_HEADER->device_status != 0) {
        rse_update_device_status(RSE_CAN_NEVER_BOOT_DUE_TO_OTP_MODIFIED_BEFORE_CM_PROVISIONING);
        return TFM_PLAT_ERR_PROVISIONING_DEVICE_STATUS_TAMPERING_DETECTED;
    }

    err = rse_blob_check_area_is_empty(
        (uint8_t *)(OTP_BASE_S + OTP_AREA_OFFSET_FROM_VALUES(values, cm)),
        OTP_AREA_SIZE_FROM_VALUES(values, cm));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        rse_update_device_status(RSE_CAN_NEVER_BOOT_DUE_TO_OTP_MODIFIED_BEFORE_CM_PROVISIONING);
        return TFM_PLAT_ERR_PROVISIONING_CM_TAMPERING_DETECTED;
    }

#ifdef RSE_HAS_CALIPTRA
    err = rse_blob_check_area_is_empty((uint8_t *)OTP_CALIPTRA_BASE_S,
                                       sizeof(values->caliptra));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        rse_update_device_status(RSE_CAN_NEVER_BOOT_DUE_TO_OTP_MODIFIED_BEFORE_CM_PROVISIONING);
        return TFM_PLAT_ERR_PROVISIONING_CM_TAMPERING_DETECTED;
    }
#endif /* RSE_OTP_HAS_CALIPTRA */

    /* Check the KRTL usage counter value against the acceptable range */
    err = tfm_plat_read_nv_counter(PLAT_NV_COUNTER_KRTL_USAGE,
                                   sizeof(krtl_usage_counter),
                                   (uint8_t *)&krtl_usage_counter);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (krtl_usage_counter > RSE_ACCEPTABLE_MAX_KRTL_USAGE_VALUE) {
        ERROR("KRTL Usage counter %d above the limit of %d\r\n",
                krtl_usage_counter, RSE_ACCEPTABLE_MAX_KRTL_USAGE_VALUE);
        return TFM_PLAT_ERR_SET_OTP_COUNTER_MAX_VALUE;
    }

    INFO("Provisioning GUK\n");
    err = (enum tfm_plat_err_t)lcm_otp_write(&LCM_DEV_S,
                                             OTP_OFFSET(P_RSE_OTP_HEADER->lcm_hardware_area.guk),
                                             sizeof(secret_values->guk), secret_values->guk);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    INFO("Generating CM authentication key seed\n");
    err = rse_blob_generate_random_key((uint8_t *)generated_key_buf, sizeof(generated_key_buf));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = (enum tfm_plat_err_t)lcm_otp_write(
        &LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->lcm_hardware_area.kp_cm),
        sizeof(generated_key_buf), (uint8_t *)generated_key_buf);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifdef RSE_OTP_AREA_AUTHENTICATION
    const uint8_t key_label[] = "CM_OTP_AREA_AUTHENTICATION_KEY_DERIVATION";

    err = rse_setup_otp_area_authentication_key_from_seed(
        RSE_KMU_SLOT_CM_OTP_AREA_AUTHENTICATION_KEY, key_label, sizeof(key_label),
        generated_key_buf, sizeof(generated_key_buf));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* RSE_OTP_AREA_AUTHENTICATION */

    INFO("Provisioning DMA ICS\n");
    err = (enum tfm_plat_err_t)lcm_otp_write(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->dma_ics),
                                             values->otp_dma_ics_size,
                                             (uint8_t *)&values->otp_dma_ics);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifdef RSE_OTP_HAS_PLATFORM_DEBUG_STATE_OVERRIDE
    err = (enum tfm_plat_err_t)lcm_otp_write(
        &LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->platform_debug_state_override),
        sizeof(values->platform_debug_state_override),
        (uint8_t *)values->platform_debug_state_override);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif

#ifdef RSE_OTP_HAS_HIGH_VALUE_DCU_MASK
    err = (enum tfm_plat_err_t)lcm_otp_write(
        &LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->high_value_dcu_mask),
        sizeof(values->high_value_dcu_mask), (uint8_t *)values->high_value_dcu_mask);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif

    /* The OTP system hasn't got the area_infos set up yet, so this has to
     * bypass the OTP HAL and directly use the LCM.
     */

    INFO("Writing CM area info\n");
    err = (enum tfm_plat_err_t)lcm_otp_write(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->cm_area_info),
                                             sizeof(values->cm_area_info),
                                             (uint8_t *)&values->cm_area_info.raw_data);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = rse_zc_region_write_zero_count(ZC_OTP_HEADER_CM_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    bl1_patch_area_info = values->bl1_patch_area_info;
    if (bl1_patch_area_info.size == 0) {
        bl1_patch_area_info.offset = sizeof(struct rse_otp_header_area_t) +
                                     sizeof(struct rse_otp_cm_area_t);
        bl1_patch_area_info.size = sizeof(struct rse_otp_bl1_patch_area_t);
    }
    INFO("Writing BL1 patch area info (offset=0x%08x size=0x%08x)\n",
         bl1_patch_area_info.offset, bl1_patch_area_info.size);
    err = (enum tfm_plat_err_t)lcm_otp_write(
        &LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->bl1_patch_area_info),
        sizeof(values->bl1_patch_area_info), (uint8_t *)&bl1_patch_area_info.raw_data);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = rse_zc_region_write_zero_count(ZC_OTP_HEADER_BL1_PATCH_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifdef RSE_OTP_HAS_SOC_AREA
    INFO("Writing SOC area info\n");
    struct rse_otp_area_info_t soc_area_info = {
        .offset = RSE_OTP_SIZE - sizeof(struct rse_otp_soc_area_t),
        .size = sizeof(struct rse_otp_soc_area_t)
    };
    err = (enum tfm_plat_err_t)lcm_otp_write(&LCM_DEV_S,
                                             OTP_OFFSET(P_RSE_OTP_HEADER->soc_area_info),
                                             sizeof(soc_area_info), (uint8_t *)&soc_area_info);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = rse_zc_region_write_zero_count(ZC_OTP_HEADER_SOC_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* RSE_OTP_HAS_SOC_AREA */

#ifndef OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE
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

    INFO("Writing BL1 patch values\n");
    err = (enum tfm_plat_err_t)lcm_otp_write(&LCM_DEV_S, bl1_patch_area_info.offset,
                                             sizeof(values->bl1_patch),
                                             (uint8_t *)(&values->bl1_patch));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = rse_zc_region_write_zero_count(ZC_OTP_BL1_PATCH_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (sizeof(secret_values->secret_keys) != 0) {
        INFO("Generating CM key encryption key\n");
        err = rse_blob_generate_random_key((uint8_t *)generated_key_buf, sizeof(generated_key_buf));
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        err = (enum tfm_plat_err_t)lcm_otp_write(
            &LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->lcm_hardware_area.kce_cm),
            sizeof(generated_key_buf), (uint8_t *)generated_key_buf);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        INFO("Encrypting CM secret keys\n");
        err = rse_blob_encrypt_area(
            (const uint8_t *)&secret_values->secret_keys, sizeof(secret_values->secret_keys),
            (uint8_t *)&values->cm.secret_keys, sizeof(values->cm.secret_keys),
            OTP_AREA_OFFSET_FROM_VALUES(values, cm) +
                offsetof(struct rse_otp_cm_area_t, secret_keys),
            (const uint8_t *)generated_key_buf, sizeof(generated_key_buf));
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }
    }

    /* Generate the HUK */
    err = rse_blob_generate_random_key((uint8_t *)generated_key_buf, sizeof(generated_key_buf));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    INFO("Provisioning HUK\n");
    err = (enum tfm_plat_err_t)lcm_otp_write(
        &LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_HEADER->lcm_hardware_area.huk), sizeof(generated_key_buf),
        (uint8_t *)generated_key_buf);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifdef RSE_ENABLE_CHIP_OUTPUT_DATA
    INFO("Generating COD content\n");
    err = rse_blob_generate_cod(values, generated_key_buf, sizeof(generated_key_buf));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* RSE_ENABLE_CHIP_OUTPUT_DATA */

    err = rse_blob_erase_buffer_with_lfsr_random((uint8_t *)generated_key_buf,
                                                 sizeof(generated_key_buf));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    INFO("Writing CM provisioning values\n");
    err = (enum tfm_plat_err_t)lcm_otp_write(&LCM_DEV_S, OTP_AREA_OFFSET_FROM_VALUES(values, cm),
                                             OTP_AREA_SIZE_FROM_VALUES(values, cm),
                                             (uint8_t *)(&values->cm));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifdef RSE_HAS_CALIPTRA
    INFO("Writing Caliptra fuse map to OTP\n");
    err = (enum tfm_plat_err_t)lcm_otp_write(&LCM_DEV_S, CALIPTRA_OTP_OFFSET_S,
                                             sizeof(values->caliptra),
                                             (uint8_t *)(&values->caliptra));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    INFO("Writing Caliptra fuse zero counts to OTP\n");
    err = rse_zc_caliptra_set_all_zero_counts();
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* RSE_OTP_HAS_CALIPTRA */

    err = rse_zc_region_write_zero_count(ZC_OTP_CM_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifdef RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION
    err = rse_blob_check_area_is_empty((uint8_t *)&values->cm.security_characterization,
                                       sizeof(values->cm.security_characterization));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        err = rse_zc_region_write_zero_count(ZC_OTP_CM_SECURITY_CHARACTERIZATION);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }
    }
#endif /* RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION */

    for (uint32_t idx = 0; idx < RSE_OTP_CM_ROTPK_MAX_REVOCATIONS + 1; idx++) {
        err = rse_blob_check_area_is_empty((uint8_t *)&values->cm.rotpk_areas[idx],
                                           sizeof(values->cm.rotpk_areas[idx]));
        if (err == TFM_PLAT_ERR_SUCCESS) {
            continue;
        }

        err = rse_zc_region_write_zero_count(ZC_OTP_CM_ROTPK_AREA_R0 + idx);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }
    }

    message_handling_status_report_continue(PROVISIONING_REPORT_STEP_CM_PROVISIONING);

    INFO("Transitioning to DM LCS\n");
    err = (enum tfm_plat_err_t)lcm_set_lcs(&LCM_DEV_S, LCM_LCS_DM, 0);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifndef RSE_COMBINED_PROVISIONING_BUNDLES
    message_provisioning_finished(PROVISIONING_REPORT_STEP_RUN_BLOB);
#endif

    return err;
}
