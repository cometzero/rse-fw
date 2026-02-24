/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "tfm_plat_otp.h"
#include "rse_provisioning_values.h"
#include "device_definition.h"
#include "rse_otp_dev.h"
#include "region_defs.h"
#include "tfm_log.h"
#include "rse_provisioning_message_handler.h"
#include "psa/crypto.h"

/* Non secret provisioning values are placed directly after the
 * blob code DATA section */
extern uint32_t Image$$DATA$$Limit[];

#ifndef RSE_COMBINED_PROVISIONING_BUNDLES
static struct rse_non_secret_dm_provisioning_values_t *values =
    (struct rse_non_secret_dm_provisioning_values_t *)Image$$DATA$$Limit;

static struct rse_secret_dm_provisioning_values_t *secret_values =
    (struct rse_secret_dm_provisioning_values_t *)PROVISIONING_BUNDLE_VALUES_START;

/* This is a stub to make the linker happy */
void __Vectors(){}
#else
static struct rse_non_secret_dm_provisioning_values_t *values =
    &((struct rse_non_secret_combined_provisioning_values_t *)Image$$DATA$$Limit)->dm;

static struct rse_secret_dm_provisioning_values_t *secret_values =
    &((struct rse_secret_combined_provisioning_values_t *)PROVISIONING_BUNDLE_VALUES_START)->dm;
#endif

static enum tfm_plat_err_t encrypt_secret_keys(const uint8_t *key, size_t key_size)
{
    psa_key_attributes_t key_attr = psa_key_attributes_init();
    psa_cipher_operation_t op = psa_cipher_operation_init();
    psa_key_id_t psa_key_id;
    size_t output_length = 0;
    uint32_t iv[4] = {0};
    psa_status_t status;

    INFO("Encrypting DM secret keys\n");

    iv[0] = dm_area_info.offset + offsetof(struct rse_otp_dm_area_t, secret_keys);

    psa_set_key_type(&key_attr, PSA_KEY_TYPE_AES);
    psa_set_key_algorithm(&key_attr, PSA_ALG_CTR);
    psa_set_key_usage_flags(&key_attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_lifetime(&key_attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_bits(&key_attr, key_size * 8);

    status = psa_import_key(&key_attr, key, key_size, &psa_key_id);
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }

    /**
     * Single-part CTR cannot be used because the OTP layout does not place
     * the IV before the data to encrypt, thus use multi-part CTR.
     */
    status = psa_cipher_encrypt_setup(&op, psa_key_id, PSA_ALG_CTR);
    if (status != PSA_SUCCESS) {
        (void)psa_destroy_key(psa_key_id);
        return (enum tfm_plat_err_t)status;
    }

    status = psa_cipher_set_iv(&op, (const uint8_t *)iv, sizeof(iv));
    if (status != PSA_SUCCESS) {
        (void)psa_cipher_abort(&op);
        (void)psa_destroy_key(psa_key_id);
        return (enum tfm_plat_err_t)status;
    }

    status = psa_cipher_update(&op,
                               (uint8_t *)&secret_values->secret_keys,
                               sizeof(secret_values->secret_keys),
                               (uint8_t *)&values->dm.secret_keys,
                               sizeof(values->dm.secret_keys),
                               &output_length);
    if (status != PSA_SUCCESS) {
        (void)psa_cipher_abort(&op);
        (void)psa_destroy_key(psa_key_id);
        return (enum tfm_plat_err_t)status;
    }

    status = psa_cipher_finish(&op,
                               NULL,
                               0,
                               &output_length);
    if (status != PSA_SUCCESS) {
        (void)psa_destroy_key(psa_key_id);
        return (enum tfm_plat_err_t)status;
    }

    status = psa_destroy_key(psa_key_id);
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

#ifndef RSE_COMBINED_PROVISIONING_BUNDLES
__attribute__((section("DO_PROVISION"))) enum tfm_plat_err_t do_provision(void) {
#else
enum tfm_plat_err_t do_dm_provision(void) {
#endif
    enum tfm_plat_err_t err;
    psa_status_t status;
    uint32_t new_lcs;
    uint32_t generated_key_buf[32 / sizeof(uint32_t)];
    enum lcm_error_t lcm_err;
#ifdef OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE
    uint32_t zero_count;
#endif

    INFO("Generating DM authentication key\n");
    status = psa_generate_random((uint8_t *)generated_key_buf,
                                 sizeof(generated_key_buf));
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }

    err = tfm_plat_otp_write(PLAT_OTP_ID_DM_AUTHENTICATION_KEY_SEED,
                             sizeof(generated_key_buf), (uint8_t *)generated_key_buf);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    /* The OTP system hasn't got the area_infos set up yet, so this has to
     * bypass the OTP HAL and directly use the LCM.
     */
#ifdef OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE
    INFO("Writing DM area info\n");
    lcm_err = lcm_otp_write(&LCM_DEV_S,
                            offsetof(struct rse_otp_header_area_t, dm_area_info),
                            sizeof(values->dm_area_info),
                            (uint8_t *)&values->dm_area_info);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
    err = rse_count_zero_bits((uint32_t *)&P_RSE_OTP_HEADER->dm_area_info,
                              sizeof(P_RSE_OTP_HEADER->dm_area_info),
                              &zero_count);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    lcm_err = lcm_otp_write(&LCM_DEV_S,
                            offsetof(struct rse_otp_header_area_t, dm_area_info_zero_count),
                            sizeof(zero_count),
                            (uint8_t *)&zero_count);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
#ifdef RSE_OTP_HAS_DYNAMIC_AREA
    INFO("Writing dynamic area info\n");
    lcm_err = lcm_otp_write(&LCM_DEV_S,
                            offsetof(struct rse_otp_header_area_t, dynamic_area_info),
                            sizeof(values->dynamic_area_info),
                            (uint8_t *)&values->dynamic_area_info);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
    err = rse_count_zero_bits((uint32_t *)&P_RSE_OTP_HEADER->dynamic_area_info,
                              sizeof(P_RSE_OTP_HEADER->dynamic_area_info),
                              &zero_count);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    lcm_err = lcm_otp_write(&LCM_DEV_S,
                            offsetof(struct rse_otp_header_area_t, dynamic_area_info_zero_count),
                            sizeof(zero_count),
                            (uint8_t *)&zero_count);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
#endif /* RSE_OTP_HAS_DYNAMIC_AREA */
#endif /* OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE */

    if (sizeof(values->dm) != dm_area_info.size) {
        return TFM_PLAT_ERR_DM_PROVISIONING_INVALID_DM_AREA_SIZE;
    }

    if (sizeof(secret_values->secret_keys) != 0) {
        INFO("Generating DM key encryption key\n");
        status = psa_generate_random((uint8_t *)generated_key_buf,
                                     sizeof(generated_key_buf));
        if (status != PSA_SUCCESS) {
            return (enum tfm_plat_err_t)status;
        }

        err = tfm_plat_otp_write(PLAT_OTP_ID_DM_OTP_KEY_ENCRYPTION_KEY,
                                 sizeof(generated_key_buf), (uint8_t *)generated_key_buf);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        err = encrypt_secret_keys((const uint8_t *)generated_key_buf, sizeof(generated_key_buf));
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }
    }

    INFO("Writing DM provisioning values\n");
    lcm_err = lcm_otp_write(&LCM_DEV_S, dm_area_info.offset,
                            sizeof(values->dm) - sizeof(values->dm.rotpk_areas),
                            (uint8_t *)(&values->dm));
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

#ifndef RSE_NON_ENDORSED_DM_PROVISIONING
    INFO("Writing DM ROTPK values\n");
    lcm_err = lcm_otp_write(&LCM_DEV_S,
                            dm_area_info.offset + offsetof(struct rse_otp_dm_area_t, rotpk_areas),
                            sizeof(values->dm.rotpk_areas), (uint8_t *)(&values->dm.rotpk_areas));
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
#endif /* RSE_NON_ENDORSED_DM_PROVISIONING */

    message_handling_status_report_continue(
        PROVISIONING_REPORT_STEP_MANDATORY_EARLY_DM_PROVISIONING);

    INFO("Transitioning to SE LCS\n");
    new_lcs = PLAT_OTP_LCS_SECURED;
    err = tfm_plat_otp_write(PLAT_OTP_ID_LCS,
                             sizeof(new_lcs),
                             (uint8_t*)&new_lcs);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    message_provisioning_finished(PROVISIONING_REPORT_STEP_RUN_BLOB);

    return err;
}
