/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stddef.h>

#include "rse_bl1_random.h"
#include "bl1_crypto.h"
#include "tfm_plat_otp.h"
#include "rse_provisioning_values.h"
#include "device_definition.h"
#include "rse_otp_dev.h"
#include "region_defs.h"
#include "cc3xx_drv.h"
#include "tfm_log.h"
#include "rse_kmu_keys.h"
#include "rse_zero_count.h"
#include "rse_permanently_disable_device.h"
#include "rse_provisioning_message_handler.h"
#include "rse_soc_uid.h"
#include "tfm_plat_nv_counters.h"
#if !defined(RSE_CM_PROVISION_GUK)
#include "cc3xx_opaque_keys.h"
#endif /* !RSE_CM_PROVISION_GUK */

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

static enum tfm_plat_err_t encrypt_secret_keys(const uint8_t *key, size_t key_size)
{
    psa_key_attributes_t key_attr = psa_key_attributes_init();
    psa_cipher_operation_t op = psa_cipher_operation_init();
    psa_key_id_t psa_key_id;
    size_t output_length = 0;
    uint32_t iv[4] = {0};
    psa_status_t status;

    INFO("Encrypting CM secret keys\n");

    iv[0] = values->cm_area_info.offset +
            offsetof(struct rse_otp_cm_area_t, secret_keys);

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
                               (uint8_t *)&values->cm.secret_keys,
                               sizeof(values->cm.secret_keys),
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

#if !defined(RSE_CM_PROVISION_GUK)
static enum tfm_plat_err_t provision_derived_key(enum kmu_hardware_keyslot_t input_key,
                                                 uint32_t *input_key_buf,
                                                 uint8_t *label, size_t label_len,
                                                 uint8_t *context, size_t context_len,
                                                 enum tfm_otp_element_id_t otp_id,
                                                 size_t key_size)
{
    uint32_t key_buf[key_size / sizeof(uint32_t)];
    enum tfm_plat_err_t err;
    enum lcm_tp_mode_t tp_mode;
    uint32_t all_zero_key[32 / sizeof(uint32_t)] = {0};
    enum lcm_error_t lcm_err;
    bool use_zero_key;
    psa_status_t status;
    psa_key_id_t psa_key_id;
    bool imported_key = false;

    /* In LCM pre-RSE1.6 TCI mode the KRTL isn't available, so substitute for the all-zero key
     */
    lcm_err = lcm_get_tp_mode(&LCM_DEV_S, &tp_mode);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

#if LCM_VERSION == 1
    /* RSE1.6 LCM has a dummy RTL key which
     * can be used in the same way as the PCI key
     */
    use_zero_key = false;
#elif LCM_VERSION == 0
    use_zero_key = (input_key == KMU_HW_SLOT_KRTL) && (tp_mode == LCM_TP_MODE_TCI) &&
                   (input_key_buf == NULL);
#endif

    if (use_zero_key) {
        input_key_buf = all_zero_key;
    }

    if (input_key_buf != NULL) {
        psa_key_attributes_t key_attr = PSA_KEY_ATTRIBUTES_INIT;

        psa_set_key_type(&key_attr, PSA_KEY_TYPE_AES);
        psa_set_key_bits(&key_attr, key_size * 8);
        psa_set_key_usage_flags(&key_attr, PSA_KEY_USAGE_DERIVE);
        psa_set_key_lifetime(&key_attr, PSA_KEY_LIFETIME_VOLATILE);

        status = psa_import_key(&key_attr, (const uint8_t *)input_key_buf, key_size,
                                &psa_key_id);
        if (status != PSA_SUCCESS) {
            err = (enum tfm_plat_err_t)status;
            goto out;
        }
        imported_key = true;
    } else {
        psa_key_id = cc3xx_get_opaque_key(input_key);
        if (CC3XX_IS_OPAQUE_KEY_INVALID(psa_key_id)) {
            err = (enum tfm_plat_err_t)PSA_ERROR_INVALID_ARGUMENT;
            goto out;
        }
    }

    status = bl1_psa_derive_key(psa_key_id, label, label_len, context, context_len,
                                (uint8_t *)key_buf, sizeof(key_buf));
    if (status != PSA_SUCCESS) {
        err = (enum tfm_plat_err_t)status;
        goto out_destroy;
    }

    err = tfm_plat_otp_write(otp_id, key_size, (uint8_t *)key_buf);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        goto out_destroy;
    }

    err = TFM_PLAT_ERR_SUCCESS;

out_destroy:
    if (imported_key) {
        status = psa_destroy_key(psa_key_id);
        if ((status != PSA_SUCCESS) && (err == TFM_PLAT_ERR_SUCCESS)) {
            err = (enum tfm_plat_err_t)status;
        }
    }

out:
    (void)rse_bl1_random_generate_fast((uint8_t *)key_buf, key_size);

    return err;
}
#endif /* !RSE_CM_PROVISION_GUK */

#ifndef RSE_COMBINED_PROVISIONING_BUNDLES
__attribute__((section("DO_PROVISION"))) enum tfm_plat_err_t do_provision(void) {
#else
enum tfm_plat_err_t do_cm_provision(void) {
#endif
    enum tfm_plat_err_t err;
    uint32_t new_lcs;
    uint32_t generated_key_buf[32 / sizeof(uint32_t)];
    enum lcm_error_t lcm_err;
    uint32_t zero_count;
    uint32_t krtl_usage_counter;
    psa_status_t status;
#ifdef RSE_ENABLE_CHIP_OUTPUT_DATA
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    struct rse_chip_output_data_fields_t __ALIGNED(4) cod_fields = {0};
    uint32_t rak[48 / sizeof(uint32_t)]; /* ECDSA, P-384 private key */
    cc3xx_err_t cc_err;
#endif /* RSE_ENABLE_CHIP_OUTPUT_DATA */

    if (P_RSE_OTP_HEADER->device_status != 0) {
        rse_permanently_disable_device(RSE_PERMANENT_ERROR_OTP_MODIFIED_BEFORE_CM_PROVISIONING);
        return TFM_PLAT_ERR_PROVISIONING_DEVICE_STATUS_TAMPERING_DETECTED;
    }

    zero_count = 8 * values->cm_area_info.size;
    err = rse_check_zero_bit_count((uint8_t *)(OTP_BASE_S + values->cm_area_info.offset),
                                   values->cm_area_info.size, zero_count);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        rse_permanently_disable_device(RSE_PERMANENT_ERROR_OTP_MODIFIED_BEFORE_CM_PROVISIONING);
        return TFM_PLAT_ERR_PROVISIONING_CM_TAMPERING_DETECTED;
    }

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
#ifdef RSE_CM_PROVISION_GUK
    err = tfm_plat_otp_write(PLAT_OTP_ID_GUK,
                             sizeof(secret_values->guk),
                             secret_values->guk);
#else
    err = provision_derived_key(KMU_HW_SLOT_KRTL, NULL,
                                (uint8_t *)"GUK", sizeof("GUK"), NULL, 0,
                                PLAT_OTP_ID_GUK, 32);
#endif
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    INFO("Generating CM authentication key\n");
    status = psa_generate_random((uint8_t *)generated_key_buf,
                                 sizeof(generated_key_buf));
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }

    err = tfm_plat_otp_write(PLAT_OTP_ID_CM_AUTHENTICATION_KEY_SEED,
                             sizeof(generated_key_buf), (uint8_t *)generated_key_buf);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    INFO("Provisioning DMA ICS\n");
    err = tfm_plat_otp_write(PLAT_OTP_ID_DMA_ICS,
                             values->otp_dma_ics_size,
                             (uint8_t*)&values->otp_dma_ics);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifdef RSE_OTP_HAS_PLATFORM_DEBUG_STATE_OVERRIDE
    err = tfm_plat_otp_write(PLAT_OTP_ID_PLATFORM_DEBUG_STATE_OVERRIDE,
                             sizeof(values->platform_debug_state_override),
                             (uint8_t *)values->platform_debug_state_override);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif

#ifdef RSE_OTP_HAS_HIGH_VALUE_DCU_MASK
    err = tfm_plat_otp_write(PLAT_OTP_ID_HIGH_VALUE_DCU_MASK,
                             sizeof(values->high_value_dcu_mask),
                             (uint8_t *)values->high_value_dcu_mask);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif

    /* The OTP system hasn't got the area_infos set up yet, so this has to
     * bypass the OTP HAL and directly use the LCM.
     */

    INFO("Writing CM area info\n");
    lcm_err = lcm_otp_write(&LCM_DEV_S,
                            offsetof(struct rse_otp_header_area_t, cm_area_info),
                            sizeof(values->cm_area_info),
                            (uint8_t *)&values->cm_area_info.raw_data);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    struct rse_otp_area_info_t bl1_patch_area_info = values->bl1_patch_area_info;
    if (bl1_patch_area_info.size == 0) {
        bl1_patch_area_info.offset =
            sizeof(struct rse_otp_header_area_t)
            + sizeof(struct rse_otp_cm_area_t);
        bl1_patch_area_info.size = sizeof(struct rse_otp_bl1_patch_area_t);
    }
    INFO("Writing BL1 patch area info (offset=0x%08x size=0x%08x)\n",
         bl1_patch_area_info.offset, bl1_patch_area_info.size);
    lcm_err = lcm_otp_write(&LCM_DEV_S,
                            offsetof(struct rse_otp_header_area_t, bl1_patch_area_info),
                            sizeof(values->bl1_patch_area_info),
                            (uint8_t *)&bl1_patch_area_info.raw_data);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

#ifdef RSE_OTP_HAS_SOC_AREA
    INFO("Writing SOC area info\n");
    struct rse_otp_area_info_t soc_area_info = {
        .offset = RSE_OTP_SIZE - sizeof(struct rse_otp_soc_area_t),
        .size = sizeof(struct rse_otp_soc_area_t)
    };
    lcm_err = lcm_otp_write(&LCM_DEV_S,
                            offsetof(struct rse_otp_header_area_t, soc_area_info),
                            sizeof(soc_area_info),
                            (uint8_t *)&soc_area_info);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
#endif /* RSE_OTP_HAS_SOC_AREA */

#ifndef OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE
    INFO("Writing DM area info\n");
    lcm_err = lcm_otp_write(&LCM_DEV_S,
                            offsetof(struct rse_otp_header_area_t, dm_area_info),
                            sizeof(values->dm_area_info),
                            (uint8_t *)&values->dm_area_info);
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
#endif /* RSE_OTP_HAS_DYNAMIC_AREA */
#endif /* OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE */

    INFO("Writing BL1 patch values\n");
    lcm_err = lcm_otp_write(&LCM_DEV_S, bl1_patch_area_info.offset,
                            sizeof(values->bl1_patch), (uint8_t *)(&values->bl1_patch));
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    if (sizeof(secret_values->secret_keys) != 0) {
        INFO("Generating CM key encryption key\n");
        psa_status_t status = psa_generate_random((uint8_t *)generated_key_buf,
                                                  sizeof(generated_key_buf));
        if (status != PSA_SUCCESS) {
            return (enum tfm_plat_err_t)status;
        }

        err = tfm_plat_otp_write(PLAT_OTP_ID_CM_OTP_KEY_ENCRYPTION_KEY,
                                 sizeof(generated_key_buf), (uint8_t *)generated_key_buf);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        err = encrypt_secret_keys((const uint8_t *)generated_key_buf, sizeof(generated_key_buf));
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }
    }

    /* Generate the HUK */
    (void)rse_bl1_random_generate_fast((uint8_t *)generated_key_buf, sizeof(generated_key_buf));

    INFO("Provisioning HUK\n");
    err = tfm_plat_otp_write(PLAT_OTP_ID_HUK,
                             sizeof(generated_key_buf), (uint8_t *)generated_key_buf);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifdef RSE_ENABLE_CHIP_OUTPUT_DATA
    INFO("Deriving IAK_seed\r\n");
    /* Derive IAK seed from HUK, which is passed as raw bytes input as just generated */
    err = rse_setup_iak_seed(generated_key_buf, sizeof(generated_key_buf));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    /* Clear the HUK as is not needed anymore */
    (void)rse_bl1_random_generate_fast((uint8_t *)generated_key_buf, sizeof(generated_key_buf));

    INFO("Deriving RAK\r\n");
    /* Derive RAK from IAK seed */
    FIH_CALL(bl1_ecc_derive_key, fih_rc, TFM_BL1_CURVE_P384, TFM_BL1_KEY_IAK_SEED,
                                (const uint8_t*)"RAPK_PRIV", sizeof("RAPK_PRIV"),
                                NULL, 0, rak, sizeof(rak));
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        return fih_ret_decode_zero_equality(fih_rc);
    }

    /* We need to manually fill the CM related values which have not been
     * provisioned yet
     */
    cod_fields.cm_prov_blob_version = values->cm.provisioning_blob_version;

    /* Extract the public part of the RAK which is part of the COD structure in
     * the cod_fields
     */
    /* FixMe: This directly calls the crypto driver but it should go through PSA
     *        by importing the private rak key and exporting the public key. The
     *        thin layer needs to be extended to support such export feature
     */
    cc_err = cc3xx_lowlevel_ecdsa_getpub(CC3XX_EC_CURVE_SECP_384_R1, (uint32_t *)rak, sizeof(rak),
                                         (uint32_t *)&cod_fields.rak_pub[0], 48, NULL,
                                         (uint32_t *)&(cod_fields.rak_pub[48]), 48, NULL);
    if (cc_err != CC3XX_ERR_SUCCESS) {
        return (enum tfm_plat_err_t)cc_err;
    }

    memcpy(values->cm.cod.rak_pub, cod_fields.rak_pub, sizeof(values->cm.cod.rak_pub));

    /* Clear the RAK private key as is not needed anymore */
    (void)rse_bl1_random_generate_fast((uint8_t *)rak, sizeof(rak));

    /* Fetch OTP fields to fill the cod_data structure, don't read the CM area */
    err = rse_fetch_cod_data_fields_from_otp(&cod_fields, false);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    INFO("Generating COD content\n");
    err = rse_chip_output_data_setup_key();
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = rse_generate_chip_output_data(&cod_fields, values->cm.cod.cod_cmac,
                                        sizeof(values->cm.cod.cod_cmac));
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* RSE_ENABLE_CHIP_OUTPUT_DATA */

    INFO("Writing CM provisioning values\n");
    lcm_err = lcm_otp_write(&LCM_DEV_S, values->cm_area_info.offset,
                            sizeof(values->cm), (uint8_t *)(&values->cm));
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    message_handling_status_report_continue(PROVISIONING_REPORT_STEP_CM_PROVISIONING);

    INFO("Transitioning to DM LCS\n");
    new_lcs = PLAT_OTP_LCS_PSA_ROT_PROVISIONING;
    err = tfm_plat_otp_write(PLAT_OTP_ID_LCS, sizeof(new_lcs),
                             (uint8_t *)&new_lcs);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifndef RSE_COMBINED_PROVISIONING_BUNDLES
    message_provisioning_finished(PROVISIONING_REPORT_STEP_RUN_BLOB);
#endif

    return err;
}
