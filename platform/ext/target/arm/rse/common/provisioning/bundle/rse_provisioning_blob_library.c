/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <string.h>

#include "bl1_crypto.h"
#include "cc3xx_drv.h"
#include "device_definition.h"
#include "fatal_error.h"
#include "fih.h"
#include "rse_bl1_random.h"
#include "rse_chip_output_data.h"
#include "rse_kmu_keys.h"
#include "rse_otp_dev.h"
#include "rse_provisioning_blob_library.h"
#include "rse_zero_count.h"
#include "psa/crypto.h"

enum tfm_plat_err_t rse_blob_encrypt_area(const uint8_t *input, size_t input_size, uint8_t *output,
                                          size_t output_size, uint32_t area_offset,
                                          const uint8_t *key, size_t key_size)
{
    psa_key_attributes_t key_attr = psa_key_attributes_init();
    psa_cipher_operation_t op = psa_cipher_operation_init();
    psa_key_id_t psa_key_id;
    size_t output_length = 0;
    uint32_t iv[4] = {0};
    psa_status_t status;

    iv[0] = area_offset;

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

    status = psa_cipher_update(&op, input, input_size, output, output_size, &output_length);
    if (status != PSA_SUCCESS) {
        (void)psa_cipher_abort(&op);
        (void)psa_destroy_key(psa_key_id);
        return (enum tfm_plat_err_t)status;
    }

    status = psa_cipher_finish(&op, NULL, 0, &output_length);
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

enum tfm_plat_err_t rse_blob_check_area_is_empty(const uint8_t *area, size_t area_size)
{
    if ((area == NULL) && (area_size != 0)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_CHECK_AREA_IS_EMPTY_INVALID_INPUT);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_CHECK_AREA_IS_EMPTY_INVALID_INPUT;
    }

    return rse_check_zero_bit_count((uint8_t *)area, area_size, area_size * 8);
}

enum tfm_plat_err_t rse_blob_write_area_zero_count(const uint8_t *area, size_t area_size,
                                                   volatile const uint32_t *zero_count_field)
{
    enum tfm_plat_err_t err;
    enum lcm_error_t lcm_err;
    uint32_t zero_count;

    if (zero_count_field == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_WRITE_AREA_ZERO_COUNT_FIELD_NULL);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_WRITE_AREA_ZERO_COUNT_FIELD_NULL;
    }

    if ((area == NULL) && (area_size != 0)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_WRITE_AREA_ZERO_COUNT_AREA_NULL_NONZERO_SIZE);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_WRITE_AREA_ZERO_COUNT_AREA_NULL_NONZERO_SIZE;
    }

    err = rse_count_zero_bits((uint8_t *)area, area_size, &zero_count);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    lcm_err = lcm_otp_write(&LCM_DEV_S, OTP_OFFSET(*zero_count_field), sizeof(zero_count),
                            (uint8_t *)&zero_count);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_blob_generate_random_key(uint8_t *key_buf, size_t key_size)
{
    cc3xx_err_t cc_err;

    if ((key_buf == NULL) && (key_size != 0)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_GENERATE_RANDOM_KEY_INVALID_INPUT);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_GENERATE_RANDOM_KEY_INVALID_INPUT;
    }

    cc_err = (cc3xx_err_t)rse_bl1_random_generate_fast(key_buf, key_size);
    if (cc_err != CC3XX_ERR_SUCCESS) {
        return (enum tfm_plat_err_t)cc_err;
    }

    cc_err = cc3xx_lowlevel_rng_get_random(key_buf, key_size, CC3XX_RNG_DRBG);

    return (enum tfm_plat_err_t)cc_err;
}

enum tfm_plat_err_t rse_blob_erase_buffer_with_lfsr_random(uint8_t *buf, size_t buf_size)
{
    return (enum tfm_plat_err_t)rse_bl1_random_generate_fast(buf, buf_size);
}

enum tfm_plat_err_t rse_blob_generate_cod(struct rse_non_secret_cm_provisioning_values_t *values,
                                          uint32_t *huk_buf, size_t huk_size)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    union {
        struct rse_chip_output_data_fields_t fields;
        uint32_t align;
    } cod_fields = {0};
    uint32_t rak[48 / sizeof(uint32_t)];
    enum tfm_plat_err_t err;
    cc3xx_err_t cc_err;

    if (values == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_GENERATE_COD_VALUES_NULL);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_GENERATE_COD_VALUES_NULL;
    }

    if (huk_buf == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_GENERATE_COD_HUK_BUF_NULL);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_GENERATE_COD_HUK_BUF_NULL;
    }

    err = rse_setup_iak_seed(huk_buf, huk_size);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = rse_blob_erase_buffer_with_lfsr_random((uint8_t *)huk_buf, huk_size);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    FIH_CALL(bl1_ecc_derive_key, fih_rc, TFM_BL1_CURVE_P384, TFM_BL1_KEY_IAK_SEED,
             (const uint8_t *)"RAPK_PRIV", sizeof("RAPK_PRIV"), NULL, 0, rak, sizeof(rak));
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        return fih_ret_decode_zero_equality(fih_rc);
    }

    cod_fields.fields.cm_prov_blob_version = values->cm.provisioning_blob_version;

    cc_err = cc3xx_lowlevel_ecdsa_getpub(CC3XX_EC_CURVE_SECP_384_R1, rak, sizeof(rak),
                                         (uint32_t *)&cod_fields.fields.rak_pub[0], 48, NULL,
                                         (uint32_t *)&cod_fields.fields.rak_pub[48], 48, NULL);
    if (cc_err != CC3XX_ERR_SUCCESS) {
        err = (enum tfm_plat_err_t)cc_err;
        goto out;
    }

#ifdef RSE_OTP_HAS_COD_RAK_PUB
    memcpy(values->cm.cod.rak_pub, cod_fields.fields.rak_pub, sizeof(values->cm.cod.rak_pub));
#endif

    err = rse_fetch_cod_data_fields_from_otp(&cod_fields.fields, false);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

    err = rse_chip_output_data_setup_key();
    if (err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

    err = rse_generate_chip_output_data_mac(&cod_fields.fields, values->cm.cod.cod_cmac,
                                            sizeof(values->cm.cod.cod_cmac));

out:
    (void)rse_blob_erase_buffer_with_lfsr_random((uint8_t *)rak, sizeof(rak));

    return err;
}

enum tfm_plat_err_t rse_blob_aes_ctr_encrypt(const uint8_t *input, size_t input_size,
                                             const uint32_t *key, size_t key_size,
                                             const uint8_t *iv, size_t iv_size, uint8_t *output,
                                             size_t output_size)
{
    cc3xx_err_t cc_err;

    if ((input == NULL) && (input_size != 0)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_AES_CTR_ENCRYPT_INPUT_NULL_NONZERO_SIZE);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_AES_CTR_ENCRYPT_INPUT_NULL_NONZERO_SIZE;
    }

    if ((key == NULL) && (key_size != 0)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_AES_CTR_ENCRYPT_KEY_NULL_NONZERO_SIZE);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_AES_CTR_ENCRYPT_KEY_NULL_NONZERO_SIZE;
    }

    if ((iv == NULL) && (iv_size != 0)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_AES_CTR_ENCRYPT_IV_NULL_NONZERO_SIZE);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_AES_CTR_ENCRYPT_IV_NULL_NONZERO_SIZE;
    }

    if ((output == NULL) && (output_size != 0)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_AES_CTR_ENCRYPT_OUTPUT_NULL_NONZERO_SIZE);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_AES_CTR_ENCRYPT_OUTPUT_NULL_NONZERO_SIZE;
    }

    if (output_size < input_size) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_AES_CTR_ENCRYPT_OUTPUT_TOO_SMALL);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_AES_CTR_ENCRYPT_OUTPUT_TOO_SMALL;
    }

    if (key_size != 32) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_AES_CTR_ENCRYPT_INVALID_KEY_SIZE);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_AES_CTR_ENCRYPT_INVALID_KEY_SIZE;
    }

    cc_err = cc3xx_lowlevel_aes_init(CC3XX_AES_DIRECTION_ENCRYPT, CC3XX_AES_MODE_CTR,
                                     CC3XX_AES_KEY_ID_USER_KEY, key, CC3XX_AES_KEYSIZE_256,
                                     (const uint32_t *)iv, iv_size);
    if (cc_err != CC3XX_ERR_SUCCESS) {
        return (enum tfm_plat_err_t)cc_err;
    }

    cc3xx_lowlevel_aes_set_output_buffer(output, output_size);

    cc_err = cc3xx_lowlevel_aes_update(input, input_size);
    if (cc_err != CC3XX_ERR_SUCCESS) {
        cc3xx_lowlevel_aes_uninit();
        return (enum tfm_plat_err_t)cc_err;
    }

    cc_err = cc3xx_lowlevel_aes_finish(NULL, NULL);
    if (cc_err != CC3XX_ERR_SUCCESS) {
        return (enum tfm_plat_err_t)cc_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}
