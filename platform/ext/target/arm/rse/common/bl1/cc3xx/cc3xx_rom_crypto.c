/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stdint.h>
#include <string.h>
#include <assert.h>
#include "rse_kmu_slot_ids.h"

#include "region_defs.h"
#include "tfm_plat_defs.h"
#include "device_definition.h"
#include "otp.h"
#include "cc3xx_drv.h"
#include "kmu_drv.h"
#include "rse_kmu_keys.h"
#include "bl1_main_config.h"
#include "fatal_error.h"
#include "bl1_crypto.h"
#include "mldsa_crypto_psa.h"
#include "rse_bl1_random.h"

#define KEY_DERIVATION_MAX_BUF_SIZE 128

/**
 * @brief Convert from BL1 key to KMU key (driver specific). For keys
 *        which are not HUK/GUK/Kce_cm/IAK seed, it will load the key material
 *        reading it from the OTP
 *
 * @param[in]  key_id         Id of the key to convert of type \ref tfm_bl1_key_id_t
 * @param[out] cc3xx_key_type Corresponding KMU keyslot
 * @param[out] key_buf        Pointer to buffer containing the key material for non HUK/GUK/Kce_cm
 * @param[in]  key_buf_size   Size in bytes of the buffer pointed by \p key_buf
 *
 * @return 0 on success, non-zero on error
 */
static int bl1_key_to_kmu_key(enum tfm_bl1_key_id_t key_id,
                              enum kmu_hardware_keyslot_t *cc3xx_key_type,
                              uint8_t **key_buf, size_t key_buf_size)
{
    switch(key_id) {
    case TFM_BL1_KEY_HUK:
        *cc3xx_key_type = KMU_HW_SLOT_HUK;
        *key_buf = NULL;
        break;
    case TFM_BL1_KEY_GUK:
        *cc3xx_key_type = KMU_HW_SLOT_GUK;
        *key_buf = NULL;
        break;
    case TFM_BL1_KEY_BL2_ENCRYPTION:
        *cc3xx_key_type = (enum kmu_hardware_keyslot_t)RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY;
        *key_buf = NULL;
        break;
    case TFM_BL1_KEY_IAK_SEED:
        *cc3xx_key_type = (enum kmu_hardware_keyslot_t)RSE_KMU_SLOT_IAK_SEED;
        *key_buf = NULL;
        break;
    case TFM_BL1_KEY_USER:
        return -1;

    default: {
        int rc = bl1_otp_read_key(key_id, *key_buf, key_buf_size, NULL);
        *cc3xx_key_type = 0;
        if (rc != 0) {
            memset(*key_buf, 0, key_buf_size);
            return rc;
        }
        break;
    }
    }

    return 0;
}

/**
 * @brief Convert from BL1 curve to CC3XX curve (driver_specific)
 *
 * @param[in] bl1_curve BL1 curve to translate to a CC3XX curve
 *
 * @return cc3xx_ec_curve_id_t Converted curve as interpreted by CC3XX driver
 */
static cc3xx_ec_curve_id_t bl1_curve_to_cc3xx_curve(enum tfm_bl1_ecdsa_curve_t bl1_curve)
{
    switch(bl1_curve) {
    case TFM_BL1_CURVE_P256:
        return CC3XX_EC_CURVE_SECP_256_R1;
    case TFM_BL1_CURVE_P384:
        return CC3XX_EC_CURVE_SECP_384_R1;
    default:
        return _CURVE_ID_MAX;
    };
}

psa_status_t bl1_derive_key(psa_key_id_t key, const uint8_t *label,
                            size_t label_length, const uint8_t *context,
                            size_t context_length, uint8_t *output_key,
                            size_t output_length)
{
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_status_t status;

    status = psa_key_derivation_setup(&operation, PSA_ALG_SP800_108_COUNTER_CMAC);
    if (status != PSA_SUCCESS) {
        goto psa_abort;
    }

    status = psa_key_derivation_set_capacity(&operation, output_length);
    if (status != PSA_SUCCESS) {
        goto psa_abort;
    }

    /* Feed inputs in the order required by PSA key -> label -> context */
    status = psa_key_derivation_input_key(&operation,
                PSA_KEY_DERIVATION_INPUT_SECRET, key);
    if (status != PSA_SUCCESS) {
        goto psa_abort;
    }

    status = psa_key_derivation_input_bytes(&operation,
                PSA_KEY_DERIVATION_INPUT_LABEL, label, label_length);
    if (status != PSA_SUCCESS) {
        goto psa_abort;
    }

    status = psa_key_derivation_input_bytes(&operation,
                PSA_KEY_DERIVATION_INPUT_CONTEXT, context, context_length);
    if (status != PSA_SUCCESS) {
        goto psa_abort;
    }

    status = psa_key_derivation_output_bytes(&operation,
                output_key, output_length);
    if (status != PSA_SUCCESS) {
        goto psa_abort;
    }

psa_abort:
    if ((status != PSA_SUCCESS) && (output_key != NULL)) {
        memset(output_key, 0, output_length);
    }
    (void)psa_key_derivation_abort(&operation);
    return status;
}

enum tfm_plat_err_t bl1_mldsa_derive_key(
    enum tfm_bl1_key_id_t key_id,
    const uint8_t *label, size_t label_length,
    const uint8_t *context, size_t context_length,
    uint8_t *output_public_key, size_t output_public_size)
{
    enum kmu_hardware_keyslot_t kmu_key_slot;
    uint32_t key_buf[32 / sizeof(uint32_t)];
    uint8_t *input_key = (uint8_t *)key_buf;
    static uint8_t mldsa_key_seed[MLDSA_SEED_SIZE];
    static uint8_t private_key[MLDSA_PRIVATE_KEY_SIZE];
    psa_key_id_t derivation_key_id;
    psa_status_t status;

    int rc = bl1_key_to_kmu_key(key_id, &kmu_key_slot, &input_key, 0);
    if (rc != 0) {
        return rc;
    }

    status = cc3xx_get_opaque_key(kmu_key_slot,
                                  &derivation_key_id);
    if (status != PSA_SUCCESS) {
        return (int)status;
    }

    status = bl1_derive_key(derivation_key_id, label, label_length,
                            context, context_length, mldsa_key_seed,
                            sizeof(mldsa_key_seed));
    if (status != PSA_SUCCESS) {
        return (int)status;
    }

    status = mldsa_derive_key(mldsa_key_seed, private_key, output_public_key);

    (void)rse_bl1_random_generate_fast(mldsa_key_seed, sizeof(mldsa_key_seed));
    (void)rse_bl1_random_generate_fast(private_key, sizeof(private_key));

    return status;
}

enum tfm_plat_err_t bl1_ecc_derive_key(
    enum tfm_bl1_ecdsa_curve_t curve, enum tfm_bl1_key_id_t key_id,
    const uint8_t *label, size_t label_length,
    const uint8_t *context, size_t context_length,
    uint32_t *output_key, size_t output_size)
{
    const cc3xx_ec_curve_id_t cc_curve = bl1_curve_to_cc3xx_curve(curve);
    enum kmu_hardware_keyslot_t kmu_key_slot;
    uint32_t key_buf[32 / sizeof(uint32_t)];
    uint8_t *input_key = (uint8_t *)key_buf;
    cc3xx_err_t cc_err;

    if (CC3XX_IS_CURVE_ID_INVALID(cc_curve)) {
        return (int)CC3XX_ERR_EC_CURVE_NOT_SUPPORTED;
    }

    int rc = bl1_key_to_kmu_key(key_id, &kmu_key_slot, &input_key, sizeof(key_buf));
    if (rc != 0) {
        return rc;
    }

    /* All the relevant secret keys for input are 256-bit */
    cc_err = cc3xx_lowlevel_ecdsa_derive_key(
                 cc_curve, (cc3xx_aes_key_id_t)kmu_key_slot, (uint32_t *)input_key,
                 CC3XX_AES_KEYSIZE_256, label, label_length, context,
                 context_length, output_key, output_size, NULL);

    return (int)cc_err;
}

int bl1_internal_ecdsa_verify(enum tfm_bl1_ecdsa_curve_t bl1_curve,
                              const uint32_t *public_key_x,
                              size_t public_key_x_len,
                              const uint32_t *public_key_y,
                              size_t public_key_y_len,
                              const uint32_t *hash, size_t hash_len,
                              const uint32_t *sig_r, size_t sig_r_len,
                              const uint32_t *sig_s, size_t sig_s_len)
{
    cc3xx_err_t cc_err = CC3XX_ERR_SUCCESS;

    cc_err = cc3xx_lowlevel_ecdsa_verify(bl1_curve_to_cc3xx_curve(bl1_curve),
                                            public_key_x, public_key_x_len,
                                            public_key_y, public_key_y_len,
                                            hash, hash_len,
                                            sig_r, sig_r_len,
                                            sig_s, sig_s_len);

    return (int)cc_err;
}

int bl1_ecdsa_verify(enum tfm_bl1_ecdsa_curve_t curve,
                     uint8_t *key, size_t key_size,
                     const uint8_t *hash,
                     size_t hash_length,
                     const uint8_t *signature,
                     size_t signature_size)
{
    const uint32_t point_size =
        cc3xx_lowlevel_ec_get_modulus_size_from_curve(bl1_curve_to_cc3xx_curve(curve));
    uint32_t pubkey_x[point_size / sizeof(uint32_t)];
    uint32_t pubkey_y[point_size / sizeof(uint32_t)];
    uint32_t sig_r[point_size / sizeof(uint32_t)];
    uint32_t sig_s[point_size / sizeof(uint32_t)];

    /* We extract at least 2 * point_size from the key buffer, right aligned */
    if (key_size < point_size * 2) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_ECDSA_VERIFY_INVALID_KEY_LEN);
        return (int)TFM_PLAT_ERR_BL1_ECDSA_VERIFY_INVALID_KEY_LEN;
    }

    memcpy(pubkey_x, key + key_size - 2 * point_size, point_size);
    memcpy(pubkey_y, key + key_size - 1 * point_size, point_size);

    if (signature_size < point_size * 2) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_ECDSA_VERIFY_INVALID_SIG_LEN);
        return (int)TFM_PLAT_ERR_BL1_ECDSA_VERIFY_INVALID_SIG_LEN;
    }

    memcpy(sig_r, signature, point_size);
    memcpy(sig_s, signature + point_size, point_size);

    return bl1_internal_ecdsa_verify(curve, pubkey_x, sizeof(pubkey_x),
                                     pubkey_y, sizeof(pubkey_y), (uint32_t *)hash,
                                     hash_length, sig_r, sizeof(sig_r),
                                     sig_s, sizeof(sig_s));
}
