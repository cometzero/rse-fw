/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "bl1_image_boot_keys.h"

#include "device_definition.h"
#include "kmu_drv.h"
#include "rse_kmu_keys.h"

static bool hardware_keys_have_normal_value = true;

static inline bool use_zero_key_image(const bl1_main_image_t *image)
{
    return (image->protected_values.flags & TFM_BL1_MAIN_IMAGE_FLAG_INSECURE_ZERO_KEY) != 0U;
}

static inline enum tfm_plat_err_t invalidate_image_boot_key_slot(enum rse_kmu_slot_id_t slot)
{
    enum kmu_error_t kmu_err;

    kmu_err = kmu_set_slot_invalid(&KMU_DEV_S, slot);
    if ((kmu_err != KMU_ERROR_NONE) && (kmu_err != KMU_ERROR_SLOT_INVALIDATED)) {
        return (enum tfm_plat_err_t)kmu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t bl1_invalidate_decryption_keys(void)
{
#ifdef RSE_OTP_HAS_CM_IMAGE_ENCRYPTION_KEYS
    enum tfm_plat_err_t plat_err;

    plat_err = invalidate_image_boot_key_slot(RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }
#ifdef RSE_XIP
    plat_err = invalidate_image_boot_key_slot(RSE_KMU_SLOT_SECURE_SIC_ENCRYPTION_KEY);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }
#endif
#endif

    return TFM_PLAT_ERR_SUCCESS;
}

fih_ret bl1_invalidate_auth_setup_enc(const bl1_main_image_t *image)
{
    const bool use_zero_key = use_zero_key_image(image);
    enum kmu_error_t kmu_err;

    if (use_zero_key && hardware_keys_have_normal_value) {
        kmu_err = kmu_invalidate_hardware_keys(&KMU_DEV_S);
        if (kmu_err != KMU_ERROR_NONE) {
            FIH_RET(fih_ret_encode_zero_equality(kmu_err));
        }

        hardware_keys_have_normal_value = false;
    }

#ifdef RSE_OTP_HAS_CM_IMAGE_ENCRYPTION_KEYS
    enum tfm_plat_err_t plat_err;

    plat_err = rse_setup_cm_image_encryption_keys(use_zero_key);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        FIH_RET(fih_ret_encode_zero_equality(plat_err));
    }
#endif

    FIH_RET(FIH_SUCCESS);
}

fih_ret bl1_setup_remaining_keys(const bl1_main_image_t *image)
{
    uint32_t vhuk_seed[8 * RSE_AMOUNT];
    const bool use_zero_key = use_zero_key_image(image);
    size_t vhuk_seed_len;
    enum tfm_plat_err_t plat_err;

    plat_err = rse_setup_cm_authentication_key();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

    plat_err = rse_setup_dm_authentication_key();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

    plat_err = rse_derive_vhuk_seed(vhuk_seed, sizeof(vhuk_seed), &vhuk_seed_len);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

    plat_err = rse_setup_vhuk((const uint8_t *)vhuk_seed, vhuk_seed_len);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

    plat_err = rse_setup_iak_seed(NULL, 0);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

#ifdef RSE_BOOT_KEYS_CCA
    plat_err = rse_setup_dak_seed();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }
#endif

#ifdef RSE_BOOT_KEYS_DPE
    plat_err = rse_setup_rot_cdi();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }
#endif

#ifdef RSE_OTP_HAS_DM_IMAGE_ENCRYPTION_KEYS
    plat_err = rse_setup_dm_image_encryption_keys(use_zero_key);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }
#endif

    plat_err = TFM_PLAT_ERR_SUCCESS;

out:
    FIH_RET(fih_ret_encode_zero_equality(plat_err));
}
