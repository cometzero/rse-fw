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
#include "rse_postcodes.h"
#ifdef RSE_OTP_AREA_AUTHENTICATION
#include "rse_otp_layout.h"
#include "rse_otp_area_auth.h"
#ifdef RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION
#include "rse_otp_dev.h"
#endif /* RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION */
#endif /* RSE_OTP_AREA_AUTHENTICATION */
#include "rse_security_state.h"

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

static enum tfm_plat_err_t platform_requires_insecure_state(const bl1_main_image_t *image,
                                                            bool *requires_insecure_state)
{
    enum tfm_plat_err_t plat_err;
    const bool zero_key_image = use_zero_key_image(image);

    *requires_insecure_state = zero_key_image;
    if (!(*requires_insecure_state)) {
        plat_err = rse_should_use_test_rotpks(requires_insecure_state);
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }
    }

    return TFM_PLAT_ERR_SUCCESS;
}

int bl1_prepare_insecure_image_boot(const bl1_main_image_t *image, bool setup_decryption_key)
{
    enum tfm_plat_err_t plat_err;
    bool requires_insecure_state;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_INSECURE_BOOT_STATE_CHECK);
    plat_err = platform_requires_insecure_state(image, &requires_insecure_state);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return (int)plat_err;
    }

#ifdef RSE_OTP_HAS_CM_IMAGE_ENCRYPTION_KEYS
    if (setup_decryption_key) {
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_INSECURE_BOOT_CM_ENC_KEY_SETUP);
        plat_err = rse_setup_cm_image_encryption_keys(requires_insecure_state);
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return (int)plat_err;
        }
    }
#endif

    return (int)TFM_PLAT_ERR_SUCCESS;
}

int bl1_setup_initial_keys(void)
{
    enum tfm_plat_err_t plat_err;
    bool secure_state;
    bool invalidate_keys;
    enum kmu_error_t kmu_err;
#ifdef RSE_OTP_AREA_AUTHENTICATION
    bool use_test_rotpks;
    bool setup_cm_otp_area_auth_key;
#endif /* RSE_OTP_AREA_AUTHENTICATION */

    plat_err = rse_is_in_secure_state(&secure_state);
    invalidate_keys = (plat_err != TFM_PLAT_ERR_SUCCESS) || !secure_state;

#ifdef RSE_OTP_AREA_AUTHENTICATION
    plat_err = rse_should_use_test_rotpks(&use_test_rotpks);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    setup_cm_otp_area_auth_key = !use_test_rotpks;
#ifdef RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION
    setup_cm_otp_area_auth_key |= IS_RSE_OTP_AREA_VALID(CM);
#endif /* RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION */

    if (setup_cm_otp_area_auth_key) {
        plat_err = rse_setup_cm_otp_area_authentication_key();
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }
    }

    if (!use_test_rotpks) {
        plat_err = rse_setup_dm_otp_area_authentication_key();
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }
    }

    plat_err = rse_otp_area_auth_verify_current_areas();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }
#endif /* RSE_OTP_AREA_AUTHENTICATION */

    if (invalidate_keys) {
        kmu_err = kmu_invalidate_hardware_keys(&KMU_DEV_S);
        if ((kmu_err != KMU_ERROR_NONE) && (kmu_err != KMU_ERROR_SLOT_INVALIDATED)) {
            return (int)kmu_err;
        }
    }

    return (int)TFM_PLAT_ERR_SUCCESS;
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

enum tfm_plat_err_t bl1_invalidate_binding_key(void)
{
#ifdef RSE_BOOT_KEYS_BINDING
    enum tfm_plat_err_t plat_err;

    plat_err = invalidate_image_boot_key_slot(RSE_KMU_SLOT_SECURE_BINDING_KEY);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    plat_err = invalidate_image_boot_key_slot(RSE_KMU_SLOT_SECURE_BINDING_KEY + 1);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }
#endif

    return TFM_PLAT_ERR_SUCCESS;
}

int bl1_setup_remaining_keys(const bl1_main_image_t *image)
{
    uint32_t vhuk_seed[8 * RSE_AMOUNT];
    size_t vhuk_seed_len;
    enum tfm_plat_err_t plat_err;
    bool requires_insecure_state;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_REMAINING_KEYS_STATE_CHECK);
    plat_err = platform_requires_insecure_state(image, &requires_insecure_state);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

    if (requires_insecure_state) {
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_ENTER_INSECURE_STATE);
        plat_err = rse_enter_insecure_state();
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            goto out;
        }
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SETUP_CM_AUTH_KEY);
    plat_err = rse_setup_cm_authentication_key();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SETUP_DM_AUTH_KEY);
    plat_err = rse_setup_dm_authentication_key();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_DERIVE_VHUK_SEED);
    plat_err = rse_derive_vhuk_seed(vhuk_seed, sizeof(vhuk_seed), &vhuk_seed_len);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SETUP_VHUK);
    plat_err = rse_setup_vhuk((const uint8_t *)vhuk_seed, vhuk_seed_len);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SETUP_IAK_SEED);
    plat_err = rse_setup_iak_seed(NULL, 0);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }

#ifdef RSE_BOOT_KEYS_CCA
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SETUP_DAK_SEED);
    plat_err = rse_setup_dak_seed();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }
#endif

#ifdef RSE_BOOT_KEYS_DPE
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SETUP_ROT_CDI);
    plat_err = rse_setup_rot_cdi();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }
#endif

#ifdef RSE_OTP_HAS_DM_IMAGE_ENCRYPTION_KEYS
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SETUP_DM_IMAGE_ENC_KEYS);
    plat_err = rse_setup_dm_image_encryption_keys(requires_insecure_state);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }
#endif

#ifdef RSE_BOOT_KEYS_BINDING
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SETUP_REMAINING_BINDING_KEY);
    plat_err = rse_setup_image_binding_key(NULL, 0);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        goto out;
    }
#endif

    plat_err = TFM_PLAT_ERR_SUCCESS;

out:
    return (int)plat_err;
}
