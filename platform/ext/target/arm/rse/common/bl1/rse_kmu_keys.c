/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "rse_kmu_keys.h"
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include "device_definition.h"
#include "dpa_hardened_word_copy.h"
#include "fatal_error.h"
#include "bl1_crypto.h"
#include "psa/crypto.h"
#include "rse_postcodes.h"

#define RSE_BOOT_STATE_INCLUDE_BL1_HASH RSE_BOOT_STATE_INCLUDE_BL1_MAIN_HASH

static const struct kmu_key_export_config_t aes_key0_export_config = {
    .export_address = CC3XX_BASE_S + 0x400, /* CC3XX AES_KEY_0 register */
    .destination_port_write_delay = 0, /* No delay */
    .destination_port_address_increment = 0x01, /* Increment by 4 bytes with each write */
    .destination_port_data_width_code = KMU_DESTINATION_PORT_WIDTH_32_BITS, /* Write 32 bits with each write */
    .destination_port_data_writes_code = KMU_DESTINATION_PORT_WIDTH_8_WRITES, /* Perform 8 writes (total 256 bits) */
    .new_mask_for_next_key_writes = true,  /* refresh the masking */
    .write_mask_disable = false, /* Don't disable the masking */
};

static const struct kmu_key_export_config_t aes_key1_export_config = {
    .export_address = CC3XX_BASE_S + 0x420, /* CC3XX AES_KEY_1 register */
    .destination_port_write_delay = 0, /* No delay */
    .destination_port_address_increment = 0x01, /* Increment by 4 bytes with each write */
    .destination_port_data_width_code = KMU_DESTINATION_PORT_WIDTH_32_BITS, /* Write 32 bits with each write */
    .destination_port_data_writes_code = KMU_DESTINATION_PORT_WIDTH_8_WRITES, /* Perform 8 writes (total 256 bits) */
    .new_mask_for_next_key_writes = true,  /* refresh the masking */
    .write_mask_disable = false, /* Don't disable the masking */
};

#ifdef RSE_XIP
static const struct kmu_key_export_config_t sic_dr0_export_config = {
    .export_address = SIC_BASE_S + 0x120, /* CC3XX DR0_KEY_WORD0 register */
    .destination_port_write_delay = 0, /* No delay */
    .destination_port_address_increment = 0x01, /* Increment by 4 bytes with each write */
    .destination_port_data_width_code = KMU_DESTINATION_PORT_WIDTH_32_BITS, /* Write 32 bits with each write */
    .destination_port_data_writes_code = KMU_DESTINATION_PORT_WIDTH_8_WRITES, /* Perform 8 writes (total 256 bits) */
    .new_mask_for_next_key_writes = true,  /* refresh the masking */
    .write_mask_disable = false, /* Don't disable the masking */
};

static const struct kmu_key_export_config_t sic_dr1_export_config = {
    .export_address = SIC_BASE_S + 0x220, /* SIC DR1_KEY_WORD0 register */
    .destination_port_write_delay = 0, /* No delay */
    .destination_port_address_increment = 0x01, /* Increment by 4 bytes with each write */
    .destination_port_data_width_code = KMU_DESTINATION_PORT_WIDTH_32_BITS, /* Write 32 bits with each write */
    .destination_port_data_writes_code = KMU_DESTINATION_PORT_WIDTH_8_WRITES, /* Perform 8 writes (total 256 bits) */
    .new_mask_for_next_key_writes = true,  /* refresh the masking */
    .write_mask_disable = false, /* Don't disable the masking */
};
#endif /* RSE_XIP */

static const struct kmu_key_export_config_t cc3xx_pka_sram_key_config = {
    .export_address = CC3XX_BASE_S + 0xFD0, /* CC3XX keystore mux. This address is reused from the
                                             * CC3XX register map and redirected to the PKA SRAM
                                             * keystore.
                                             */
    .destination_port_write_delay = 0, /* No delay */
    .destination_port_address_increment = 0x01, /* Increment by 4 bytes with each write */
    .destination_port_data_width_code = KMU_DESTINATION_PORT_WIDTH_32_BITS, /* Write 32 bits with each write */
    .destination_port_data_writes_code = KMU_DESTINATION_PORT_WIDTH_4_WRITES, /* Perform 4 writes (total 128 bits) */
    .new_mask_for_next_key_writes = true,  /* refresh the masking */
    .write_mask_disable = false, /* Don't disable the masking */
};

static enum tfm_plat_err_t set_export_config_and_lock_key(enum rse_kmu_slot_id_t slot,
                                                          const struct kmu_key_export_config_t *config)
{
    enum kmu_error_t kmu_err;
    /* TODO lock keyslots once the runtime CC3XX driver supports locked KMU
     * keyslots
     */
    /* kmu_err = kmu_set_key_locked(&KMU_DEV_S, slot); */
    /* if (kmu_err != KMU_ERROR_NONE) { */
    /*     return (enum tfm_plat_err_t) kmu_err; */
    /* } */


    kmu_err = kmu_set_key_export_config(&KMU_DEV_S, slot, config);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    kmu_err = kmu_set_key_export_config_locked(&KMU_DEV_S, slot);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t duplicate_into_next_slot(enum rse_kmu_slot_id_t slot,
                                                    const struct kmu_key_export_config_t *config)
{
    enum kmu_error_t kmu_err;
    volatile uint32_t *p_kmu_slot_buf;
    volatile uint32_t *p_kmu_secondary_slot_buf;
    size_t kmu_slot_size;
    enum tfm_plat_err_t plat_err;

    /* kmu_get_key_buffer_ptr validates whether slot and slot + 1 are valid slots */

    kmu_err = kmu_get_key_buffer_ptr(&KMU_DEV_S, slot,
                                     &p_kmu_slot_buf, &kmu_slot_size);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    kmu_err = kmu_get_key_buffer_ptr(&KMU_DEV_S, slot + 1,
                                     &p_kmu_secondary_slot_buf,
                                     &kmu_slot_size);

    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    dpa_hardened_word_copy(p_kmu_secondary_slot_buf, p_kmu_slot_buf,
                        kmu_slot_size / sizeof(uint32_t));

    plat_err = set_export_config_and_lock_key(slot + 1, config);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

/**
 * @brief Computes the size of key from the relevant configuration values
 *        of the KMUKSC<n> register, e.g. Destination Port Data Width (DPDW)
 *        and Num Destination Port Writes (NDPW)
 *
 * @note  DPDW 00b -> 8 bits, 01b -> 16 bits, 10b -> 32 bits
 *        NDPW 00b -> 4 writes, 01b -> 8 writes, 10b -> 16 writes, 11b -> 32 writes
 *        key size in bytes is then: 2^(DPDW) * 2^(2 + NDPW)
 *
 * @param[in] cfg  Pointer to the configuration structure holding DPDW and NDPW
 *
 * @return size_t  Size in bytes of the configured key
 */
static inline size_t key_size_from_export_config(const struct kmu_key_export_config_t *cfg)
{
    const uint32_t DPDW = cfg->destination_port_data_width_code;
    const uint32_t NDPW = cfg->destination_port_data_writes_code;

    return ((1 << DPDW) * (1 << (2 + NDPW)));
}

enum tfm_plat_err_t setup_key_from_derivation(enum kmu_hardware_keyslot_t input_key_id,
                                              const uint32_t *key_buf,
                                              const uint8_t *label, size_t label_len,
                                              const uint8_t *context, size_t context_len,
                                              enum rse_kmu_slot_id_t slot,
                                              const struct kmu_key_export_config_t *export_config,
                                              const struct kmu_key_export_config_t *aead_export_config,
                                              bool setup_aes_aead_key, boot_state_include_mask_t mask)
{
    enum tfm_plat_err_t plat_err;
    uint8_t boot_state_context[32] = {0};
    enum kmu_error_t kmu_err;
    volatile uint32_t *p_kmu_slot_buf;
    const size_t key_size = key_size_from_export_config(export_config);
    size_t kmu_slot_size;
    uint8_t *context_ptr =  NULL;
    size_t context_ptr_len = 0;
    psa_key_id_t psa_key_id;
    psa_status_t status;

    if (context != NULL && mask != RSE_BOOT_STATE_INCLUDE_NONE) {
        FATAL_ERR(TFM_PLAT_ERR_KEY_DERIVATION_INVALID_BOOT_STATE_WITH_CONTEXT);
        return TFM_PLAT_ERR_KEY_DERIVATION_INVALID_BOOT_STATE_WITH_CONTEXT;
    }

    if (context != NULL) {
        context_ptr = (uint8_t *)context;
        context_ptr_len = context_len;
    } else {
        plat_err = rse_get_boot_state(boot_state_context, sizeof(boot_state_context), &context_ptr_len, mask);
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }

        context_ptr = (uint8_t *)boot_state_context;
    }

    kmu_err = kmu_get_key_buffer_ptr(&KMU_DEV_S, slot, &p_kmu_slot_buf, &kmu_slot_size);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    if (key_size > kmu_slot_size) {
        FATAL_ERR(TFM_PLAT_ERR_KEY_DERIVATION_DERIVATION_SLOT_TOO_SMALL);
        return TFM_PLAT_ERR_KEY_DERIVATION_DERIVATION_SLOT_TOO_SMALL;
    }

    if (key_buf != 0) {
        psa_key_attributes_t key_attr = PSA_KEY_ATTRIBUTES_INIT;

        psa_set_key_type(&key_attr, PSA_KEY_TYPE_AES);
        psa_set_key_bits(&key_attr, key_size * 8);
        psa_set_key_usage_flags(&key_attr, PSA_KEY_USAGE_DERIVE);
        psa_set_key_algorithm(&key_attr, PSA_ALG_SP800_108_COUNTER_CMAC);
        psa_set_key_lifetime(&key_attr, PSA_KEY_LIFETIME_VOLATILE);
        status = psa_import_key(&key_attr, (uint8_t*)key_buf, key_size, &psa_key_id);
        if (status != PSA_SUCCESS) {
            FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_DERIVE_KEY_IMPORT_KEY_FAILED);
            return TFM_PLAT_ERR_BL1_MAIN_DERIVE_KEY_IMPORT_KEY_FAILED;
        }
    } else {
        status = cc3xx_get_opaque_key(input_key_id, &psa_key_id);
        if (status != PSA_SUCCESS) {
            return (enum tfm_plat_err_t)status;
        }
    }

    status = bl1_derive_key(psa_key_id, label, label_len,
                            context_ptr, context_ptr_len,
                            (uint8_t *)p_kmu_slot_buf, key_size);
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }

    if (key_buf != 0) {
        status = psa_destroy_key(psa_key_id);
        if (status != PSA_SUCCESS) {
            FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_DERIVE_KEY_DESTROY_KEY_FAILED);
            return TFM_PLAT_ERR_BL1_MAIN_DERIVE_KEY_DESTROY_KEY_FAILED;
        }
    }

    /* Due to limitations in CryptoCell, any key that needs to be used for
     * AES-CCM needs to be duplicated into a second slot.
     */
    if (setup_aes_aead_key) {
        plat_err = duplicate_into_next_slot(slot, aead_export_config);
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }
    }

    plat_err = set_export_config_and_lock_key(slot, export_config);

    return plat_err;
}

enum tfm_plat_err_t setup_key_from_otp(enum rse_kmu_slot_id_t slot,
                                       enum tfm_otp_element_id_t otp_id,
                                       const struct kmu_key_export_config_t *export_config,
                                       const struct kmu_key_export_config_t *aead_export_config,
                                       bool setup_aes_aead_key)
{
    enum tfm_plat_err_t plat_err;
    enum kmu_error_t kmu_err;
    volatile uint32_t *p_kmu_slot_buf;
    const size_t key_size = key_size_from_export_config(export_config);
    size_t kmu_slot_size;

    kmu_err = kmu_get_key_buffer_ptr(&KMU_DEV_S, slot, &p_kmu_slot_buf, &kmu_slot_size);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }

    if (key_size > kmu_slot_size) {
        FATAL_ERR(TFM_PLAT_ERR_KEY_DERIVATION_KEY_FROM_OTP_SLOT_TOO_SMALL);
        return TFM_PLAT_ERR_KEY_DERIVATION_KEY_FROM_OTP_SLOT_TOO_SMALL;
    }

    plat_err = tfm_plat_otp_read(otp_id, key_size, (uint8_t *)p_kmu_slot_buf);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    /* Due to limitations in CryptoCell, any key that needs to be used for
     * AES-CCM needs to be duplicated into a second slot.
     */
    if (setup_aes_aead_key) {
        plat_err = duplicate_into_next_slot(slot, aead_export_config);
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }
    }

    plat_err = set_export_config_and_lock_key(slot, export_config);

    return plat_err;
}

enum tfm_plat_err_t setup_key_from_rng(enum rse_kmu_slot_id_t slot,
                                       const struct kmu_key_export_config_t *export_config,
                                       const struct kmu_key_export_config_t *aead_export_config,
                                       bool setup_aes_aead_key)
{
    enum tfm_plat_err_t plat_err;
    enum kmu_error_t kmu_err;
    volatile uint32_t *p_kmu_slot_buf;
    const size_t key_size = key_size_from_export_config(export_config);
    size_t kmu_slot_size;
    psa_status_t status;

    kmu_err = kmu_get_key_buffer_ptr(&KMU_DEV_S, slot, &p_kmu_slot_buf, &kmu_slot_size);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }

    if (key_size > kmu_slot_size) {
        FATAL_ERR(TFM_PLAT_ERR_KEY_DERIVATION_RNG_SLOT_TOO_SMALL);
        return TFM_PLAT_ERR_KEY_DERIVATION_RNG_SLOT_TOO_SMALL;
    }

    status = psa_generate_random((uint8_t *)p_kmu_slot_buf, key_size);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_SETUP_KEY_FROM_RNG_GENERATE_RANDOM_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_SETUP_KEY_FROM_RNG_GENERATE_RANDOM_FAILED;
    }

    /* Due to limitations in CryptoCell, any key that needs to be used for
     * AES-CCM needs to be duplicated into a second slot.
     */
    if (setup_aes_aead_key) {
        plat_err = duplicate_into_next_slot(slot, aead_export_config);
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }
    }

    plat_err = set_export_config_and_lock_key(slot, export_config);

    return plat_err;
}

/* An all-zero, 256-bit key */
static const uint32_t zero_key[8] = {0};

static enum tfm_plat_err_t setup_key_from_buf(enum rse_kmu_slot_id_t slot,
                                              volatile const uint32_t *key_buf,
                                              size_t key_buf_size,
                                              const struct kmu_key_export_config_t *export_config,
                                              const struct kmu_key_export_config_t *aead_export_config,
                                              bool setup_aes_aead_key)
{
    enum tfm_plat_err_t plat_err;
    enum kmu_error_t kmu_err;
    volatile uint32_t *p_kmu_slot_buf;
    const size_t key_size = key_size_from_export_config(export_config);
    size_t kmu_slot_size;

    if (key_buf_size < key_size) {
        FATAL_ERR(TFM_PLAT_ERR_KEY_DERIVATION_KEY_FROM_BUF_KEY_BUF_TOO_SMALL);
        return TFM_PLAT_ERR_KEY_DERIVATION_KEY_FROM_BUF_KEY_BUF_TOO_SMALL;
    }

    kmu_err = kmu_get_key_buffer_ptr(&KMU_DEV_S, slot, &p_kmu_slot_buf, &kmu_slot_size);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }

    if (key_size > kmu_slot_size) {
        FATAL_ERR(TFM_PLAT_ERR_KEY_DERIVATION_KEY_FROM_BUF_SLOT_TOO_SMALL);
        return TFM_PLAT_ERR_KEY_DERIVATION_KEY_FROM_BUF_SLOT_TOO_SMALL;
    }

    dpa_hardened_word_copy(p_kmu_slot_buf, key_buf, key_size / sizeof(uint32_t));

    /* Due to limitations in CryptoCell, any key that needs to be used for
     * AES-CCM needs to be duplicated into a second slot.
     */
    if (setup_aes_aead_key) {
        plat_err = duplicate_into_next_slot(slot, aead_export_config);
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }
    }

    plat_err = set_export_config_and_lock_key(slot, export_config);

    return plat_err;
}

static enum tfm_plat_err_t
setup_hardware_key_or_zero_key(enum rse_kmu_slot_id_t slot,
                               enum rse_kmu_slot_id_t *input_slot,
                               const uint32_t **key_buf)
{
    assert((slot == (enum rse_kmu_slot_id_t)KMU_HW_SLOT_HUK) ||
           (slot == (enum rse_kmu_slot_id_t)KMU_HW_SLOT_GUK) ||
           (slot == (enum rse_kmu_slot_id_t)KMU_HW_SLOT_KP_CM) ||
           (slot == (enum rse_kmu_slot_id_t)KMU_HW_SLOT_KP_DM));
    const enum kmu_error_t kmu_err = kmu_get_slot_invalid(&KMU_DEV_S, slot);

    if (kmu_err == KMU_ERROR_NONE) {
        /* If the slot is valid, use it. This is what we expect in Secure Boot
         * enable configurations, for example in PCI
         */
        *input_slot = slot;
        *key_buf = NULL;
    } else if (kmu_err == KMU_ERROR_SLOT_INVALIDATED) {
        /* If the slot has been invalidated, that means that debug is open so
         * it is acceptable to work with an all-zero key, for example in TCI or
         * PCI-dev or PCI with debug open if allowed.
         */
        *input_slot = (enum rse_kmu_slot_id_t)0;
        *key_buf = zero_key;
    } else {
        return (enum tfm_plat_err_t)kmu_err;
    }
    return TFM_PLAT_ERR_SUCCESS;
}

static bool is_kmu_slot_locked(enum rse_kmu_slot_id_t slot)
{
    const enum kmu_error_t locked = kmu_get_key_locked(&KMU_DEV_S, slot);
    const enum kmu_error_t config_locked =
        kmu_get_key_export_config_locked(&KMU_DEV_S, slot);

    return ((config_locked == KMU_ERROR_SLOT_LOCKED) ||
            (locked == KMU_ERROR_SLOT_LOCKED));
}

enum tfm_plat_err_t rse_setup_iak_seed(uint32_t *huk_buf, size_t huk_size)
{
    const uint8_t iak_seed_label[] = "BL1_IAK_SEED_DERIVATION";
    enum tfm_plat_err_t plat_err;
    enum kmu_error_t kmu_err;
    enum rse_kmu_slot_id_t input_slot;
    const uint32_t *key_buf;

    const boot_state_include_mask_t boot_state_config =
        RSE_BOOT_STATE_INCLUDE_NONE;

    if (huk_buf) {
        assert(huk_size == 32);
        if (huk_size != 32) {
            FATAL_ERR(TFM_PLAT_ERR_KEY_DERIVATION_IAK_SEED_INVALID_HUK_SIZE);
            return TFM_PLAT_ERR_KEY_DERIVATION_IAK_SEED_INVALID_HUK_SIZE;
        }
    }

    /* If IAK_SEED slot is locked, invalidate it first */
    if (is_kmu_slot_locked(RSE_KMU_SLOT_IAK_SEED)) {
        kmu_err = kmu_set_slot_invalid(&KMU_DEV_S, RSE_KMU_SLOT_IAK_SEED);
        if (kmu_err != KMU_ERROR_NONE) {
            return (enum tfm_plat_err_t)kmu_err;
        }
    }

    if (huk_buf == NULL) {
        plat_err = setup_hardware_key_or_zero_key(
            (enum rse_kmu_slot_id_t)KMU_HW_SLOT_HUK, &input_slot, &key_buf);
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }
    } else {
        /* Just use 0 as the value is not used when the key_buf is not NULL */
        input_slot = (enum rse_kmu_slot_id_t)0;
        key_buf = huk_buf;
    }

    /* This derives from HUK, there is a typo in the spec, not from GUK.
     * FixMe: this should be configurable per platform
     */
    plat_err = setup_key_from_derivation(
        (enum kmu_hardware_keyslot_t)input_slot, key_buf, iak_seed_label,
        sizeof(iak_seed_label), NULL, 0, RSE_KMU_SLOT_IAK_SEED,
        &aes_key0_export_config, NULL, false, boot_state_config);

    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    /* TODO: Should be removed once setup_key properly locks KMU slots */
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, RSE_KMU_SLOT_IAK_SEED);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

#ifdef RSE_BOOT_KEYS_CCA
enum tfm_plat_err_t rse_setup_dak_seed(void)
{
    const uint8_t dak_seed_label[]  = "BL1_DAK_SEED_DERIVATION";
    enum tfm_plat_err_t plat_err;
    enum rse_kmu_slot_id_t input_slot;
    const uint32_t *key_buf;
#ifdef PLATFORM_PSA_ADAC_SECURE_DEBUG
    const boot_state_include_mask_t boot_state_config =
        RSE_BOOT_STATE_INCLUDE_LCS | RSE_BOOT_STATE_INCLUDE_DCU_STATE;
#else
    const boot_state_include_mask_t boot_state_config =
        RSE_BOOT_STATE_INCLUDE_LCS;
#endif /* PLATFORM_PSA_ADAC_SECURE_DEBUG */

    plat_err = setup_hardware_key_or_zero_key(
        (enum rse_kmu_slot_id_t)KMU_HW_SLOT_HUK, &input_slot, &key_buf);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    return setup_key_from_derivation(
        (enum kmu_hardware_keyslot_t)input_slot, key_buf, dak_seed_label,
        sizeof(dak_seed_label), NULL, 0, RSE_KMU_SLOT_DAK_SEED,
        &aes_key0_export_config, NULL, false, boot_state_config);
}
#endif /* RSE_BOOT_KEYS_CCA */

#ifdef RSE_BOOT_KEYS_DPE
enum tfm_plat_err_t rse_setup_rot_cdi(void)
{
    const uint8_t rot_cdi_label[] = "BL1_ROT_CDI_DERIVATION";
    enum tfm_plat_err_t plat_err;
    enum rse_kmu_slot_id_t input_slot;
    const uint32_t *key_buf;
#ifdef PLATFORM_PSA_ADAC_SECURE_DEBUG
    const boot_state_include_mask_t boot_state_config =
        RSE_BOOT_STATE_INCLUDE_LCS | RSE_BOOT_STATE_INCLUDE_TP_MODE |
        RSE_BOOT_STATE_INCLUDE_BL1_HASH | RSE_BOOT_STATE_INCLUDE_REPROVISIONING_BITS |
        RSE_BOOT_STATE_INCLUDE_DCU_STATE;
#else
    const boot_state_include_mask_t boot_state_config =
        RSE_BOOT_STATE_INCLUDE_LCS | RSE_BOOT_STATE_INCLUDE_TP_MODE |
        RSE_BOOT_STATE_INCLUDE_BL1_HASH | RSE_BOOT_STATE_INCLUDE_REPROVISIONING_BITS;
#endif /* PLATFORM_PSA_ADAC_SECURE_DEBUG */

    plat_err = setup_hardware_key_or_zero_key(
        (enum rse_kmu_slot_id_t)KMU_HW_SLOT_HUK, &input_slot, &key_buf);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    return setup_key_from_derivation(
        (enum kmu_hardware_keyslot_t)input_slot, key_buf, rot_cdi_label,
        sizeof(rot_cdi_label), NULL, 0, RSE_KMU_SLOT_ROT_CDI,
        &aes_key0_export_config, NULL, false, boot_state_config);
}
#endif /* RSE_BOOT_KEYS_DPE */

#ifdef RSE_BOOT_KEYS_BINDING
enum tfm_plat_err_t rse_setup_image_binding_key(const uint8_t *context, size_t context_len)
{
    enum tfm_plat_err_t plat_err;
    enum tfm_plat_err_t err;
    enum kmu_error_t kmu_err;
    enum rse_kmu_slot_id_t input_slot;
    const uint32_t *key_buf;
    const uint8_t binding_key_label[] = "BL1_MAIN_IMAGE_BINDING_KEY_DERIVATION";
    const boot_state_include_mask_t boot_state_config = RSE_BOOT_STATE_INCLUDE_NONE;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_BINDING_KEY_HUK_SETUP);
    plat_err = setup_hardware_key_or_zero_key(
        (enum rse_kmu_slot_id_t)KMU_HW_SLOT_HUK, &input_slot, &key_buf);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_BINDING_KEY_DERIVE);
    err = setup_key_from_derivation(
        (enum kmu_hardware_keyslot_t)input_slot, key_buf, binding_key_label,
        sizeof(binding_key_label), context, context_len,
        RSE_KMU_SLOT_SECURE_BINDING_KEY,
        &aes_key0_export_config, &aes_key1_export_config, true,
        boot_state_config);

    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    /* Lock the key slot */
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_BINDING_KEY_LOCK_PRIMARY);
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, RSE_KMU_SLOT_SECURE_BINDING_KEY);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_BINDING_KEY_LOCK_SECONDARY);
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, RSE_KMU_SLOT_SECURE_BINDING_KEY + 1);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}
#endif /* RSE_BOOT_KEYS_BINDING */

enum tfm_plat_err_t rse_derive_vhuk_seed(uint32_t *vhuk_seed, size_t vhuk_seed_buf_len,
                                         size_t *vhuk_seed_size)
{
    const uint8_t vhuk_seed_label[]  = "VHUK_SEED_DERIVATION";
    enum tfm_plat_err_t plat_err;
    enum rse_kmu_slot_id_t input_slot;
    const uint32_t *key_buf;
    psa_status_t status;
    psa_key_id_t psa_key_id;
    bool destroy_key_after_use;
    psa_key_attributes_t key_attr = PSA_KEY_ATTRIBUTES_INIT;

    if (vhuk_seed_buf_len < 32) {
        return 1;
    }

    plat_err = setup_hardware_key_or_zero_key((enum rse_kmu_slot_id_t)KMU_HW_SLOT_HUK,
                                              &input_slot, &key_buf);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    if (key_buf == NULL) {
        status = cc3xx_get_opaque_key(input_slot, &psa_key_id);
        destroy_key_after_use = false;
    } else {
        psa_set_key_type(&key_attr, PSA_KEY_TYPE_AES);
        psa_set_key_bits(&key_attr, 256);
        psa_set_key_usage_flags(&key_attr, PSA_KEY_USAGE_DERIVE);
        psa_set_key_algorithm(&key_attr, PSA_ALG_SP800_108_COUNTER_CMAC);
        psa_set_key_lifetime(&key_attr, PSA_KEY_LIFETIME_VOLATILE);
        status = psa_import_key(&key_attr, (const uint8_t *)key_buf,
                                sizeof(zero_key), &psa_key_id);
        destroy_key_after_use = true;
    }
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }

    status = bl1_derive_key(psa_key_id, vhuk_seed_label, sizeof(vhuk_seed_label),
                            NULL, 0, (uint8_t *)vhuk_seed, 32);
    if (destroy_key_after_use) {
        psa_status_t destroy_status = psa_destroy_key(psa_key_id);

        if (status == PSA_SUCCESS) {
            status = destroy_status;
        }
    }
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }

    *vhuk_seed_size = 32;

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_setup_vhuk(const uint8_t *vhuk_seeds, size_t vhuk_seeds_len)
{
    enum tfm_plat_err_t plat_err;
    enum rse_kmu_slot_id_t input_slot;
    const uint32_t *key_buf;
    const boot_state_include_mask_t boot_state_config =
        RSE_BOOT_STATE_INCLUDE_LCS | RSE_BOOT_STATE_INCLUDE_TP_MODE |
        RSE_BOOT_STATE_INCLUDE_BL1_HASH | RSE_BOOT_STATE_INCLUDE_REPROVISIONING_BITS;

    plat_err = setup_hardware_key_or_zero_key(
        (enum rse_kmu_slot_id_t)KMU_HW_SLOT_GUK, &input_slot, &key_buf);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    return setup_key_from_derivation((enum kmu_hardware_keyslot_t)input_slot, key_buf, vhuk_seeds,
                                     vhuk_seeds_len, NULL, 0, RSE_KMU_SLOT_VHUK,
                                     &aes_key0_export_config, NULL, false,
                                     boot_state_config);
}

static enum tfm_plat_err_t rse_setup_session_key_with_input(const uint8_t *seed, size_t seed_len,
                                                            uint32_t input_key_id,
                                                            uint32_t output_slot)
{
    enum tfm_plat_err_t plat_err;
    enum kmu_error_t kmu_err;
    const boot_state_include_mask_t boot_state_config = RSE_BOOT_STATE_INCLUDE_NONE;
    const uint8_t session_key_label[] = "SFCP_SESSION_KEY_DERIVATION";

    plat_err = setup_key_from_derivation(input_key_id, NULL, session_key_label,
                                         sizeof(session_key_label), seed, seed_len, output_slot,
                                         &aes_key0_export_config, &aes_key1_export_config, true,
                                         boot_state_config);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    /* TODO: Should be removed once setup_key properly locks KMU slots */
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, output_slot);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    kmu_err = kmu_set_key_locked(&KMU_DEV_S, output_slot + 1);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_setup_session_key(const uint8_t *seed, size_t seed_len, uint32_t *key_id)
{
    *key_id = RSE_KMU_SLOT_SESSION_KEY_MIN;

    return rse_setup_session_key_with_input(seed, seed_len, KMU_HW_SLOT_GUK, *key_id);
}

enum tfm_plat_err_t rse_rekey_session_key(const uint8_t *seed, size_t seed_len,
                                          uint32_t input_key_id, uint32_t *output_key_id)
{
    enum tfm_plat_err_t plat_err;

    /* Make sure we leave space for additional AEAD key */
    if ((input_key_id + 2 + 1) > RSE_KMU_SLOT_SESSION_KEY_MAX) {
        FATAL_ERR(TFM_PLAT_ERR_KEY_DERIVATION_INVALID_SESSION_KEY_OUTPUT_SLOT);
        return TFM_PLAT_ERR_KEY_DERIVATION_INVALID_SESSION_KEY_OUTPUT_SLOT;
    }

    *output_key_id = input_key_id + 2;

    plat_err = rse_setup_session_key_with_input(seed, seed_len, input_key_id, *output_key_id);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    plat_err = rse_invalidate_session_key(input_key_id);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_invalidate_session_key(uint32_t key_id)
{
    enum kmu_error_t kmu_err;

    kmu_err = kmu_set_slot_invalid(&KMU_DEV_S, key_id);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }

    kmu_err = kmu_set_slot_invalid(&KMU_DEV_S, key_id + 1);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t derive_using_krtl_or_zero_key(const uint8_t *label,
                                                         size_t label_len,
                                                         const uint8_t *context,
                                                         size_t context_len,
                                                         enum rse_kmu_slot_id_t output_slot,
                                                         boot_state_include_mask_t mask)
{
    enum tfm_plat_err_t plat_err;
    uint32_t zero_key[8] = {0};
    enum kmu_error_t kmu_err;
    enum lcm_tp_mode_t tp_mode;
    enum lcm_bool_t sp_enabled;
    enum rse_kmu_slot_id_t input_slot;
    enum lcm_error_t lcm_err;
    uint32_t *key_buf;
    bool use_zero_key;

    lcm_err = lcm_get_tp_mode(&LCM_DEV_S, &tp_mode);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    lcm_err = lcm_get_sp_enabled(&LCM_DEV_S, &sp_enabled);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    if (sp_enabled != LCM_TRUE) {
        FATAL_ERR(TFM_PLAT_ERR_KEY_DERIVATION_SP_NOT_ENABLED);
        return TFM_PLAT_ERR_KEY_DERIVATION_SP_NOT_ENABLED;
    }

    if ((tp_mode != LCM_TP_MODE_TCI) && (tp_mode != LCM_TP_MODE_PCI)) {
        FATAL_ERR(TFM_PLAT_ERR_KEY_DERIVATION_INVALID_TP_MODE);
        return (enum tfm_plat_err_t) TFM_PLAT_ERR_KEY_DERIVATION_INVALID_TP_MODE;
    }

#if LCM_VERSION == 1
    /* RSE1.6 LCM has a dummy RTL key which
     * can be used in the same way as the PCI key
     */
    use_zero_key = false;
#elif LCM_VERSION == 0
    use_zero_key = (tp_mode == LCM_TP_MODE_TCI);
#endif

    if (use_zero_key) {
        input_slot = (enum rse_kmu_slot_id_t)0;
        key_buf = zero_key;
    } else {
        input_slot = (enum rse_kmu_slot_id_t)KMU_HW_SLOT_KRTL;
        key_buf = NULL;
    }

    plat_err = setup_key_from_derivation((enum kmu_hardware_keyslot_t)input_slot,
                                   key_buf, label, label_len, context, context_len, output_slot,
                                   &aes_key0_export_config, NULL, false, mask);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    /* Until we can lock all the keys, just lock the ones only used in
     * BL1/provisioning.
     */
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, output_slot);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_setup_master_key(const uint8_t *label, size_t label_len,
                                         const uint8_t *context, size_t context_len)
{
    return derive_using_krtl_or_zero_key(label, label_len,
                                         context, context_len,
                                         RSE_KMU_SLOT_MASTER_KEY,
                                         RSE_BOOT_STATE_INCLUDE_NONE);
}

enum tfm_plat_err_t rse_setup_export_key(const uint8_t *label, size_t label_len,
                                         const uint8_t *context, size_t context_len)
{
    enum tfm_plat_err_t err;
    enum kmu_error_t kmu_err;

    err = setup_key_from_derivation((enum kmu_hardware_keyslot_t)RSE_KMU_SLOT_MASTER_KEY,
                                     NULL, label, label_len,
                                     context, context_len,
                                     RSE_KMU_SLOT_EXPORT_KEY,
                                     &aes_key0_export_config, NULL,
                                     false, RSE_BOOT_STATE_INCLUDE_NONE);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    /*
     * Until we can lock all the keys, just lock the ones only used in
     * BL1/provisioning.
     */
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, RSE_KMU_SLOT_EXPORT_KEY);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_setup_provisioning_key(const uint8_t *label, size_t label_len,
                                               const uint8_t *context, size_t context_len)
{
    enum tfm_plat_err_t err;
    enum kmu_error_t kmu_err;

    err = setup_key_from_derivation((enum kmu_hardware_keyslot_t)RSE_KMU_SLOT_MASTER_KEY,
                                     NULL, label, label_len,
                                     context, context_len,
                                     RSE_KMU_SLOT_PROVISIONING_KEY,
                                     &aes_key0_export_config,
                                     &aes_key1_export_config,
                                     true, RSE_BOOT_STATE_INCLUDE_NONE);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    /* Until we can lock all the keys, just lock the ones only used in
     * BL1/provisioning.
     */
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, RSE_KMU_SLOT_PROVISIONING_KEY);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    kmu_err = kmu_set_key_locked(&KMU_DEV_S, RSE_KMU_SLOT_PROVISIONING_KEY + 1);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t setup_authentication_key(
    enum rse_kmu_slot_id_t seed_slot,
    enum rse_kmu_slot_id_t output_slot,
    const uint8_t *key_label,
    size_t key_label_len,
    bool invalidate_seed)
{
    enum tfm_plat_err_t err;
    enum kmu_error_t kmu_err;
    enum rse_kmu_slot_id_t input_slot;
    const uint32_t *key_buf;
    const boot_state_include_mask_t boot_state_config = RSE_BOOT_STATE_INCLUDE_NONE;

    if (is_kmu_slot_locked(output_slot)) {
        return TFM_PLAT_ERR_SUCCESS;
    }

    err = setup_hardware_key_or_zero_key(seed_slot, &input_slot, &key_buf);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err =  setup_key_from_derivation(
                (enum kmu_hardware_keyslot_t)input_slot, key_buf,
                key_label, key_label_len, NULL, 0,
                output_slot,
                &aes_key0_export_config, NULL,
                false, boot_state_config);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    /* Lock the key slot */
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, output_slot);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t) kmu_err;
    }

    if (invalidate_seed) {
        kmu_err = kmu_set_slot_invalid(&KMU_DEV_S, seed_slot);
        if (kmu_err != KMU_ERROR_NONE) {
            return (enum tfm_plat_err_t)kmu_err;
        }
    }

    return TFM_PLAT_ERR_SUCCESS;
}

#ifdef RSE_OTP_AREA_AUTHENTICATION
enum tfm_plat_err_t rse_setup_otp_area_authentication_key_from_seed(
    enum rse_kmu_slot_id_t output_slot,
    const uint8_t *key_label,
    size_t key_label_len,
    const uint32_t *seed_buf,
    size_t seed_buf_len)
{
    enum tfm_plat_err_t err;
    enum kmu_error_t kmu_err;

    if ((key_label == NULL) || (seed_buf == NULL)) {
        FATAL_ERR(TFM_PLAT_ERR_INVALID_INPUT);
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    err = setup_key_from_derivation(
              (enum kmu_hardware_keyslot_t)0, seed_buf,
              key_label, key_label_len, NULL, 0,
              output_slot, &aes_key0_export_config, NULL,
              false, RSE_BOOT_STATE_INCLUDE_NONE);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    /* TODO FIXME remove this when all keys can be locked. */
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, output_slot);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}
#endif /* RSE_OTP_AREA_AUTHENTICATION */

enum tfm_plat_err_t rse_setup_cm_authentication_key(void)
{
    const uint8_t key_label[] = "CM_AUTHENTICATION_KEY_DERIVATION";

    /* This is the final BL1 derivation from the CM authentication seed. */
    return setup_authentication_key(RSE_KMU_SLOT_CM_AUTHENTICATION_KEY_SEED,
                                    RSE_KMU_SLOT_CM_AUTHENTICATION_KEY,
                                    key_label, sizeof(key_label), true);
}

enum tfm_plat_err_t rse_setup_dm_authentication_key(void)
{
    const uint8_t key_label[] = "DM_AUTHENTICATION_KEY_DERIVATION";

    /* This is the final BL1 derivation from the DM authentication seed. */
    return setup_authentication_key(RSE_KMU_SLOT_DM_AUTHENTICATION_KEY_SEED,
                                    RSE_KMU_SLOT_DM_AUTHENTICATION_KEY,
                                    key_label, sizeof(key_label), true);
}

enum tfm_plat_err_t rse_setup_cm_otp_area_authentication_key(void)
{
    const uint8_t key_label[] = "CM_OTP_AREA_AUTHENTICATION_KEY_DERIVATION";

    /* Keep the seed valid for the later CM authentication-key derivation. */
    return setup_authentication_key(RSE_KMU_SLOT_CM_AUTHENTICATION_KEY_SEED,
                                    RSE_KMU_SLOT_CM_OTP_AREA_AUTHENTICATION_KEY,
                                    key_label, sizeof(key_label), false);
}

enum tfm_plat_err_t rse_setup_dm_otp_area_authentication_key(void)
{
    const uint8_t key_label[] = "DM_OTP_AREA_AUTHENTICATION_KEY_DERIVATION";

    /* Keep the seed valid for the later DM authentication-key derivation. */
    return setup_authentication_key(RSE_KMU_SLOT_DM_AUTHENTICATION_KEY_SEED,
                                    RSE_KMU_SLOT_DM_OTP_AREA_AUTHENTICATION_KEY,
                                    key_label, sizeof(key_label), false);
}

enum tfm_plat_err_t rse_setup_cm_image_encryption_keys(bool use_zero_key)
{
    enum tfm_plat_err_t plat_err;
    enum kmu_error_t kmu_err;

    if (use_zero_key) {
        plat_err = setup_key_from_buf(RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY,
                                      zero_key, sizeof(zero_key),
                                      &aes_key0_export_config, NULL, false);
    } else {
        plat_err = setup_key_from_otp(RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY,
                                      PLAT_OTP_ID_CM_IMAGE_ENCRYPTION_KEY,
                                      &aes_key0_export_config, NULL, false);
    }
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    /* TODO FIXME remove this when all keys can be locked. */
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }

#ifdef TFM_RUNTIME_DECRYPTION
    if (use_zero_key) {
        plat_err = setup_key_from_buf(RSE_KMU_SLOT_RUNTIME_KEK,
                                      zero_key, sizeof(zero_key),
                                      &aes_key0_export_config, NULL, false);
    } else {
        plat_err = setup_key_from_otp(RSE_KMU_SLOT_RUNTIME_KEK,
                                      PLAT_OTP_ID_CM_IMAGE_ENCRYPTION_KEY,
                                      &aes_key0_export_config, NULL, false);
    }
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }
#endif /* TFM_RUNTIME_DECRYPTION */

#ifdef RSE_XIP
    if (use_zero_key) {
        plat_err = setup_key_from_buf(RSE_KMU_SLOT_SECURE_SIC_ENCRYPTION_KEY,
                                      zero_key, sizeof(zero_key),
                                      &sic_dr0_export_config, NULL, false);
    } else {
        plat_err = setup_key_from_otp(RSE_KMU_SLOT_SECURE_SIC_ENCRYPTION_KEY,
                                      PLAT_OTP_ID_CM_IMAGE_ENCRYPTION_KEY,
                                      &sic_dr0_export_config, NULL, false);
    }
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    /* TODO FIXME remove this when all keys can be locked. */
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, RSE_KMU_SLOT_SECURE_SIC_ENCRYPTION_KEY);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }
#endif /* RSE_XIP */

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_setup_dm_image_encryption_keys(bool use_zero_key)
{
    enum tfm_plat_err_t plat_err;
    enum kmu_error_t kmu_err;

    if (use_zero_key) {
        plat_err = setup_key_from_buf(RSE_KMU_SLOT_DM_IMAGE_ENCRYPTION_KEY,
                                      zero_key, sizeof(zero_key),
                                      &aes_key0_export_config, NULL, false);
    } else {
        plat_err = setup_key_from_otp(RSE_KMU_SLOT_DM_IMAGE_ENCRYPTION_KEY,
                                      PLAT_OTP_ID_DM_IMAGE_ENCRYPTION_KEY,
                                      &aes_key0_export_config, NULL, false);
    }
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    /* TODO FIXME remove this when all keys can be locked. */
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, RSE_KMU_SLOT_DM_IMAGE_ENCRYPTION_KEY);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }

#ifdef RSE_XIP
    if (use_zero_key) {
        plat_err = setup_key_from_buf(RSE_KMU_SLOT_NON_SECURE_SIC_ENCRYPTION_KEY,
                                      zero_key, sizeof(zero_key),
                                      &sic_dr1_export_config, NULL, false);
    } else {
        plat_err = setup_key_from_otp(RSE_KMU_SLOT_NON_SECURE_SIC_ENCRYPTION_KEY,
                                      PLAT_OTP_ID_DM_IMAGE_ENCRYPTION_KEY,
                                      &sic_dr1_export_config, NULL, false);
    }
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    /* TODO FIXME remove this when all keys can be locked. */
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, RSE_KMU_SLOT_NON_SECURE_SIC_ENCRYPTION_KEY);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }
#endif /* RSE_XIP */

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_setup_cc3xx_pka_sram_encryption_key(void)
{
    enum tfm_plat_err_t plat_err;
    enum kmu_error_t kmu_err;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PKA_SRAM_KEY_GENERATE);
    plat_err = setup_key_from_rng(RSE_KMU_SLOT_CC3XX_PKA_SRAM_ENCRYPTION_KEY,
                            &cc3xx_pka_sram_key_config, NULL, false);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    /* TODO FIXME remove this when all keys can be locked. */
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PKA_SRAM_KEY_LOCK);
    kmu_err = kmu_set_key_locked(&KMU_DEV_S, RSE_KMU_SLOT_CC3XX_PKA_SRAM_ENCRYPTION_KEY);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }

    /* Load the PKA encryption key, now that it is set up */
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PKA_SRAM_KEY_EXPORT);
    kmu_err = kmu_export_key(&KMU_DEV_S, RSE_KMU_SLOT_CC3XX_PKA_SRAM_ENCRYPTION_KEY);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}
