/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_KMU_KEYS_H__
#define __RSE_KMU_KEYS_H__

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "tfm_plat_defs.h"
#include "rse_kmu_slot_ids.h"
#include "kmu_drv.h"
#include "rse_boot_state.h"
#include "tfm_plat_otp.h"

#ifdef __cplusplus
extern "C" {
#endif

enum tfm_plat_err_t setup_key_from_derivation(enum kmu_hardware_keyslot_t input_key_id,
                                              const uint32_t *key_buf,
                                              const uint8_t *label, size_t label_len,
                                              const uint8_t *context, size_t context_len,
                                              enum rse_kmu_slot_id_t slot,
                                              const struct kmu_key_export_config_t *export_config,
                                              const struct kmu_key_export_config_t *aead_export_config,
                                              bool setup_aes_aead_key, boot_state_include_mask_t mask);

enum tfm_plat_err_t setup_key_from_otp(enum rse_kmu_slot_id_t slot,
                                       enum tfm_otp_element_id_t otp_id,
                                       const struct kmu_key_export_config_t *export_config,
                                       const struct kmu_key_export_config_t *aead_export_config,
                                       bool setup_aes_aead_key);

enum tfm_plat_err_t setup_key_from_rng(enum rse_kmu_slot_id_t slot,
                                       const struct kmu_key_export_config_t *export_config,
                                       const struct kmu_key_export_config_t *aead_export_config,
                                       bool setup_aes_aead_key);

/**
 * \brief                     Derive a VHUK seed.
 *
 * \param[out] vhuk_seed         The buffer to derive the seed into.
 * \param[in]  vhuk_seed_buf_len The size of the seed buffer.
 * \param[out] vhuk_seed_size    The size of the seed.
 *
 * \return                       TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_derive_vhuk_seed(uint32_t *vhuk_seed, size_t vhuk_seed_buf_len,
                                         size_t *vhuk_seed_size);

/**
 * @brief                     Setup the IAK seed and lock in a KMU slot.
 *
 * @note                      This function derives from HUK. The HUK bytes can
 *                            be passed as raw input to this function in case
 *                            the HUK KMU slot is not yet available. In case
 *                            the HUK passed is NULL, the function derives
 *                            from the HUK KMU slot
 *
 * @param[in] huk_buf         The buffer containing the HUK from which to derive IAK_SEED
 * @param[in] huk_size        The size in bytes for the \p huk_buf buffer
 *
 * @return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_iak_seed(uint32_t *huk_buf, size_t huk_size);

/**
 * \brief                     setup the DAK seed, and lock in a KMU slot.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_dak_seed(void);

/**
 * \brief                     setup the RoT CDI, and lock in a KMU slot.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_rot_cdi(void);

/**
 * \brief                     setup the image binding key, and lock in a KMU slot.
 *
 * \param[in]  context        Derivation context tied to the verified image signer set.
 * \param[in]  context_len    Size in bytes of \p context.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_image_binding_key(const uint8_t *context, size_t context_len);

/**
 * \brief                     setup the VHUK, and lock in a KMU slot.
 *
 * \param[in]  vhuk_seeds     A buffer containing the seed values.
 * \param[in]  vhuk_seeds_len The size of the vhuk_seeds buffer. This must be
 *                            RSE_AMOUNT * 32 in size.
 * \param[in]  slot           The KMU slot to setup and lock the seed into.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_vhuk(const uint8_t *vhuk_seeds, size_t vhuk_seeds_len);

/**
 * \brief                     setup the session key, and lock into two KMU
 *                            slots.
 *
 * \note                      Due to a limitation in KMU key export, keys used
 *                            for AEAD (such as this one) require two slots. The
 *                            slots used will be `slot` and `slot + 1`. It is
 *                            invalid for `slot` to be `KMU_USER_SLOT_MAX`
 *
 * \param[in]  seed           A buffer containing the seed values.
 * \param[in]  seed_len       The size of the seed buffer. This must be
 *                            32 in size.
 * \param[out] key_id         The KMU slot the session key was derived into.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_session_key(const uint8_t *seed, size_t seed_len, uint32_t *key_id);

/**
 * \brief                     rekey the session key, and lock into two KMU
 *                            slots.
 *
 * \note                      Due to a limitation in KMU key export, keys used
 *                            for AEAD (such as this one) require two slots. The
 *                            slots used will be `slot` and `slot + 1`. It is
 *                            invalid for `slot` to be `KMU_USER_SLOT_MAX`
 *
 * \param[in]  seed           A buffer containing the seed values.
 * \param[in]  seed_len       The size of the seed buffer. This must be
 *                            32 in size.
 * \param[in]  input_key_id   The KMU slot to derive the next session key from.
 * \param[out] output_key_id  The KMU slot the new session key was derived into.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_rekey_session_key(const uint8_t *seed, size_t seed_len,
                                          uint32_t input_key_id, uint32_t *output_key_id);

/**
 * \brief                     invalidate the session key
 *
 * \note                      Due to a limitation in KMU key export, keys used
 *                            for AEAD (such as this one) require two slots. The
 *                            slots used will be `slot` and `slot + 1`. It is
 *                            invalid for `slot` to be `KMU_USER_SLOT_MAX`
 *
 * \param[in] key_id          The KMU slot to invalidate
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_invalidate_session_key(uint32_t key_id);

/**
 * \brief                     Setup the master key, and lock into two KMU slots.
 *
 * \note                      Due to a limitation in KMU key export, keys used
 *                            for AEAD (such as this one) require two slots. The
 *                            slots used will be `slot` and `slot + 1`. It is
 *                            invalid for `slot` to be `KMU_USER_SLOT_MAX`
 *
 * \param[in]  slot           The KMU slot to setup and lock the seed into.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_master_key(const uint8_t *label, size_t label_len,
                                         const uint8_t *context, size_t context_len);

/**
 * \brief                     Setup the export key, and lock into KMU slot.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_export_key(const uint8_t *label, size_t label_len,
                                         const uint8_t *context, size_t context_len);

/**
 * \brief                     Setup the provisioning key, and lock into two
 *                            KMU slots.
 *
 * \note                      Due to a limitation in KMU key export, keys used
 *                            for AEAD (such as this one) require two slots. The
 *                            slots used will be `slot` and `slot + 1`. It is
 *                            invalid for `slot` to be `KMU_USER_SLOT_MAX`
 *
 * \param[in]  slot           The KMU slot to setup and lock the seed into.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_provisioning_key(const uint8_t *label, size_t label_len,
                                               const uint8_t *context, size_t context_len);

/**
 * \brief                     Setup the CM authentication key, and
 *                            lock in a KMU slot.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_cm_authentication_key(void);

/**
 * \brief                     Setup the DM authentication key, and
 *                            lock in a KMU slot.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */

enum tfm_plat_err_t rse_setup_dm_authentication_key(void);

/**
 * \brief                     Setup an OTP area authentication key from the supplied
 *                            authentication key seed, and lock it in a KMU slot.
 *
 * \param[in] output_slot     KMU slot where the derived key is stored.
 * \param[in] key_label       Key derivation label.
 * \param[in] key_label_len   Size in bytes of \p key_label.
 * \param[in] seed_buf        Authentication key seed buffer.
 * \param[in] seed_buf_len    Size in bytes of \p seed_buf.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
#ifdef RSE_OTP_AREA_AUTHENTICATION
enum tfm_plat_err_t rse_setup_otp_area_authentication_key_from_seed(
    enum rse_kmu_slot_id_t output_slot,
    const uint8_t *key_label,
    size_t key_label_len,
    const uint32_t *seed_buf,
    size_t seed_buf_len);
#endif /* RSE_OTP_AREA_AUTHENTICATION */

/**
 * \brief                     Setup the CM OTP area authentication key, and
 *                            lock in a KMU slot.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_cm_otp_area_authentication_key(void);

/**
 * \brief                     Setup the DM OTP area authentication key, and
 *                            lock in a KMU slot.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_dm_otp_area_authentication_key(void);

/**
 * \brief                     Setup the CM image decryption keys, and
 *                            lock in a KMU slot.
 *
 * \param[in]  use_zero_key   When true, use the all-zero key instead of
 *                            reading the key from OTP.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_cm_image_encryption_keys(bool use_zero_key);

/**
 * \brief                     Setup the DM image decryption keys, and
 *                            lock in a KMU slot.
 *
 * \param[in]  use_zero_key   When true, use the all-zero key instead of
 *                            reading the key from OTP.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_dm_image_encryption_keys(bool use_zero_key);

/**
 * \brief                     Setup the CC3XX PKA SRAM encryption key, and lock
 *                            into a KMU slot.
 *
 * \return                    TFM_PLAT_ERR_SUCCESS on success, non-zero on error.
 */
enum tfm_plat_err_t rse_setup_cc3xx_pka_sram_encryption_key(void);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_KMU_KEYS_H__ */
