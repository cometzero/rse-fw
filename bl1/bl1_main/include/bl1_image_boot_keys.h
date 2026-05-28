/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __BL1_IMAGE_BOOT_KEYS_H__
#define __BL1_IMAGE_BOOT_KEYS_H__

#include "image.h"
#include "tfm_plat_defs.h"

/**
 * @brief Set up the initial BL1 boot key state.
 *
 * In non-secure lifecycle states, invalidates the hardware keys before any
 * image-specific boot key setup is performed so later boot stages use the
 * zero-key path.
 *
 * @return int Status code indicating success or failure.
 */
int bl1_setup_initial_keys(void);

/**
 * @brief Invalidate BL2 decryption keys left behind by a failed boot attempt.
 *
 * Invalidates any pre-decrypt image-encryption KMU slots that may have been
 * programmed before a boot attempt failed, so the next attempt can recreate
 * them from a clean state.
 *
 * @return enum tfm_plat_err_t Platform status code indicating success or failure.
 */
enum tfm_plat_err_t bl1_invalidate_decryption_keys(void);

/**
 * @brief Invalidate the BL2 image binding key after it has been used.
 *
 * Invalidates the KMU slots holding the derived image binding key so it does
 * not remain programmed after BL1 has finished the binding validation or
 * binding update flow.
 *
 * @return enum tfm_plat_err_t Platform status code indicating success or failure.
 */
enum tfm_plat_err_t bl1_invalidate_binding_key(void);

/**
 * @brief Transition into insecure state for an image if validation requires it.
 *
 * Invalidates hardware-backed keys when the verified image requires the
 * zero-key path and, when requested, prepares the pre-decrypt image
 * encryption key for the selected key domain.
 *
 * @param[in] image Pointer to the BL2 image metadata.
 * @param[in] setup_decryption_key Whether to set up the CM image decryption
 *                                 key for a following decrypt step.
 *
 * @return int Status code indicating success or failure.
 */
int bl1_prepare_insecure_image_boot(const struct bl1_main_image_t *image,
                                    bool setup_decryption_key);

/**
 * @brief Set up the remaining BL2 image boot keys for the supplied image.
 *
 * Programs the post-authentication BL2 boot keys after validation and, if
 * required, after decryption and image binding have completed.
 *
 * @param[in] image Pointer to the BL2 image metadata used to determine the key transition.
 *
 * @return int Status code indicating success or failure.
 */
int bl1_setup_remaining_keys(const struct bl1_main_image_t *image);

#endif /* __BL1_IMAGE_BOOT_KEYS_H__ */
