/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __BL1_IMAGE_BOOT_KEYS_H__
#define __BL1_IMAGE_BOOT_KEYS_H__

#include "bl1_main_image.h"
#include "fih.h"
#include "tfm_plat_defs.h"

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
 * @brief Invalidate authentication keys if needed and set up the BL2 decryption key.
 *
 * For insecure zero-key images, this invalidates the authentication-related
 * keys and hardware key state once, then programs the CM image encryption key
 * used by BL1 decryption for the supplied image.
 *
 * @param[in] image Pointer to the BL2 image metadata used to determine whether
 *                  pre-decryption key preparation is required.
 *
 * @return fih_ret Status code indicating success or failure.
 */
fih_ret bl1_invalidate_auth_setup_enc(const bl1_main_image_t *image);

/**
 * @brief Set up the remaining BL2 image boot keys for the supplied image.
 *
 * Programs the post-authentication BL2 boot keys after validation and, if
 * required, after decryption and image binding have completed.
 *
 * @param[in] image Pointer to the BL2 image metadata used to determine the key transition.
 *
 * @return fih_ret Status code indicating success or failure.
 */
fih_ret bl1_setup_remaining_keys(const bl1_main_image_t *image);

#endif /* __BL1_IMAGE_BOOT_KEYS_H__ */
