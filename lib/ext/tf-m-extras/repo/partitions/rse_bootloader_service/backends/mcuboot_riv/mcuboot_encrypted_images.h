/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __MCUBOOT_ENCRYPTED_IMAGES_H__
#define __MCUBOOT_ENCRYPTED_IMAGES_H__

#include "rse_bootloader_service_backend.h"
#include "mcuboot_defs.h"
#include "mcuboot_riv_backend_hal.h"

#ifdef __cplusplus
extern "C" {
#endif

enum rse_bootloader_backend_error_t
mcuboot_riv_decrypt_image(const struct image_header *header, uint8_t *image, size_t image_size,
                          const struct mcuboot_riv_backend_hal_image_config_t *image_config);

#ifdef __cplusplus
}
#endif

#endif /* __MCUBOOT_ENCRYPTED_IMAGES_H__ */
