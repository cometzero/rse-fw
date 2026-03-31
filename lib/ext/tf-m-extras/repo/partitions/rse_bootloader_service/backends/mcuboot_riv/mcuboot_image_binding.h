/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __MCUBOOT_IMAGE_BINDING_H__
#define __MCUBOOT_IMAGE_BINDING_H__

#include "uuid.h"
#include "mcuboot_defs.h"
#include "Driver_Flash.h"

#ifdef __cplusplus
extern "C" {
#endif

enum rse_bootloader_backend_error_t
mcuboot_riv_image_binding_pre_load(uuid_t uuid, ARM_DRIVER_FLASH *driver, uint32_t flash_offset,
                                   size_t flash_size, const struct image_header *image_header);

enum rse_bootloader_backend_error_t mcuboot_riv_image_binding_post_ramload_verify(
    uuid_t uuid, uint32_t nv_counter_idx, const struct image_header *image_header, bool *verified);

enum rse_bootloader_backend_error_t
mcuboot_riv_image_binding_post_ramload_decrypt(uuid_t uuid, uint32_t nv_counter_idx,
                                               const struct image_header *image_header,
                                               bool *authenticated);

enum rse_bootloader_backend_error_t
mcuboot_riv_image_binding_post_validation(uuid_t uuid, ARM_DRIVER_FLASH *driver,
                                          uint32_t flash_offset, size_t flash_size,
                                          const struct image_header *image_header);

#ifdef __cplusplus
}
#endif

#endif /* __MCUBOOT_IMAGE_BINDING_H__ */
