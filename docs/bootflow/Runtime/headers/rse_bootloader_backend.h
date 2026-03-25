/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __RSE_BOOTLOADER_BACKEND_H__
#define __RSE_BOOTLOADER_BACKEND_H__

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum bootloader_backend_err_t
rse_bootloader_backend_load_image(uuid_t uuid,
                                  uint32_t flash_offset,
                                  size_t flash_size,
                                  struct rse_boot_measurement_t *boot_measurement,
                                  uint32_t boot_measurement_len,
                                  uint32_t *boot_measurement_size);

enum bootloader_backend_err_t
rse_bootloader_backend_load_image_from_buffer(const uint8_t *image,
                                             uint32_t image_len,
                                             uuid_t uuid,
                                             struct rse_boot_measurement_t *boot_measurement,
                                             uint32_t boot_measurement_len,
                                             uint32_t *boot_measurement_size);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_BOOTLOADER_BACKEND_H__ */
