/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __BOOTLOADER_API_H__
#define __BOOTLOADER_API_H__

#include <stdbool.h>
#include <stdint.h>
#include "psa/client.h"
#include "uuid.h"
#include "rse_boot_measurement.h"

#ifdef __cplusplus
extern "C" {
#endif

enum rse_bootloader_err_t {
    RSE_BOOTLOADER_ERR_SUCCESS = 0,
    RSE_BOOTLOADER_ERR_INTERNAL_ERROR,
    RSE_BOOTLOADER_ERR_INVALID_INPUT,
    RSE_BOOTLOADER_ERR_DEPENDANT_
    RSE_BOOTLOADER_ERR_PRE_LOAD_HOOK_FAILED,
    RSE_BOOTLOADER_ERR_IMAGE_LOAD_FAILED,
    RSE_BOOTLOADER_ERR_POST_LOAD_HOOK_FAILED,

    /* Following entry is only to ensure the error code of int size */
    _RSE_BOOTLOADER_ERR_PAD = UINT32_MAX
};

enum bootloader_err_t
rse_bootloader_load_image(uuid_t uuid,
                         struct rse_boot_measurement_t *boot_measurement,
                         uint32_t boot_measurement_len,
                         uint32_t *boot_measurement_size);

enum bootloader_err_t
rse_bootloader_load_image_from_buffer(const uint8_t *image,
                                      uint32_t image_len,
                                      uuid_t uuid,
                                      struct rse_boot_measurement_t *boot_measurement,
                                      uint32_t boot_measurement_len,
                                      uint32_t *boot_measurement_size);

#ifdef __cplusplus
}
#endif

#endif /* __BOOTLOADER_API_H__ */
