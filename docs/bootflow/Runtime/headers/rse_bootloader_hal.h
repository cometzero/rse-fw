/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __BOOTLOADER_HAL_H__
#define __BOOTLOADER_HAL_H__

#include <stdint.h>
#include <stddef.h>
#include "tfm_plat_defs.h"

#include "uuid.h"

#ifdef __cplusplus
extern "C" {
#endif

enum bootloader_hal_err_t
rse_bootloader_hal_get_initial_load_list(const uuid_t **uuids,
                                         uint32_t *uuid_amount);

enum bootloader_hal_err_t
rse_bootloader_hal_get_flash_parameters(uuid_t uuid,
                                        uint32_t *offset,
                                        size_t *size);

enum bootloader_hal_err_t
rse_bootloader_hal_pre_load(uuid_t uuid);

enum bootloader_hal_err_t
rse_bootloader_hal_post_load(uuid_t uuid);

#ifdef __cplusplus
}
#endif

#endif /* __BOOTLOADER_HAL_H__ */
