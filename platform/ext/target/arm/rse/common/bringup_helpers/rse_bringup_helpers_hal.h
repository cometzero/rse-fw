/*
 * Copyright (c) 2023-2024, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_BRINGUP_HELPERS_HAL_H__
#define __RSE_BRINGUP_HELPERS_HAL_H__

#include "device_definition.h"
#include "gpio_pl061_drv.h"

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* docs_anchor:rse_bringup_helpers_hal_get_pins_offset_decl:start */
uint32_t rse_bringup_helpers_hal_get_pins_offset(void);
/* docs_anchor:rse_bringup_helpers_hal_get_pins_offset_decl:end */

/* docs_anchor:rse_bringup_helpers_hal_get_gpio_device_decl:start */
pl061_regblk_t *rse_bringup_helpers_hal_get_gpio_device(void);
/* docs_anchor:rse_bringup_helpers_hal_get_gpio_device_decl:end */

/* docs_anchor:rse_bringup_helpers_hal_get_vm0_exec_address_decl:start */
void *rse_bringup_helpers_hal_get_vm0_exec_address(void);
/* docs_anchor:rse_bringup_helpers_hal_get_vm0_exec_address_decl:end */

/* docs_anchor:rse_bringup_helpers_hal_get_qspi_exec_size_decl:start */
size_t rse_bringup_helpers_hal_get_qspi_exec_size(void);
/* docs_anchor:rse_bringup_helpers_hal_get_qspi_exec_size_decl:end */

/* docs_anchor:rse_bringup_helpers_hal_flash_read_decl:start */
bool rse_bringup_helpers_hal_flash_read(bool single_mode, uint32_t offset, uint8_t *dst,
                                        size_t len);
/* docs_anchor:rse_bringup_helpers_hal_flash_read_decl:end */

#ifdef __cplusplus
}
#endif

#endif /* __RSE_BRINGUP_HELPERS_HAL_H__ */
