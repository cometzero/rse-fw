/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_BL1_MAIN_HELPERS_H__
#define __RSE_BL1_MAIN_HELPERS_H__

#include <stdbool.h>
#include <stdint.h>
#include "boot_hal.h"

#ifdef __cplusplus
extern "C" {
#endif

int32_t rse_bl1_main_platform_init(void);
int32_t rse_bl1_main_platform_post_init(void);
bool rse_bl1_main_is_flash_ready(void);
int rse_bl1_main_pre_load(uint32_t image_id);
int rse_bl1_main_post_load(uint32_t image_id);
int rse_bl1_main_initiate_recovery_mode(uint32_t image_id);
__NO_RETURN void rse_bl1_main_start_next_image(struct boot_arm_vector_table *vt);
__NO_RETURN void rse_bl1_main_error_state(uint32_t error);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_BL1_MAIN_HELPERS_H__ */
