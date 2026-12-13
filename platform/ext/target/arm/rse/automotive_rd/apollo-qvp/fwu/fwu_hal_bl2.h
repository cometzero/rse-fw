/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __FWU_HAL_BL2_H_
#define __FWU_HAL_BL2_H_

#include "flash_layout.h"

#include <stdint.h>

#ifdef TFM_PARTITION_FIRMWARE_UPDATE

int32_t fwu_hal_bl2_update_state_and_flashmap(void);
uint8_t get_active_boot_index(void);

#else

static inline int32_t fwu_hal_bl2_update_state_and_flashmap(void)
{
    return 0;
}

static inline uint8_t get_active_boot_index(void)
{
    return FWU_BANK_0;
}

#endif /* TFM_PARTITION_FIRMWARE_UPDATE */

#endif /* __FWU_HAL_BL2_H_ */
