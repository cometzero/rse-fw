/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#include "mpu_armv8m_lib.h"
#include "tfm_hal_device_header.h"

#include <string.h>

enum mpu_armv8m_error_t mpu_armv8m_configure_region (
    struct mpu_armv8m_dev_t *dev,
    struct mpu_armv8m_region_cfg_info_t *cfgs)
{
    enum mpu_armv8m_error_t err;
    enum mpu_armv8m_error_t ret_val = MPU_ARMV8M_ERROR;
    uint8_t rgn_idx = 0;

    if ((dev == NULL) || (cfgs == NULL) ||
        (cfgs->regions == NULL ) || (cfgs->region_count == 0))
    {
        return MPU_ARMV8M_ERROR;
    }

    /*
     * Ensures completion of all preceding explicit memory operations
     * before any subsequent instructions execute.
     */
    __DSB();

    /* Disable MPU */
    ret_val = mpu_armv8m_disable(dev);
    if (ret_val != MPU_ARMV8M_OK) {
        return ret_val;
    }

    /* Clear MPU settings for all Regions */
    ret_val = mpu_armv8m_clean(dev);
    if (ret_val != MPU_ARMV8M_OK) {
        return ret_val;
    }

    /* Configure MPU regions */
    for (rgn_idx = 0; rgn_idx < cfgs->region_count; rgn_idx++) {
        err = mpu_armv8m_region_enable(dev, &cfgs->regions[rgn_idx]);
        if (err != MPU_ARMV8M_OK) {
            return MPU_ARMV8M_ERROR;
        }
    }

    /* Enable MPU */
    err = mpu_armv8m_enable(dev, PRIVILEGED_DEFAULT_ENABLE, HARDFAULT_NMI_ENABLE);
    if (err != MPU_ARMV8M_OK) {
        return MPU_ARMV8M_ERROR;
    }

    return MPU_ARMV8M_OK;
}
