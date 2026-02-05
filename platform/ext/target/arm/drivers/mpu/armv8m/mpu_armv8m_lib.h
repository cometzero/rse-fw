/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __MPU_ARMV8M_LIB_H__
#define __MPU_ARMV8M_LIB_H__

#include "mpu_armv8m_drv.h"

struct mpu_armv8m_region_cfg_info_t {
    /* Pointer to an array of region descriptors. */
    struct mpu_armv8m_region_cfg_t *regions;
    /* Number of valid entries in regions. */
    uint8_t  region_count;
};

/**
 * \brief Configure MPU regions.
 *
 * This function disables the MPU, configures the specified regions,
 * and then re-enables it.
 *
 * \param[in] dev               MPU device \ref mpu_armv8m_dev_t
 * \param[in] cfgs              MPU configs \ref mpu_armv8m_region_cfg_info_t
 *
 * \return Error code \ref mpu_armv8m_error_t
 */
enum mpu_armv8m_error_t mpu_armv8m_configure_region (
    struct mpu_armv8m_dev_t *dev,
    struct mpu_armv8m_region_cfg_info_t *cfgs);

#endif /* __MPU_ARMV8M_LIB_H__ */
