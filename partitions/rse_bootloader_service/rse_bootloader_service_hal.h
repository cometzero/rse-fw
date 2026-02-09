/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

/**
 * \file rse_bootloader_service_hal.h
 * \brief HAL interface for the RSE bootloader service.
 */
#ifndef __RSE_BOOTLOADER_SERVICE_HAL_H__
#define __RSE_BOOTLOADER_SERVICE_HAL_H__

#include <stdint.h>
#include <stddef.h>
#include "tfm_plat_defs.h"

#include "uuid.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief HAL error codes for bootloader service operations.
 */
enum rse_bootloader_hal_error_t {
    RSE_BOOTLOADER_HAL_ERROR_SUCCESS = 0,
    RSE_BOOTLOADER_HAL_ERROR_UNKNOWN_IMAGE_UUID,
    RSE_BOOTLOADER_HAL_ERROR_POST_LOAD_FAILED,
    RSE_BOOTLOADER_HAL_ERROR_FLASH_INIT_FAILED,

    _RSE_BOOTLOADER_HAL_ERROR_PAD = UINT32_MAX
};

/**
 * \brief Get the list of image UUIDs to load at boot.
 *
 * \param[out] uuids Pointer to the UUID list provided by the HAL.
 * \param[out] uuid_amount Number of UUIDs in the list.
 *
 * \return A \ref rse_bootloader_hal_error_t status code.
 */
enum rse_bootloader_hal_error_t
rse_bootloader_hal_get_initial_load_list(const uuid_t **uuids,
                                         uint32_t *uuid_amount);

/**
 * \brief Get flash parameters for the image identified by UUID.
 *
 * \param[in] uuid Image UUID.
 * \param[out] offset Flash offset for the image.
 * \param[out] size Flash size for the image.
 *
 * \return A \ref rse_bootloader_hal_error_t status code.
 */
enum rse_bootloader_hal_error_t
rse_bootloader_hal_get_flash_parameters(uuid_t uuid,
                                        uint32_t *offset,
                                        size_t *size);

/**
 * \brief Pre-load hook for the image identified by UUID.
 *
 * \param[in] uuid Image UUID.
 *
 * \return A \ref rse_bootloader_hal_error_t status code.
 */
enum rse_bootloader_hal_error_t
rse_bootloader_hal_pre_load(uuid_t uuid);

/**
 * \brief Post-load hook for the image identified by UUID.
 *
 * \param[in] uuid Image UUID.
 *
 * \return A \ref rse_bootloader_hal_error_t status code.
 */
enum rse_bootloader_hal_error_t
rse_bootloader_hal_post_load(uuid_t uuid);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_BOOTLOADER_SERVICE_HAL_H__ */
