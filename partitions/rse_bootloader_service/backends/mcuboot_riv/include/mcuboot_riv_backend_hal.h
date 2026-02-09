/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/**
 * \file mcuboot_riv_backend_hal.h
 * \brief HAL interface for the MCUBoot RIV backend.
 */
#ifndef __MCUBOOT_RIV_BACKEND_HAL_H__
#define __MCUBOOT_RIV_BACKEND_HAL_H__

#include <stdint.h>

#include "uuid.h"
#include "psa/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief HAL error codes for the MCUBoot RIV backend.
 */
enum mcuboot_riv_backend_hal_err_t {
    MCUBOOT_RIV_BACKEND_HAL_ERROR_SUCCESS = 0,
    MCUBOOT_RIV_BACKEND_HAL_ERROR_UNKNOWN_UUID,

    _MCUBOOT_RIV_BACKEND_HAL_ERROR_PAD = UINT32_MAX
};

/**
 * \brief Get backend configuration for the given image UUID.
 *
 * \param[in] uuid Image UUID.
 * \param[out] psa_key PSA key used to validate the image.
 * \param[out] nv_counter Non-volatile counter used for rollback protection.
 * \param[out] boot_measurement_slot Boot measurement slot identifier.
 *
 * \return A \ref mcuboot_riv_backend_hal_err_t status code.
 */
enum mcuboot_riv_backend_hal_err_t
mcuboot_riv_backend_hal_get_config_from_uuid(uuid_t uuid, psa_key_id_t *psa_key,
                                             uint32_t *nv_counter, uint32_t *boot_measurement_slot);

/**
 * \brief Get execution RAM information for the image identified by UUID.
 *
 * \param[in] uuid Image UUID.
 * \param[out] exec_ram_start Start address of the execution RAM region.
 * \param[out] exec_ram_size Size of the execution RAM region.
 *
 * \return A \ref mcuboot_riv_backend_hal_err_t status code.
 */
enum mcuboot_riv_backend_hal_err_t mcuboot_riv_backend_hal_get_exec_info(uuid_t uuid,
                                                                         uint32_t *exec_ram_start,
                                                                         uint32_t *exec_ram_size);

#ifdef __cplusplus
}
#endif

#endif /* __MCUBOOT_RIV_BACKEND_HAL_H__ */
