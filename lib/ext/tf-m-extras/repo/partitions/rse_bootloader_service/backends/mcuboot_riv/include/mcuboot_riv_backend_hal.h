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
#include "rse_image_verification_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Maximum size in bytes of the \c sw_type identifier string stored in
 *        the MCUBoot RIV backend key configuration.
 */
#define MCUBOOT_RIV_SW_TYPE_LEN (10)

/**
 * \brief HAL error codes for the MCUBoot RIV backend.
 */
enum mcuboot_riv_backend_hal_err_t {
    MCUBOOT_RIV_BACKEND_HAL_ERROR_SUCCESS = 0,
    MCUBOOT_RIV_BACKEND_HAL_ERROR_UNKNOWN_UUID,

    _MCUBOOT_RIV_BACKEND_HAL_ERROR_PAD = UINT32_MAX
};

/**
 * \brief Per-key configuration for image verification.
 */
struct mcuboot_riv_backend_hal_key_config_t {
    psa_key_id_t                             key;                   /*!< PSA key identifier used to
                                                                         validate signatures. */
    enum image_verification_signing_policy_t signing_policy;        /*!< Signing policy accepted
                                                                         for this key. */
    uint32_t                                 boot_measurement_slot; /*!< Boot measurement slot
                                                                         identifier associated
                                                                         with this key. */
    uint8_t                                  sw_type[MCUBOOT_RIV_SW_TYPE_LEN];  /*!< Identifier string for
                                                                                     slot, used to fill boot
                                                                                     measurement sw_type
                                                                                     field. */
};

/**
 * \brief Per-image verification configuration.
 */
struct mcuboot_riv_backend_hal_image_config_t {
    uint32_t exec_ram_start; /*!< Start address of executable RAM region for
                                  the image. */
    uint32_t exec_ram_size;  /*!< Size of executable RAM region for the
                                  image. */
    uint32_t nv_counter;     /*!< Non-volatile counter used for rollback
                                  protection. */
    psa_key_id_t encryption_wrapping_key;                           /*!< PSA key identifier used to unwrap
                                                                         encryption key in image. */
    psa_key_id_t binding_key;                                       /*!< PSA key identifier used for image
                                                                         binding. */
    const struct mcuboot_riv_backend_hal_key_config_t *key_configs; /*!< Array of key configurations
                                                                          allowed for this image. */
    size_t num_keys; /*!< Number of entries in \ref key_configs. */
};

/**
 * \brief Get backend configuration for the given image UUID.
 *
 * \param[in] uuid Image UUID.
 * \param[out] image_config Backend image configuration for this UUID.
 *
 * \return A \ref mcuboot_riv_backend_hal_err_t status code.
 */
enum mcuboot_riv_backend_hal_err_t mcuboot_riv_backend_hal_get_image_config_from_uuid(
    uuid_t uuid, const struct mcuboot_riv_backend_hal_image_config_t **image_config);

#ifdef __cplusplus
}
#endif

#endif /* __MCUBOOT_RIV_BACKEND_HAL_H__ */
