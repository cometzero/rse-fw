/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "mcuboot_riv_backend_hal.h"
#include "rse_binding.h"

psa_key_id_t rse_get_cmac_key_for_image(uuid_t uuid)
{
    enum mcuboot_riv_backend_hal_err_t mcuboot_riv_err;
    const struct mcuboot_riv_backend_hal_image_config_t *image_config;

    mcuboot_riv_err = mcuboot_riv_backend_hal_get_image_config_from_uuid(uuid, &image_config);
    if (mcuboot_riv_err != MCUBOOT_RIV_BACKEND_HAL_ERROR_SUCCESS) {
        return PSA_KEY_ID_NULL;
    }

    return image_config->binding_key;
}
