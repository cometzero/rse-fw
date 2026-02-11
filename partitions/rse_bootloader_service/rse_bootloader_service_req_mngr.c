/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "rse_bootloader_service_api.h"
#include "rse_bootloader_service_defs.h"
#include "rse_bootloader_service_hal.h"
#include "rse_bootloader_service_backend.h"
#include "tfm_log_unpriv.h"
#include "tfm_utils.h"

#include "psa/service.h"
#include "psa/crypto.h"
#include "psa_manifest/tfm_rse_bootloader_service.h"

#ifndef RSE_BOOTLOADER_SERVICE_MEASUREMENT_ALGO
#define RSE_BOOTLOADER_SERVICE_MEASUREMENT_ALGO (PSA_ALG_SHA_256)
#endif /* RSE_BOOTLOADER_SERVICE_MEASUREMENT_ALGO */

/* In the case that an initially image is verified by multiple keys, we require
 * multiple boot measurement arrays, allow for up to 2 keys
 */
static struct rse_boot_measurement_t initial_load_boot_measurement[2];

static enum rse_bootloader_error_t
load_single_image(const uuid_t *uuid, struct rse_boot_measurement_t *boot_measurement,
                  uint32_t boot_measurement_len, uint32_t *boot_measurement_size)
{
    enum rse_bootloader_hal_error_t hal_err;
    enum rse_bootloader_backend_error_t backend_err;
    uint32_t flash_offset;
    size_t flash_size;

    hal_err = rse_bootloader_hal_pre_load(*uuid);
    if (hal_err != RSE_BOOTLOADER_HAL_ERROR_SUCCESS) {
        ERROR_UNPRIV("[RBS] Pre-load failed: %x\n", hal_err);
        return RSE_BOOTLOADER_ERROR_PRE_LOAD_HOOK_FAILED;
    }

    hal_err = rse_bootloader_hal_get_flash_parameters(*uuid, &flash_offset, &flash_size);
    if (hal_err != RSE_BOOTLOADER_HAL_ERROR_SUCCESS) {
        ERROR_UNPRIV("[RBS] Get flash parameters failed: %x\n", hal_err);
        return RSE_BOOTLOADER_ERROR_GET_FLASH_PARAMS_FAILED;
    }

    backend_err = rse_bootloader_backend_load_image(*uuid, flash_offset, flash_size,
                                                    boot_measurement, boot_measurement_len,
                                                    boot_measurement_size);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        ERROR_UNPRIV("[RBS] Backend load failed: %x\n", backend_err);
        return RSE_BOOTLOADER_ERROR_POST_LOAD_HOOK_FAILED;
    }

    hal_err = rse_bootloader_hal_post_load(*uuid);
    if (hal_err != RSE_BOOTLOADER_HAL_ERROR_SUCCESS) {
        ERROR_UNPRIV("[RBS] Post-load failed: %x\n", hal_err);
        return RSE_BOOTLOADER_ERROR_GET_FLASH_PARAMS_FAILED;
    }

    return RSE_BOOTLOADER_ERROR_SUCCESS;
}

static psa_status_t rse_bootloader_service_load_image(const psa_msg_t *msg)
{
    psa_status_t status;
    enum rse_bootloader_error_t bootloader_err;
    uuid_t uuid_to_load;
    size_t uuid_read_size;
    struct rse_boot_measurement_t *boot_measurement;
    uint32_t boot_measurement_len;
    uint32_t boot_measurement_size = 0;

    uuid_read_size = psa_read(msg->handle, 0, &uuid_to_load, sizeof(uuid_to_load));
    if (uuid_read_size != sizeof(uuid_to_load)) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    boot_measurement_len = msg->out_size[0];

    if (boot_measurement_len > 0) {
        boot_measurement = (struct rse_boot_measurement_t *)psa_map_outvec(msg->handle, 0);
        if (boot_measurement == NULL) {
            return PSA_ERROR_PROGRAMMER_ERROR;
        }
    } else {
        boot_measurement = NULL;
    }

    bootloader_err = load_single_image(&uuid_to_load, boot_measurement, boot_measurement_len,
                                       &boot_measurement_size);
    if (bootloader_err != RSE_BOOTLOADER_ERROR_SUCCESS) {
        status = (psa_status_t)bootloader_err;
        goto cleanup;
    }

    status = PSA_SUCCESS;

cleanup:
    if (boot_measurement != NULL) {
        psa_unmap_outvec(msg->handle, 0, boot_measurement_size);
    }

    return status;
}

psa_status_t tfm_rse_bootloader_service_sfn(const psa_msg_t *msg)
{
    switch (msg->type) {
    case RSE_BOOTLOADER_SERVICE_LOAD_IMAGE:
        return rse_bootloader_service_load_image(msg);
    case RSE_BOOTLOADER_SERVICE_LOAD_IMAGE_FROM_BUFFER:
        /* Not supported initially */
        return PSA_ERROR_NOT_SUPPORTED;
    default:
        /* Invalid message type */
        return PSA_ERROR_NOT_SUPPORTED;
    }
}

static void initialise_boot_measurement(struct rse_boot_measurement_t *boot_measurement,
                                        size_t num_elements)
{
    for (size_t i = 0; i < num_elements; i++) {
        struct rse_boot_measurement_t *measurement = &boot_measurement[i];

        measurement->metadata.measurement_algo = RSE_BOOTLOADER_SERVICE_MEASUREMENT_ALGO;
        /* TODO: Populate SW type and version */
        measurement->metadata.sw_type_size = 0;
        measurement->metadata.version_size = 0;
    }
}

/**
 * \brief The RSE bootloader service partition's entry function.
 */
psa_status_t tfm_rse_bootloader_service_init(void)
{
    enum rse_bootloader_error_t bootloader_err;
    enum rse_bootloader_hal_error_t hal_err;
    const uuid_t *initial_load_list;
    uint32_t load_list_size;
    uint32_t boot_measurement_size;

    INFO_UNPRIV("[RBS] Initialising RBS\n");

    hal_err = rse_bootloader_hal_get_initial_load_list(&initial_load_list, &load_list_size);
    if (hal_err != RSE_BOOTLOADER_HAL_ERROR_SUCCESS) {
        ERROR_UNPRIV("[RBS] Error getting initial load list: %x\n", hal_err);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (load_list_size > 0) {
        INFO_UNPRIV("[RBS] Number of images to load: %d\n", load_list_size);
    }

    for (size_t i = 0; i < load_list_size; i++) {
        const uuid_t *load_image_uuid = &initial_load_list[i];

        initialise_boot_measurement(initial_load_boot_measurement,
                                    ARRAY_SIZE(initial_load_boot_measurement));

        INFO_UNPRIV("[RBS] Loading image %d...\n", i);

        bootloader_err = load_single_image(load_image_uuid, initial_load_boot_measurement,
                                           sizeof(initial_load_boot_measurement),
                                           &boot_measurement_size);
        if (bootloader_err != RSE_BOOTLOADER_ERROR_SUCCESS) {
            return PSA_ERROR_GENERIC_ERROR;
        }

        INFO_UNPRIV("[RBS] Successfully loaded image %d\n", i);
    }

    INFO_UNPRIV("[RBS] Initialization complete\n");

    return PSA_SUCCESS;
}
