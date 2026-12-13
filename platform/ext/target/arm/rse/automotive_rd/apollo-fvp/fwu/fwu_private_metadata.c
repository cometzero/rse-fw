/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */


#include "Driver_Flash.h"
#include "fatal_error.h"
#include "flash_layout.h"
#include "fwu_flash.h"
#include "fwu_private_metadata.h"
#include "psa/error.h"
#include "psa/update.h"
#include "soft_crc.h"
#include "tfm_log.h"

#include <stdint.h>
#include <string.h>

/*
 * Flash driver for accessing RSE-local flash.
 * This device is used for storing private FWU metadata.
 */
extern ARM_DRIVER_FLASH FLASH_DEV_NAME;

/*
 * RSE flash will be uninitialized in state.
 */
static uint8_t rse_flash_state = FWU_STORE_UNINITIALIZED;

static psa_status_t fwu_private_metadata_read_replica(uint32_t offset,
                                                      struct fwu_private_metadata *metadata)
{
    int ret;
    uint32_t calc_crc32;

    if (metadata == NULL) {
        FATAL_ERR(PSA_ERROR_INVALID_ARGUMENT);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    ret = FLASH_DEV_NAME.ReadData(offset, metadata, sizeof(*metadata));
    if (ret < 0) {
        FATAL_ERR(PSA_ERROR_STORAGE_FAILURE);
        return PSA_ERROR_STORAGE_FAILURE;
    }
    if (ret != sizeof(*metadata)) {
        FATAL_ERR(PSA_ERROR_INSUFFICIENT_DATA);
        return PSA_ERROR_INSUFFICIENT_DATA;
    }

    calc_crc32 = crc32(&metadata->boot_index,
                       (sizeof(*metadata) - sizeof(metadata->crc32)));
    if (calc_crc32 != metadata->crc32) {
        FATAL_ERR(PSA_ERROR_DATA_CORRUPT);
        return PSA_ERROR_DATA_CORRUPT;
    }
    return PSA_SUCCESS;
}

psa_status_t fwu_private_metadata_read(struct fwu_private_metadata *metadata)
{
    psa_status_t status;

    if (metadata == NULL) {
        FATAL_ERR(PSA_ERROR_INVALID_ARGUMENT);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = fwu_private_metadata_read_replica(
            FWU_PRIVATE_METADATA_REPLICA_1_OFFSET, metadata);
    if (status == PSA_SUCCESS) {
        return status;
    }

    status = fwu_private_metadata_read_replica(
            FWU_PRIVATE_METADATA_REPLICA_2_OFFSET, metadata);
    if (status != PSA_SUCCESS) {
        ERROR("FWU: unable to read private metadata replicas\n");
    }

    return status;
}

static psa_status_t fwu_private_metadata_write_replica(uint32_t offset,
                                                       const struct fwu_private_metadata *metadata)
{
    int ret;

    if (metadata == NULL) {
        FATAL_ERR(PSA_ERROR_INVALID_ARGUMENT);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    ret = FLASH_DEV_NAME.EraseSector(offset);
    if (ret != ARM_DRIVER_OK) {
        FATAL_ERR(PSA_ERROR_STORAGE_FAILURE);
        return PSA_ERROR_STORAGE_FAILURE;
    }

    ret = FLASH_DEV_NAME.ProgramData(offset, metadata, sizeof(*metadata));
    if (ret < 0) {
        ERROR("FWU: unable to write private metadata\n");
        FATAL_ERR(PSA_ERROR_STORAGE_FAILURE);
        return PSA_ERROR_STORAGE_FAILURE;
    }
    if (ret != sizeof(*metadata)) {
        FATAL_ERR(PSA_ERROR_INSUFFICIENT_STORAGE);
        return PSA_ERROR_INSUFFICIENT_STORAGE;
    }

    return PSA_SUCCESS;
}

psa_status_t fwu_private_metadata_write(const struct fwu_private_metadata *metadata)
{
    psa_status_t status;
    struct fwu_private_metadata temp;

    if (metadata == NULL) {
        FATAL_ERR(PSA_ERROR_INVALID_ARGUMENT);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    temp = *metadata;
    temp.crc32 = crc32(&temp.boot_index,
                       (sizeof(temp) - sizeof(temp.crc32)));

    status = fwu_private_metadata_write_replica(
            FWU_PRIVATE_METADATA_REPLICA_1_OFFSET, &temp);
    if (status != PSA_SUCCESS) {
        return status;
    }

    return fwu_private_metadata_write_replica(
            FWU_PRIVATE_METADATA_REPLICA_2_OFFSET, &temp);
}

psa_status_t fwu_private_metadata_init(void)
{
    if (FLASH_DEV_NAME.Initialize(NULL) != ARM_DRIVER_OK) {
        rse_flash_state = FWU_STORE_UNINITIALIZED;
        FATAL_ERR(PSA_ERROR_STORAGE_FAILURE);
        return PSA_ERROR_STORAGE_FAILURE;
    }

    rse_flash_state = FWU_STORE_INITIALIZED;
    return PSA_SUCCESS;
}

psa_status_t fwu_private_metadata_deinit(void)
{
    if (FLASH_DEV_NAME.Uninitialize() != ARM_DRIVER_OK) {
        FATAL_ERR(PSA_ERROR_STORAGE_FAILURE);
        return PSA_ERROR_STORAGE_FAILURE;
    }

    rse_flash_state = FWU_STORE_UNINITIALIZED;
    return PSA_SUCCESS;
}
