/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "device_definition.h"
#include "Driver_Flash.h"
#include "flash_layout.h"
#include "fwu_flash.h"
#include "fwu_metadata_v2.h"
#include "host_ap_memory_map.h"
#include "host_atu_base_address.h"
#include "psa/error.h"
#include "psa/update.h"
#include "soft_crc.h"
#include "tfm_log.h"

#include <stdint.h>

/*
 * Flash driver for accessing AP-hosted flash via ATU.
 * This device stores the formal FWU metadata structure
 */
extern ARM_DRIVER_FLASH AP_FLASH_DEV_NAME;

/*
 * AP flash will be uninitialized in state.
 */
static uint8_t ap_flash_state = FWU_STORE_UNINITIALIZED;

static psa_status_t fwu_metadata_read_replica(uint32_t offset,
                                              struct fwu_metadata_v2 *metadata)
{
    uint32_t calc_crc32;
    int ret;

    if (metadata == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (ap_flash_state != FWU_STORE_INITIALIZED) {
        return PSA_ERROR_BAD_STATE;
    }

    INIT_ATU_REGION_FOR_AP_FLASH();

    ret = AP_FLASH_DEV_NAME.ReadData(offset, metadata, sizeof(*metadata));

    DEINIT_ATU_REGION_FOR_AP_FLASH();

    if (ret < 0) {
        return PSA_ERROR_STORAGE_FAILURE;
    }
    if (ret != sizeof(*metadata)) {
        return PSA_ERROR_INSUFFICIENT_DATA;
    }

    calc_crc32 = crc32(&metadata->version,
                       (sizeof(*metadata) - sizeof(metadata->crc_32)));
    if (calc_crc32 != metadata->crc_32) {
        ERROR("FWU: metadata crc expected 0x%x, got 0x%x\n", metadata->crc_32,
                                                             calc_crc32);
        return PSA_ERROR_DATA_CORRUPT;
    }

    return PSA_SUCCESS;
}

psa_status_t fwu_metadata_read(struct fwu_metadata_v2 *metadata)
{
    psa_status_t status;

    status = fwu_metadata_read_replica(FWU_METADATA_REPLICA_1_OFFSET, metadata);
    if (status == PSA_SUCCESS) {
        return status;
    }

    status = fwu_metadata_read_replica(FWU_METADATA_REPLICA_2_OFFSET, metadata);
    if (status != PSA_SUCCESS) {
        ERROR("FWU: unable to read FWU metadata replicas\n");
    }

    return status;
}

static psa_status_t fwu_metadata_write_replica(uint32_t offset,
                                               struct fwu_metadata_v2 *metadata)
{
    int ret;

    if (metadata == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (ap_flash_state != FWU_STORE_INITIALIZED) {
        return PSA_ERROR_BAD_STATE;
    }

    ret = AP_FLASH_DEV_NAME.EraseSector(offset);
    if (ret != ARM_DRIVER_OK) {
        return PSA_ERROR_STORAGE_FAILURE;
    }

    ret = AP_FLASH_DEV_NAME.ProgramData(offset, metadata, sizeof(*metadata));
    if (ret < 0) {
        return PSA_ERROR_STORAGE_FAILURE;
    }
    if (ret != sizeof(*metadata)) {
        return PSA_ERROR_INSUFFICIENT_STORAGE;
    }

    return PSA_SUCCESS;
}

psa_status_t fwu_metadata_write(struct fwu_metadata_v2 *metadata)
{
    psa_status_t status;

    if (metadata == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (ap_flash_state != FWU_STORE_INITIALIZED) {
        return PSA_ERROR_BAD_STATE;
    }

    metadata->crc_32 = crc32(&metadata->version,
                             (sizeof(*metadata) - sizeof(metadata->crc_32)));

    INIT_ATU_REGION_FOR_AP_FLASH();

    status = fwu_metadata_write_replica(FWU_METADATA_REPLICA_1_OFFSET,
                                        metadata);
    if (status != PSA_SUCCESS) {
        DEINIT_ATU_REGION_FOR_AP_FLASH();
        return status;
    }

    status = fwu_metadata_write_replica(FWU_METADATA_REPLICA_2_OFFSET,
                                        metadata);

    DEINIT_ATU_REGION_FOR_AP_FLASH();

    return status;
}

psa_status_t fwu_metadata_init(void)
{
    if (AP_FLASH_DEV_NAME.Initialize(NULL) != ARM_DRIVER_OK) {
        ap_flash_state = FWU_STORE_UNINITIALIZED;
        return PSA_ERROR_STORAGE_FAILURE;
    }

    ap_flash_state = FWU_STORE_INITIALIZED;
    return PSA_SUCCESS;
}

psa_status_t fwu_metadata_deinit(void)
{
    if (AP_FLASH_DEV_NAME.Uninitialize() != ARM_DRIVER_OK) {
        return PSA_ERROR_STORAGE_FAILURE;
    }

    ap_flash_state = FWU_STORE_UNINITIALIZED;
    return PSA_SUCCESS;
}
