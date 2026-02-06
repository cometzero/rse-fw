/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "fwu_metadata.h"
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "atu_config.h"
#include "atu_rse_lib.h"
#include "cmsis_compiler.h"
#include "device_definition.h"
#include "Driver_Flash.h"
#ifdef FWU_DEVICE_CONFIG_FILE
#include FWU_DEVICE_CONFIG_FILE
#else
#include "fwu_config.h"
#endif
#include "gpt.h"
#include "host_flash_atu.h"
#include "host_base_address.h"
#include "platform_base_address.h"
#include "soft_crc.h"
#include "tfm_utils.h"
#include "plat_def_fip_uuid.h"

extern ARM_DRIVER_FLASH FLASH_DEV_NAME;

static bool metadata_init_done = false;
static uint64_t mdata_offset[2], private_mdata_offset;

static enum tfm_plat_err_t map_atu_align_physical_addr(uint64_t physical_addr,
                                                       uint32_t logical_addr, uint32_t size,
                                                       uint32_t *logical_addr_offset)
{
    size_t atu_page_size = atu_rse_get_page_size(&ATU_LIB_S);
    uint64_t physical_addr_mapped;
    uint32_t size_mapped;
    enum atu_error_t atu_err;

    physical_addr_mapped = ALIGN_DOWN(physical_addr, atu_page_size);
    size_mapped = ALIGN_UP(size + (physical_addr_mapped - physical_addr), atu_page_size);

    /* The logical address must also be aligned, that will be checked
     * in the ATU driver
     */
    atu_err = atu_rse_map_addr_to_log_addr(&ATU_LIB_S, physical_addr_mapped, logical_addr,
                                           size_mapped, 0);
    if (atu_err != ATU_ERR_NONE) {
        return (enum tfm_plat_err_t)atu_err;
    }

    *logical_addr_offset = physical_addr - physical_addr_mapped;
    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t read_from_host_flash(uint64_t offset,
                                                uint32_t size,
                                                uint8_t *data_buf)
{
    int rc;
    enum atu_error_t atu_err;
    enum tfm_plat_err_t plat_err;
    uint32_t log_addr = HOST_FLASH0_TEMP_BASE_S;
    uint32_t logical_addr_offset;
    uint64_t physical_address = HOST_FLASH0_BASE + offset;
    const uint32_t data_width_byte[] = {
        sizeof(uint8_t),
        sizeof(uint16_t),
        sizeof(uint32_t),
    };

    ARM_FLASH_CAPABILITIES DriverCapabilities =
        FLASH_DEV_NAME.GetCapabilities();
    uint8_t data_width = data_width_byte[DriverCapabilities.data_width];

    if (size > METADATA_REGION_SIZE) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_SIZE;
    }

    if ((size / data_width) > (UINT32_MAX - offset)) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_SIZE;
    }

    plat_err = map_atu_align_physical_addr(physical_address, log_addr, METADATA_REGION_SIZE,
                                           &logical_addr_offset);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    rc = FLASH_DEV_NAME.ReadData(log_addr + logical_addr_offset - FLASH_BASE_ADDRESS,
                                 (void *)data_buf, size / data_width);
    if (rc != (size / data_width)) {
        plat_err = TFM_PLAT_ERR_FWU_METADATA_FLASH_READ_FAILED;
        goto out_free_atu;
    }

    plat_err = TFM_PLAT_ERR_SUCCESS;

out_free_atu:
    atu_err = atu_rse_free_addr(&ATU_LIB_S, log_addr);
    if (atu_err != ATU_ERR_NONE) {
        return (enum tfm_plat_err_t)atu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t fwu_metadata_init(void)
{
    enum tfm_plat_err_t plat_err;
    bool fip_found[2], metadata_found[2];
    uint64_t fip_offsets[2], metadata_offsets[2];
    bool private_metadata_found[1];
    uint64_t private_metadata_offset[1];

    /* Make sure the flash driver is initialized before accessing flash */
    if (FLASH_DEV_NAME.Initialize(NULL) != ARM_DRIVER_OK) {
        return PSA_ERROR_STORAGE_FAILURE;
    }

    plat_err = host_flash_atu_get_fip_and_metadata_offsets(fip_found, fip_offsets,
                                                           metadata_found, metadata_offsets,
                                                           private_metadata_found,
                                                           private_metadata_offset);

    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    if (!private_metadata_found[0] ||
        !metadata_found[0] || !metadata_found[1] ||
        !private_metadata_found[0] ||
        !fip_found[0] || !fip_found[0]) {
        return TFM_PLAT_ERR_GPT_ENTRY_NOT_FOUND;
    }

    mdata_offset[0] = metadata_offsets[0];
    mdata_offset[1] = metadata_offsets[1];
    private_mdata_offset = private_metadata_offset[0];

    metadata_init_done = true;

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t fwu_metadata_read(struct fwu_metadata_t *metadata)
{
    if (metadata == NULL) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_INPUT;
    }

    if ((!metadata_init_done) && (fwu_metadata_init() != TFM_PLAT_ERR_SUCCESS)) {
        return TFM_PLAT_ERR_FWU_METADATA_IMAGE_NOT_FOUND;
    }

    return read_from_host_flash(mdata_offset[0], sizeof(*metadata), (uint8_t *)metadata);
}

enum tfm_plat_err_t fwu_metadata_write(struct fwu_metadata_t *metadata)
{

    int rc;
    enum atu_error_t atu_err;
    uint32_t log_addr = HOST_FLASH0_TEMP_BASE_S;
    uint32_t logical_addr_offset;
    uint64_t physical_address = HOST_FLASH0_BASE + mdata_offset[0];
    enum tfm_plat_err_t plat_err;
    uint32_t calc_crc;
    ARM_FLASH_INFO *DriverInfo = FLASH_DEV_NAME.GetInfo();

    if (metadata == NULL) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_INPUT;
    }

    if ((!metadata_init_done) && (fwu_metadata_init() != TFM_PLAT_ERR_SUCCESS)) {
        return TFM_PLAT_ERR_FWU_METADATA_IMAGE_NOT_FOUND;
    }

    /* Update CRC */
    calc_crc = crc32((uint8_t *)metadata + sizeof(metadata->crc_32),
                     metadata->metadata_size - sizeof(metadata->crc_32));

    metadata->crc_32 = calc_crc;

    if (metadata == NULL) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_INPUT;
    }

    if (DriverInfo->sector_size < (sizeof(*metadata))) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_SIZE;
    }

    if ((mdata_offset[0] + (sizeof(*metadata))) > HOST_FLASH0_SIZE) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_SIZE;
    }

    plat_err = map_atu_align_physical_addr(physical_address, log_addr, METADATA_REGION_SIZE,
                                           &logical_addr_offset);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    rc = FLASH_DEV_NAME.EraseSector(log_addr + logical_addr_offset - FLASH_BASE_ADDRESS);
    if (rc != ARM_DRIVER_OK) {
        plat_err = TFM_PLAT_ERR_FWU_METADATA_FLASH_ERASE_FAILED;
        goto out_free_atu;
    }

    rc = FLASH_DEV_NAME.ProgramData(log_addr + logical_addr_offset - FLASH_BASE_ADDRESS,
                                    (void *)metadata, sizeof(*metadata));
    if (rc < 0 || rc != sizeof(*metadata)) {
        plat_err = TFM_PLAT_ERR_FWU_METADATA_FLASH_WRITE_FAILED;
        goto out_free_atu;
    }

    plat_err = TFM_PLAT_ERR_SUCCESS;

out_free_atu:
    atu_err = atu_rse_free_addr(&ATU_LIB_S, log_addr);
    if (atu_err != ATU_ERR_NONE) {
        return (enum tfm_plat_err_t)atu_err;
    }

    return plat_err;
}

enum tfm_plat_err_t fwu_private_metadata_read(struct fwu_private_metadata *prv_metadata)
{
    if (prv_metadata == NULL) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_INPUT;
    }

    if ((!metadata_init_done) && (fwu_metadata_init() != TFM_PLAT_ERR_SUCCESS)) {
        return TFM_PLAT_ERR_FWU_METADATA_IMAGE_NOT_FOUND;
    }

    return read_from_host_flash(private_mdata_offset, sizeof(*prv_metadata),
                                (uint8_t *)prv_metadata);
}

enum tfm_plat_err_t fwu_private_metadata_write(const struct fwu_private_metadata *prv_metadata)
{
    int rc;
    enum atu_error_t atu_err;
    uint32_t log_addr = HOST_FLASH0_TEMP_BASE_S;
    uint64_t physical_address = HOST_FLASH0_BASE + private_mdata_offset;
    enum tfm_plat_err_t plat_err;
    ARM_FLASH_INFO *DriverInfo = FLASH_DEV_NAME.GetInfo();

    if (prv_metadata == NULL) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_INPUT;
    }

    if ((!metadata_init_done) && (fwu_metadata_init() != TFM_PLAT_ERR_SUCCESS)) {
        return TFM_PLAT_ERR_FWU_METADATA_IMAGE_NOT_FOUND;
    }

    if (DriverInfo->sector_size < (sizeof(struct fwu_private_metadata))) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_SIZE;
    }

    if ((private_mdata_offset + (sizeof(struct fwu_private_metadata))) > HOST_FLASH0_SIZE) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_SIZE;
    }

    atu_err = atu_rse_map_addr_to_log_addr(&ATU_LIB_S, physical_address,
                                           log_addr,
                                           METADATA_REGION_SIZE,
                                           0);
    if (atu_err != ATU_ERR_NONE) {
        return (enum tfm_plat_err_t)atu_err;
    }

    rc = FLASH_DEV_NAME.EraseSector(log_addr - FLASH_BASE_ADDRESS);
    if (rc != ARM_DRIVER_OK) {
        plat_err = TFM_PLAT_ERR_FWU_METADATA_FLASH_ERASE_FAILED;
        goto out_free_atu;
    }

    rc = FLASH_DEV_NAME.ProgramData(log_addr - FLASH_BASE_ADDRESS,
                                    (void *)prv_metadata,
                                    sizeof(struct fwu_private_metadata));
    if (rc < 0 || rc != sizeof(struct fwu_private_metadata)) {
        plat_err = TFM_PLAT_ERR_FWU_METADATA_FLASH_WRITE_FAILED;
        goto out_free_atu;
    }

    plat_err = TFM_PLAT_ERR_SUCCESS;

out_free_atu:
    atu_err = atu_rse_free_addr(&ATU_LIB_S, log_addr);
    if (atu_err != ATU_ERR_NONE) {
        return (enum tfm_plat_err_t)atu_err;
    }

    return plat_err;
}

enum tfm_plat_err_t get_active_index(uint8_t *active_index,
                                     uint8_t *previous_active_index)
{
    enum tfm_plat_err_t plat_err;
    struct fwu_metadata_t metadata;
    uint32_t calc_crc;

    plat_err = fwu_metadata_read(&metadata);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    /* DEN0118 A3.2.4 Metadata Integrity check for version 2 */
    calc_crc = crc32((uint8_t *)&metadata + sizeof(metadata.crc_32),
                     metadata.metadata_size - sizeof(metadata.crc_32));

    if (metadata.crc_32 != calc_crc) {
        return TFM_PLAT_ERR_FWU_METADATA_CRC_MISMATCH;
    }


    if ((metadata.active_index >= FWU_NUM_BANKS) ||
        (metadata.previous_active_index >= FWU_NUM_BANKS)) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_BANK_INDEX;
    }

    if (active_index != NULL) {
        *active_index = metadata.active_index;
    }
    if (previous_active_index != NULL) {
        *previous_active_index = metadata.previous_active_index;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t get_active_image_uuid_by_type_uuid(uuid_t type_uuid,
                                                       uuid_t *image_uuid)
{
    struct fwu_metadata_t metadata;
    uint32_t calc_crc;
    enum tfm_plat_err_t plat_err;

    if (image_uuid == NULL) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_INPUT;
    }

    plat_err = fwu_metadata_read(&metadata);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    if (metadata.metadata_size > sizeof(struct fwu_metadata_t) ||
        metadata.metadata_size < sizeof(metadata.crc_32)) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_SIZE;
    }

    /* DEN0118 A3.2.4 Metadata Integrity check for version 2 */
    const uint8_t *crc_start = (const uint8_t *)&metadata + sizeof(metadata.crc_32);
    calc_crc = crc32(crc_start, metadata.metadata_size - sizeof(metadata.crc_32));
    if (metadata.crc_32 != calc_crc) {
        return TFM_PLAT_ERR_FWU_METADATA_CRC_MISMATCH;
    }

    if (metadata.fw_desc.num_images > FWU_COMPONENT_NUMBER) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_NUM_IMAGES;
    }

    if (metadata.active_index >= FWU_NUM_BANKS) {
        return TFM_PLAT_ERR_FWU_METADATA_INVALID_BANK_INDEX;
    }

    for (uint16_t idx = 0; idx < metadata.fw_desc.num_images; idx++) {
        if (memcmp(&type_uuid,
                   &metadata.fw_desc.img_entry[idx].img_type_uuid,
                   sizeof(uuid_t)) == 0) {
            memcpy(image_uuid,
                   &metadata.fw_desc.img_entry[idx]
                        .img_bank_info[metadata.active_index].img_uuid,
                   sizeof(uuid_t));
            return TFM_PLAT_ERR_SUCCESS;
        }
    }

    return TFM_PLAT_ERR_FWU_METADATA_IMAGE_NOT_FOUND;
}
