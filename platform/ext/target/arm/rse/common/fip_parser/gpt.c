/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <string.h>
#include "gpt.h"
#include "flash_layout.h"
#include "Driver_Flash.h"
#include "tfm_log.h"
#include "tfm_utils.h"
#include "fatal_error.h"

extern ARM_DRIVER_FLASH FLASH_DEV_NAME;

/* GPT has UTF-16LE strings, but we don't want to support them. FIP partitions
 * are always labelled using ANSI characters, so this function compares the
 * digits of the UTF-16LE string to an ANSI string.
 */
static enum tfm_plat_err_t gpt_strncmp(const gpt_entry_t *entry,
                                       const char *str, size_t str_len)
{
    size_t idx;
    /* The name field in the header must contain a NULL terminated string */
    const uint32_t gpt_maxlen = ARRAY_SIZE(entry->name) - 1;
    /* The str_len passed has the same semantic of the output of strnlen() or
     * strlen(), i.e. without the NULL terminator
     */
    if (str_len > gpt_maxlen) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_STRNCMP_INVALID_INPUT);
        return TFM_PLAT_ERR_GPT_STRNCMP_INVALID_INPUT;
    }

    /* Checks that also both are NULL terminated strings */
    for (idx = 0; idx <= str_len; idx++) {
        if ((uint16_t)str[idx] != entry->name[idx]) {
            return TFM_PLAT_ERR_GPT_STRNCMP_COMPARISON_FAILED;
        }
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t gpt_get_header(uint32_t table_base, size_t atu_slot_size,
                                   gpt_header_t *header)
{
    ARM_FLASH_CAPABILITIES DriverCapabilities = FLASH_DEV_NAME.GetCapabilities();
    /* Valid entries for data item width */
    const size_t data_width_byte[] = {
        sizeof(uint8_t),
        sizeof(uint16_t),
        sizeof(uint32_t),
    };
    const size_t data_width = data_width_byte[DriverCapabilities.data_width];
    int rc;

    if (atu_slot_size < sizeof(gpt_header_t)) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_HEADER_INVALID_SIZE);
        return TFM_PLAT_ERR_GPT_HEADER_INVALID_SIZE;
    }

    rc = FLASH_DEV_NAME.ReadData(table_base - FLASH_BASE_ADDRESS, header,
                                 sizeof(gpt_header_t) / data_width);
    if (rc != sizeof(gpt_header_t) / data_width) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_HEADER_INVALID_READ);
        return TFM_PLAT_ERR_GPT_HEADER_INVALID_READ;
    }

    if (memcmp(header->signature, "EFI PART", sizeof(header->signature))) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_HEADER_INVALID_SIGNATURE);
        return TFM_PLAT_ERR_GPT_HEADER_INVALID_SIGNATURE;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t gpt_get_list_entry_by_name(uint32_t list_base, uint32_t list_num_entries,
                               size_t list_entry_size, const char *name,
                               size_t name_size, size_t atu_slot_size,
                               gpt_entry_t *entry)
{
    ARM_FLASH_CAPABILITIES DriverCapabilities = FLASH_DEV_NAME.GetCapabilities();
    /* Valid entries for data item width */
    const size_t data_width_byte[] = {
        sizeof(uint8_t),
        sizeof(uint16_t),
        sizeof(uint32_t),
    };
    const size_t data_width = data_width_byte[DriverCapabilities.data_width];
    int rc;
    uint64_t idx;

    /* List entry is using names larger than EFI_NAMELEN_MAX - this is either an
     * RSE GPT config error or an out-of-spec GPT partition, either way we fail
     * here.
     */
    if (list_entry_size > sizeof(gpt_entry_t)) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_NAME_ENTRY_SIZE_EXCEEDS_STRUCT);
        return TFM_PLAT_ERR_GPT_ENTRY_BY_NAME_ENTRY_SIZE_EXCEEDS_STRUCT;
    }

    /* Check for overflow */
    if (list_base + list_num_entries * list_entry_size < list_base) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_NAME_LIST_END_OVERFLOW);
        return TFM_PLAT_ERR_GPT_ENTRY_BY_NAME_LIST_END_OVERFLOW;
    }

    if (list_num_entries * list_entry_size > atu_slot_size) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_NAME_LIST_EXCEEDS_ATU_SLOT);
        return TFM_PLAT_ERR_GPT_ENTRY_BY_NAME_LIST_EXCEEDS_ATU_SLOT;
    }

    for (idx = list_base;
         idx < list_base + list_num_entries * list_entry_size;
         idx += list_entry_size) {
        rc = FLASH_DEV_NAME.ReadData(idx - FLASH_BASE_ADDRESS, entry,
                                     sizeof(gpt_entry_t));
        if (rc != sizeof(gpt_entry_t) / data_width) {
            FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_NAME_INVALID_READ);
            return TFM_PLAT_ERR_GPT_ENTRY_BY_NAME_INVALID_READ;
        }

        /* name_size is the size in bytes of the array associated to the string,
         * while the function below does a comparison of NULL terminated strings,
         * hence the string length below must not take into account the NULL terminator
         */
        if (gpt_strncmp(entry, name, name_size - 1) == TFM_PLAT_ERR_SUCCESS) {
            return TFM_PLAT_ERR_SUCCESS;
        }
    }

    NONFATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_NAME_NOT_FOUND);
    return TFM_PLAT_ERR_GPT_ENTRY_BY_NAME_NOT_FOUND;
}

enum tfm_plat_err_t gpt_get_list_entry_by_image_uuid(uint32_t list_base,
                                                     uint32_t list_num_entries,
                                                     size_t list_entry_size,
                                                     uuid_t image_uuid,
                                                     size_t atu_slot_size,
                                                     gpt_entry_t *entry)
{
    ARM_FLASH_CAPABILITIES DriverCapabilities = FLASH_DEV_NAME.GetCapabilities();
    /* Valid entries for data item width */
    const size_t data_width_byte[] = {
        sizeof(uint8_t),
        sizeof(uint16_t),
        sizeof(uint32_t),
    };
    const size_t data_width = data_width_byte[DriverCapabilities.data_width];
    int rc;
    uint64_t idx;

    /* List entry is using names larger than EFI_NAMELEN_MAX - this is either an
     * RSE GPT config error or an out-of-spec GPT partition, either way we fail
     * here.
     */
    if (list_entry_size != sizeof(gpt_entry_t)) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_IMAGE_UUID_ENTRY_SIZE_MISMATCH);
        return TFM_PLAT_ERR_GPT_ENTRY_BY_IMAGE_UUID_ENTRY_SIZE_MISMATCH;
    }

    /* Check for overflow */
    if (list_base + list_num_entries * list_entry_size < list_base) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_IMAGE_UUID_LIST_END_OVERFLOW);
        return TFM_PLAT_ERR_GPT_ENTRY_BY_IMAGE_UUID_LIST_END_OVERFLOW;
    }

    if (list_num_entries * list_entry_size > atu_slot_size) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_IMAGE_UUID_LIST_EXCEEDS_ATU_SLOT);
        return TFM_PLAT_ERR_GPT_ENTRY_BY_IMAGE_UUID_LIST_EXCEEDS_ATU_SLOT;
    }

    for (idx = list_base;
         idx < list_base + list_num_entries * list_entry_size;
         idx += list_entry_size) {
        rc = FLASH_DEV_NAME.ReadData(idx - FLASH_BASE_ADDRESS, entry,
                                     sizeof(gpt_entry_t));
        if (rc != sizeof(gpt_entry_t) / data_width) {
            FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_IMAGE_UUID_INVALID_READ);
            return TFM_PLAT_ERR_GPT_ENTRY_BY_IMAGE_UUID_INVALID_READ;
        }

        if (memcmp(&(entry->unique_uuid), &image_uuid, sizeof(image_uuid)) == 0) {
            return TFM_PLAT_ERR_SUCCESS;
        }
    }

    FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_IMAGE_UUID_NOT_FOUND);
    return TFM_PLAT_ERR_GPT_ENTRY_BY_IMAGE_UUID_NOT_FOUND;
}

enum tfm_plat_err_t gpt_get_list_entry_by_type_uuid(uint32_t list_base,
                                                    uint32_t list_num_entries,
                                                    size_t list_entry_size,
                                                    uuid_t type_uuid,
                                                    size_t atu_slot_size,
                                                    gpt_entry_t entries[2])
{
    enum tfm_plat_err_t err = TFM_PLAT_ERR_GPT_ENTRY_BY_TYPE_UUID_NOT_FOUND;
    ARM_FLASH_CAPABILITIES DriverCapabilities = FLASH_DEV_NAME.GetCapabilities();
    /* Valid entries for data item width */
    const size_t data_width_byte[] = {
        sizeof(uint8_t),
        sizeof(uint16_t),
        sizeof(uint32_t),
    };
    const size_t data_width = data_width_byte[DriverCapabilities.data_width];
    int rc;
    uint8_t entry_cnt = 0;
    uint64_t idx;

    /* List entry is using names larger than EFI_NAMELEN_MAX - this is either an
     * RSE GPT config error or an out-of-spec GPT partition, either way we fail
     * here.
     */
    if (list_entry_size != sizeof(gpt_entry_t)) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_TYPE_UUID_ENTRY_SIZE_MISMATCH);
        return TFM_PLAT_ERR_GPT_ENTRY_BY_TYPE_UUID_ENTRY_SIZE_MISMATCH;
    }

    /* Check for overflow */
    if (list_base + list_num_entries * list_entry_size < list_base) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_TYPE_UUID_LIST_END_OVERFLOW);
        return TFM_PLAT_ERR_GPT_ENTRY_BY_TYPE_UUID_LIST_END_OVERFLOW;
    }

    if (list_num_entries * list_entry_size > atu_slot_size) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_TYPE_UUID_LIST_EXCEEDS_ATU_SLOT);
        return TFM_PLAT_ERR_GPT_ENTRY_BY_TYPE_UUID_LIST_EXCEEDS_ATU_SLOT;
    }

    for (idx = list_base;
         (idx < list_base + list_num_entries * list_entry_size) &&
         (entry_cnt < 2);
         idx += list_entry_size) {
        rc = FLASH_DEV_NAME.ReadData(idx - FLASH_BASE_ADDRESS, &entries[entry_cnt],
                                     sizeof(gpt_entry_t));
        if (rc != sizeof(gpt_entry_t) / data_width) {
            FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_TYPE_UUID_INVALID_READ);
            return TFM_PLAT_ERR_GPT_ENTRY_BY_TYPE_UUID_INVALID_READ;
        }

        if (memcmp(&entries[entry_cnt].type_uuid, &type_uuid, sizeof(type_uuid)) == 0) {
            entry_cnt++;
            err = TFM_PLAT_ERR_SUCCESS;
        }
    }

    if (err == TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    FATAL_ERR(TFM_PLAT_ERR_GPT_ENTRY_BY_TYPE_UUID_NOT_FOUND);
    return TFM_PLAT_ERR_GPT_ENTRY_BY_TYPE_UUID_NOT_FOUND;
}

enum tfm_plat_err_t gpt_populate_table(uint32_t table_base,
                                       size_t region_size,
                                       uint8_t *table_buffer,
                                       size_t table_buffer_size,
                                       gpt_table_t **table)
{
    gpt_header_t header;
    enum tfm_plat_err_t err;
    gpt_table_t *tbl;
    gpt_entry_t *entries;
    uint32_t list_bytes;
    uint64_t list_base;
    uint64_t list_end;
    ARM_FLASH_CAPABILITIES caps;
    const size_t data_width_byte[] = {
        sizeof(uint8_t),
        sizeof(uint16_t),
        sizeof(uint32_t),
    };
    size_t data_width;
    size_t raw_size;
    int rc;

    if (table == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_TABLE_NULL);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_TABLE_NULL;
    }

    if (table_buffer == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_TABLE_BUFFER_NULL);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_TABLE_BUFFER_NULL;
    }

    if (table_buffer_size < sizeof(gpt_table_t)) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_TABLE_BUFFER_TOO_SMALL);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_TABLE_BUFFER_TOO_SMALL;
    }

    if (region_size < sizeof(gpt_header_t)) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_REGION_TOO_SMALL);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_REGION_TOO_SMALL;
    }

    *table = NULL;

    err = gpt_get_header(table_base + FLASH_LBA_SIZE, region_size, &header);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (header.list_entry_size != sizeof(gpt_entry_t)) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_HEADER_ENTRY_SIZE_MISMATCH);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_HEADER_ENTRY_SIZE_MISMATCH;
    }

    if (header.list_entry_size == 0) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_HEADER_ENTRY_SIZE_ZERO);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_HEADER_ENTRY_SIZE_ZERO;
    }

    if (header.list_num > (UINT32_MAX / sizeof(gpt_entry_t))) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_HEADER_LIST_NUM_TOO_BIG);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_HEADER_LIST_NUM_TOO_BIG;
    }

    list_bytes = header.list_num * sizeof(gpt_entry_t);
    if (list_bytes / header.list_entry_size != header.list_num) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_LIST_BYTES_COUNT_MISMATCH);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_LIST_BYTES_COUNT_MISMATCH;
    }

    list_base = (uint64_t)table_base +
                (uint64_t)header.list_lba * FLASH_LBA_SIZE;
    list_end = list_base + list_bytes;
    if (list_end < list_base) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_LIST_END_OVERFLOW);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_LIST_END_OVERFLOW;
    }

    if (list_end > (uint64_t)table_base + region_size) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_LIST_END_EXCEEDS_REGION);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_LIST_END_EXCEEDS_REGION;
    }

    if (sizeof(gpt_table_t) + list_bytes > table_buffer_size) {
        ERROR("GPT buffer: 0x%x is smaller than needed: 0x%x",
                        sizeof(gpt_table_t) + list_bytes, table_buffer_size);
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_BUFFER_TOO_SMALL_FOR_ENTRIES);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_BUFFER_TOO_SMALL_FOR_ENTRIES;
    }

    tbl = (gpt_table_t *)table_buffer;
    entries = (gpt_entry_t *)(table_buffer + sizeof(gpt_table_t));

    tbl->entries = entries;
    tbl->entry_count = header.list_num;
    tbl->entry_size = header.list_entry_size;
    tbl->header = header;

    if (header.list_num == 0) {
        *table = tbl;
        return TFM_PLAT_ERR_SUCCESS;
    }

    caps = FLASH_DEV_NAME.GetCapabilities();
    if (caps.data_width >= ARRAY_SIZE(data_width_byte)) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_INVALID_DATA_WIDTH);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_INVALID_DATA_WIDTH;
    }
    data_width = data_width_byte[caps.data_width];

    raw_size = (size_t)list_bytes;

    if (raw_size % data_width) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_RAW_SIZE_ALIGNMENT_INVALID);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_RAW_SIZE_ALIGNMENT_INVALID;
    }

    rc = FLASH_DEV_NAME.ReadData(list_base - FLASH_BASE_ADDRESS,
                                 entries,
                                 raw_size / data_width);
    if (rc != (int)(raw_size / data_width)) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_POPULATE_TABLE_INVALID_READ);
        return TFM_PLAT_ERR_GPT_POPULATE_TABLE_INVALID_READ;
    }

    *table = tbl;

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t gpt_table_get_entry_by_name(const gpt_table_t *table,
                                                const char *name,
                                                size_t name_size,
                                                const gpt_entry_t **entry)
{
    uint32_t idx;
    uint8_t *entry_ptr;

    if (table == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_NAME_TABLE_NULL);
        return TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_NAME_TABLE_NULL;
    }

    if (name == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_NAME_NAME_NULL);
        return TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_NAME_NAME_NULL;
    }

    if (entry == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_NAME_ENTRY_NULL);
        return TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_NAME_ENTRY_NULL;
    }

    if (name_size == 0) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_NAME_NAME_SIZE_ZERO);
        return TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_NAME_NAME_SIZE_ZERO;
    }

    if (name[name_size] != '\0') {
        FATAL_ERR(TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_NAME_NAME_NOT_NULL_TERMINATED);
        return TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_NAME_NAME_NOT_NULL_TERMINATED;
    }

    entry_ptr = (uint8_t *)table->entries;
    for (idx = 0; idx < table->entry_count; idx++, entry_ptr += table->entry_size) {
        if (gpt_strncmp((const gpt_entry_t *)entry_ptr, name,
                        name_size) == TFM_PLAT_ERR_SUCCESS) {
            *entry = (const gpt_entry_t *)entry_ptr;
            return TFM_PLAT_ERR_SUCCESS;
        }
    }

    FATAL_ERR(TFM_PLAT_ERR_GPT_TABLE_ENTRY_BY_NAME_NOT_FOUND);
    return TFM_PLAT_ERR_GPT_TABLE_ENTRY_BY_NAME_NOT_FOUND;
}

enum tfm_plat_err_t gpt_table_get_entry_by_uuid(const gpt_table_t *table,
                                                const uuid_t image_uuid,
                                                const gpt_entry_t **entry)
{
    uint32_t idx;
    uint8_t *entry_ptr;

    if (table == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_UUID_TABLE_NULL);
        return TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_UUID_TABLE_NULL;
    }

    if (entry == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_UUID_ENTRY_NULL);
        return TFM_PLAT_ERR_GPT_TABLE_GET_ENTRY_BY_UUID_ENTRY_NULL;
    }

    entry_ptr = (uint8_t *)table->entries;
    for (idx = 0; idx < table->entry_count; idx++, entry_ptr += table->entry_size) {
        const gpt_entry_t *cur = (const gpt_entry_t *)entry_ptr;
        if (memcmp(&cur->unique_uuid,
                   &image_uuid,
                   sizeof(image_uuid)) == 0) {
            *entry = cur;
            return TFM_PLAT_ERR_SUCCESS;
        }
    }

    FATAL_ERR(TFM_PLAT_ERR_GPT_TABLE_ENTRY_BY_UUID_NOT_FOUND);
    return TFM_PLAT_ERR_GPT_TABLE_ENTRY_BY_UUID_NOT_FOUND;
}
