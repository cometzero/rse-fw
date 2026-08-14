/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "boot_shared_data.h"

#include <string.h>

#include "tfm_boot_status.h"
#include "tfm_plat_shared_measurement_data.h"

int boot_add_data_to_shared_area(uint8_t major_type, uint16_t minor_type, size_t size,
                                 const uint8_t *data)
{
    struct shared_data_tlv_entry tlv_entry = {0};
    struct tfm_boot_data *boot_data;
    uintptr_t tlv_end, offset;
    const uintptr_t data_base = tfm_plat_get_shared_measurement_data_base();
    const size_t data_size = tfm_plat_get_shared_measurement_data_size();

    if (data == NULL) {
        return -1;
    }

    boot_data = (struct tfm_boot_data *)data_base;

    if ((boot_data->header.tlv_magic != SHARED_DATA_TLV_INFO_MAGIC) ||
        (boot_data->header.tlv_tot_len > data_size)) {
        memset((void *)data_base, 0, data_size);
        boot_data->header.tlv_magic = SHARED_DATA_TLV_INFO_MAGIC;
        boot_data->header.tlv_tot_len = SHARED_DATA_HEADER_SIZE;
    }

    tlv_end = data_base + boot_data->header.tlv_tot_len;
    offset = data_base + SHARED_DATA_HEADER_SIZE;

    while (offset < tlv_end) {
        memcpy(&tlv_entry, (const void *)offset, SHARED_DATA_ENTRY_HEADER_SIZE);

        if ((GET_MAJOR(tlv_entry.tlv_type) == major_type) &&
            (GET_MINOR(tlv_entry.tlv_type) == minor_type)) {
            return -1;
        }

        offset += SHARED_DATA_ENTRY_SIZE(tlv_entry.tlv_len);
    }

    tlv_entry.tlv_type = SET_TLV_TYPE(major_type, minor_type);
    tlv_entry.tlv_len = size;

    if (SHARED_DATA_ENTRY_SIZE(size) > (UINT16_MAX - boot_data->header.tlv_tot_len)) {
        return -1;
    } else if ((SHARED_DATA_ENTRY_SIZE(size) + boot_data->header.tlv_tot_len) > data_size) {
        return -1;
    }

    memcpy((void *)tlv_end, &tlv_entry, SHARED_DATA_ENTRY_HEADER_SIZE);
    memcpy((void *)(tlv_end + SHARED_DATA_ENTRY_HEADER_SIZE), data, size);

    boot_data->header.tlv_tot_len += SHARED_DATA_ENTRY_SIZE(size);

    return 0;
}
