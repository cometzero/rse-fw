/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * \file
 * Implementation of write I/O functionality
 */

#include <stdbool.h>
#include <stdlib.h>
#include <inttypes.h>
#include <string.h>

#include "io/gpt_io.h"
#include "io/gpt_io_read.h"
#include "io/gpt_io_write.h"
#include "psa/error.h"
#include "gpt_defs.h"
#include "tfm_log.h"
#include "efi_soft_crc.h"

/* True if write was buffered */
static bool write_buffered = false;

bool is_write_buffered(void)
{
    return write_buffered;
}

void set_write_buffered(bool buffered)
{
    write_buffered = buffered;
}

/* Writes the in-memory LBA buffer to flash, taking care of multiple writes if
 * needed.
 */
psa_status_t flush_lba_buf(void)
{
    /* Prevent recursive calls, as the various writes below may attempt to
     * flush, particularly those making multiple writes
     */
    static bool in_flush = false;

    if (in_flush) {
        return PSA_SUCCESS;
    }
    in_flush = true;
    set_write_buffered(false);
    psa_status_t ret = PSA_SUCCESS;
    struct gpt_t *primary_table;
    uint64_t cached_lba = get_cached_lba();

    ret = read_table_from_flash(&primary_table, true);
    if (ret != PSA_SUCCESS) {
        in_flush = false;
        return ret;
    }

    /* Commit to flash what is in the buffer. Also update the backup table if
     * the cached LBA was part of the primary table (or vise-versa)
     */
    uint64_t array_size =
        partition_array_last_lba(primary_table) - primary_table->header.array_lba + 1;

    if (cached_lba == PRIMARY_GPT_LBA ||
            (get_backup_gpt_lba() != 0 && cached_lba == get_backup_gpt_lba())) {
        /* Write both backup and primary headers */
        ret = write_headers_to_flash(primary_table);
    } else if (cached_lba >= primary_table->header.array_lba &&
            cached_lba <= partition_array_last_lba(primary_table)) {
        /* Primary array entry. Write to backup and primary array */
        ret = write_entries_to_flash(cached_lba - primary_table->header.array_lba, false);
    } else if (get_backup_gpt_array_lba() != 0 &&
            get_backup_gpt_array_lba() <= cached_lba &&
            cached_lba <= get_backup_gpt_array_lba() + array_size - 1) {
        /* Backup array entry. Write to backup and primary array */
        ret = write_entries_to_flash(cached_lba - get_backup_gpt_array_lba(), false);
    } else {
        /* Some other LBA is cached, possibly data. Write it anyway */
        ret = write_to_flash(cached_lba, false);
    }

    in_flush = false;
    return ret;
}

/* Write to the flash at the specified LBA */
psa_status_t write_to_flash(uint64_t lba, bool skip_erase)
{
    struct gpt_flash_driver_t *flash_driver = get_plat_flash_driver();
    uint8_t *lba_buf = get_lba_buf();

    if (!skip_erase) {
        if (flash_driver->erase(lba, 1) != 1) {
            ERROR("Unable to erase flash at LBA 0x%08x%08x\n",
                    (uint32_t)(lba >> 32),
                    (uint32_t)lba);
            return PSA_ERROR_STORAGE_FAILURE;
        }
    }

    if (flash_driver->write(lba, lba_buf) != TFM_GPT_BLOCK_SIZE) {
        ERROR("Unable to program flash at LBA 0x%08x%08x\n",
                (uint32_t)(lba >> 32),
                (uint32_t)lba);
        return PSA_ERROR_STORAGE_FAILURE;
    }

    return PSA_SUCCESS;
}

/* Writes the in-memory buffer to both the primary and backup partition arrays.
 * This should only be used when it is certain that the cached lba is part of
 * either the primary or backup partition array
 */
psa_status_t write_entries_to_flash(uint32_t lbas_into_array, bool no_header_update)
{
    psa_status_t ret;
    uint64_t backup_gpt_array_lba = get_backup_gpt_array_lba();
    struct gpt_t *primary_table;

    ret = read_table_from_flash(&primary_table, true);
    if (ret != PSA_SUCCESS) {
        return ret;
    }

    if (backup_gpt_array_lba != 0) {
        ret = write_to_flash(backup_gpt_array_lba + lbas_into_array, false);
        if (ret != PSA_SUCCESS) {
            ERROR("Unable to write entry to backup partition array\n");
            return ret;
        }
    } else {
        WARN("Backup array LBA unknown!\n");
    }

    ret = write_to_flash(primary_table->header.array_lba + lbas_into_array, false);
    if (ret != PSA_SUCCESS) {
        ERROR("Unable to write entry to primary partition array\n");
        return ret;
    }

    /* Update the header unless the user specifies not to, This might be useful
     * if it is known that multiple entries are being written, such as on removal
     * or defragmentation operations
     */
    if (!no_header_update) {
        return update_header(primary_table, primary_table->num_used_partitions);
    }

    return PSA_SUCCESS;
}

/* Writes a GPT entry to flash or the in-memory buffer. The buffer is flushed
 * to both the primary and backup partition entry arrays ocassionally. When the
 * buffer is flushed, the header is updated unless no_header_update is true.
 */
psa_status_t write_entry(uint32_t                  array_index,
                                const struct gpt_entry_t *entry,
                                bool                      no_header_update)
{
    struct gpt_t *primary_table;
    uint8_t *lba_buf = get_lba_buf();
    psa_status_t ret = read_table_from_flash(&primary_table, true);

    if (ret != PSA_SUCCESS) {
        return ret;
    }

    /* Use this for a very simple, very dumb buffering heuristic. Flush every
     * time an LBA's worth of entries have been written (flush every nth
     * operation).
     */
    static uint32_t num_writes = 0;

    /* First, ensure the entry is part of the buffered block. In most cases,
     * this will be a no-op
     */
    ret = read_from_flash(partition_entry_lba(primary_table, array_index));

    if (ret != PSA_SUCCESS) {
        return ret;
    }

    /* Copy into buffer */
    uint32_t index_in_lba = array_index % gpt_entry_per_lba_count();

    memcpy(lba_buf + index_in_lba * GPT_ENTRY_SIZE, entry, GPT_ENTRY_SIZE);

    /* Write on every nth operation. */
    if (++num_writes == gpt_entry_per_lba_count()) {
        /* Write the buffer to flash */
        num_writes = 0;
        set_write_buffered(false);

        ret = write_entries_to_flash(get_cached_lba() - primary_table->header.array_lba,
                                     no_header_update);
        if (ret != PSA_SUCCESS) {
            return ret;
        }
    } else {
        set_write_buffered(true);
    }

    return PSA_SUCCESS;
}

/* Writes GPT header to flash. Returns PSA_SUCCESS on success or a PSA error on failure */
psa_status_t write_header_to_flash(const struct gpt_t *table)
{
    /* Ensure the in-memory LBA buffer has the header. Because the header is
     * also in memory, there is no need to read it again before writing.
     */
    uint8_t temp_buf[GPT_HEADER_SIZE];
    uint8_t *lba_buf = get_lba_buf();

    memcpy(temp_buf, lba_buf, GPT_HEADER_SIZE);
    memcpy(lba_buf, &(table->header), GPT_HEADER_SIZE);
    const psa_status_t ret = write_to_flash(table->header.current_lba, false);

    memcpy(lba_buf, temp_buf, GPT_HEADER_SIZE);

    return ret;
}

/* Writes GPT headers for backup and primary tables to flash. */
psa_status_t write_headers_to_flash(struct gpt_t *table)
{
    /* Backup table first, then primary */
    struct gpt_t backup_gpt;
    psa_status_t ret = swap_headers(&(table->header), &(backup_gpt.header));

    if (ret != PSA_SUCCESS) {
        return ret;
    }

    backup_gpt.header.header_crc = get_backup_crc32();
    ret = write_header_to_flash(&backup_gpt);

    if (ret != PSA_SUCCESS) {
        ERROR("Unable to write backup GPT header\n");
        return ret;
    }

    ret = write_header_to_flash(table);
    if (ret != PSA_SUCCESS) {
        ERROR("Unable to write primary GPT header\n");
    }

    return ret;
}

psa_status_t update_header(struct gpt_t *table, uint32_t num_partitions)
{
    table->num_used_partitions = num_partitions;
    struct gpt_header_t *header = &(table->header);

    /* Take the CRC of the partition array */
    uint32_t crc = 0;

    for (uint32_t i = 0; i < header->num_partitions; ++i) {
        uint8_t entry_buf[GPT_ENTRY_SIZE] = {0};
        struct gpt_entry_t *entry = (struct gpt_entry_t *)entry_buf;

        psa_status_t ret = read_entry_from_flash(table, i, entry);

        if (ret != PSA_SUCCESS) {
            return ret;
        }
        crc = efi_soft_crc32_update(crc, entry_buf, GPT_ENTRY_SIZE);
    }
    header->array_crc = crc;

    /* Calculate new CRC32 for primary header */
    header->header_crc = 0;
    header->header_crc = efi_soft_crc32_update(0, (uint8_t *)header, GPT_HEADER_SIZE);

    /* Calculate new CRC32 for backup header */
    struct gpt_header_t backup_header = {0};
    psa_status_t ret = swap_headers(header, &backup_header);

    if (ret != PSA_SUCCESS) {
        return ret;
    }

    backup_header.header_crc = 0;
    set_backup_crc32(efi_soft_crc32_update(0, (uint8_t *)&backup_header, GPT_HEADER_SIZE));

    /* Write headers */
    ret = write_headers_to_flash(table);

    if (ret != PSA_SUCCESS) {
        ERROR("Unable to write headers to flash\n");
        return ret;
    }

    return PSA_SUCCESS;
}
