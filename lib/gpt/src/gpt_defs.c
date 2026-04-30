/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * \file
 * Implentation of common definitons across GPT modules
 */

#include "gpt_defs.h"

#include <string.h>

#include "io/gpt_io_read.h"
#include "psa/error.h"
#include "tfm_log.h"

/* The LBA for the backup table */
static uint64_t backup_gpt_lba = 0;

/* The LBA for the partition array for the backup table. Rather than storing
 * the entire table header in memory, just this is stored so that updates can
 * be done without reading from flash
 */
static uint64_t backup_gpt_array_lba = 0;

/* CRC for backup header. Because the LBAs differ, so too will the CRC */
static uint32_t backup_crc32 = 0;

/* Maximum partitions on platform */
static uint32_t plat_max_partitions = 0;

uint64_t get_backup_gpt_lba(void)
{
    return backup_gpt_lba;
}

void set_backup_gpt_lba(uint64_t new_value)
{
    backup_gpt_lba = new_value;
}

uint64_t get_backup_gpt_array_lba(void)
{
    return backup_gpt_array_lba;
}

void set_backup_gpt_array_lba(uint64_t new_value)
{
    backup_gpt_array_lba = new_value;
}

uint32_t get_backup_crc32(void)
{
    return backup_crc32;
}

void set_backup_crc32(uint32_t new_value)
{
    backup_crc32 = new_value;
}

uint32_t get_plat_max_partitions(void)
{
    return plat_max_partitions;
}

void set_plat_max_partitions(uint32_t new_value)
{
    plat_max_partitions = new_value;
}

psa_status_t swap_headers(const struct gpt_header_t *src, struct gpt_header_t *dst)
{
    struct gpt_t *primary_table = NULL;

    memcpy(dst, src, GPT_HEADER_SIZE);
    dst->backup_lba = src->current_lba;
    dst->current_lba = src->backup_lba;

    if (src->current_lba == PRIMARY_GPT_LBA) {
        /* Backup array LBA is cached */
        dst->array_lba = backup_gpt_array_lba;
        return PSA_SUCCESS;
    }

    /* This just returns a pointer unless the library hasn't been initialised */
    psa_status_t ret = read_table_from_flash(&primary_table, true);

    if (ret != PSA_SUCCESS) {
        return ret;
    }

    dst->array_lba = primary_table->header.array_lba;

    return PSA_SUCCESS;
}

uint64_t gpt_entry_per_lba_count(void)
{
    return TFM_GPT_BLOCK_SIZE / GPT_ENTRY_SIZE;
}

uint64_t partition_entry_lba(const struct gpt_t *table,
                             uint32_t            array_index)
{
    return table->header.array_lba + (array_index / gpt_entry_per_lba_count());
}

uint64_t partition_array_last_lba(const struct gpt_t *table)
{
    return (table->num_used_partitions == 0 ?
            table->header.array_lba :
            partition_entry_lba(table, table->num_used_partitions - 1));
}

psa_status_t unicode_to_ascii(const char *unicode, char *ascii)
{
    /* Check whether the unicode string is valid */
    if (unicode[0] == '\0') {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    for (int i = 1; i < GPT_ENTRY_NAME_LENGTH; i += 2) {
        if (unicode[i] != '\0') {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    }

    /* Convert the unicode string to ascii string */
    for (int i = 0; i < GPT_ENTRY_NAME_LENGTH; i += 2) {
        ascii[i >> 1] = unicode[i];
        if (unicode[i] == '\0') {
            break;
        }
    }

    return PSA_SUCCESS;
}

void print_guid(struct efi_guid_t guid)
{
    INFO("%04x%04x-%04x-%04x-%04x-%04x%04x%04x\n",
            ((uint16_t *)&guid)[0],
            ((uint16_t *)&guid)[1],
            ((uint16_t *)&guid)[2],
            ((uint16_t *)&guid)[3],
            ((uint16_t *)&guid)[4],
            ((uint16_t *)&guid)[5],
            ((uint16_t *)&guid)[6],
            ((uint16_t *)&guid)[7]);
}

void dump_table(const struct gpt_t *table, bool header_only)
{
    /* Print the header first */
    const struct gpt_header_t *header = &(table->header);

    INFO("----------\n");
    INFO("Signature: %8s\n", header->signature);
    INFO("Revision: 0x%08x\n", header->revision);
    INFO("HeaderSize: 0x%08x\n", header->size);
    INFO("HeaderCRC32: 0x%08x\n", header->header_crc);
    INFO("Reserved: 0x%08x\n", header->reserved);
    INFO("MyLBA: 0x%08x%08x\n",
            (uint32_t)(header->current_lba >> 32),
            (uint32_t)(header->current_lba));
    INFO("AlternateLBA: 0x%08x%08x\n",
            (uint32_t)(header->backup_lba >> 32),
            (uint32_t)(header->backup_lba));
    INFO("FirstUsableLBA: 0x%08x%08x\n",
            (uint32_t)(header->first_lba >> 32),
            (uint32_t)(header->first_lba));
    INFO("LastUsableLBA: 0x%08x%08x\n",
            (uint32_t)(header->last_lba >> 32),
            (uint32_t)(header->last_lba));
    INFO("DiskGUID: ");
    print_guid(header->flash_guid);
    INFO("ParitionEntryLBA: 0x%08x%08x\n",
            (uint32_t)(header->array_lba >> 32),
            (uint32_t)(header->array_lba));
    INFO("NumberOfPartitionEntries: 0x%08x\n", header->num_partitions);
    INFO("SizeOfPartitionEntry: 0x%08x\n", header->entry_size);
    INFO("PartitionEntryArrayCRC32: 0x%08x\n", header->array_crc);
    INFO("----------\n");

    if (!header_only) {
        /* Now print meta-data for each entry, including those not in use */
        for (uint32_t i = 0; i < table->num_used_partitions; ++i) {
            struct gpt_entry_t entry;
            psa_status_t ret = read_entry_from_flash(table, i, &entry);

            if (ret != PSA_SUCCESS) {
                continue;
            }

            INFO("Entry number: %u\n", i);
            INFO("\tPartitionTypeGUID: ");
            print_guid(entry.partition_type);
            INFO("\tUniquePartitionGUID: ");
            print_guid(entry.unique_guid);
            INFO("\tStartingLBA: 0x%08x%08x\n",
                    (uint32_t)(entry.start >> 32),
                    (uint32_t)(entry.start));
            INFO("\tEndingLBA: 0x%08x%08x\n",
                    (uint32_t)(entry.end >> 32),
                    (uint32_t)(entry.end));
            INFO("\tAttributes: 0x%08x%08x\n",
                    (uint32_t)(entry.attr >> 32),
                    (uint32_t)(entry.attr));
            char name[GPT_ENTRY_NAME_LENGTH >> 1];

            if (unicode_to_ascii(entry.name, name) != PSA_SUCCESS) {
                INFO("\tPartitionName: [Not valid ascii]\n");
            } else {
                INFO("\tPartitionName: %s\n", name);
            }
        }
    }
}
