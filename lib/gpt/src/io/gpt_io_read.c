/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * \file
 * Implementation of read I/O functionality
 */

#include <inttypes.h>
#include <string.h>

#include "io/gpt_io.h"
#include "io/gpt_io_read.h"
#include "psa/error.h"
#include "gpt_defs.h"
#include "gpt_flash.h"
#include "tfm_log.h"

/* The primary GPT header buffer */
static struct gpt_t primary_gpt = {0};
static bool primary_gpt_read = false;

void invalidate_primary_gpt(void)
{
    memset(&primary_gpt, 0, sizeof(primary_gpt));
    primary_gpt_read = false;
}

psa_status_t read_entry_from_flash(const struct gpt_t *table,
                                   uint32_t            array_index,
                                   struct gpt_entry_t *entry)
{
    uint64_t required_lba = partition_entry_lba(table, array_index);
    const psa_status_t ret = read_from_flash(required_lba);

    if (ret != PSA_SUCCESS) {
        return ret;
    }

    memcpy(entry,
           get_lba_buf() + ((array_index % gpt_entry_per_lba_count()) * GPT_ENTRY_SIZE),
           GPT_ENTRY_SIZE);

    return PSA_SUCCESS;
}

psa_status_t read_table_from_flash(struct gpt_t **table, bool is_primary)
{
    if (table == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* The primary GPT is kept in memory, so if its not marked as invalid,
     * then just return a pointer to it
     */
    if (is_primary) {
        if (!primary_gpt_read) {
            const psa_status_t ret = read_from_flash(PRIMARY_GPT_LBA);

            if (ret != PSA_SUCCESS) {
                return ret;
            }

            memcpy(&(primary_gpt.header), get_lba_buf(), GPT_HEADER_SIZE);
            primary_gpt_read = true;
        }

        *table = &primary_gpt;
        return PSA_SUCCESS;
    }

    if (*table == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    uint64_t backup_gpt_lba = get_backup_gpt_lba();

    if (backup_gpt_lba == 0) {
        ERROR("Backup GPT location unknown!\n");
        return PSA_ERROR_STORAGE_FAILURE;
    }

    const psa_status_t ret = read_from_flash(backup_gpt_lba);

    if (ret != PSA_SUCCESS) {
        return ret;
    }

    memcpy(&((*table)->header), get_lba_buf(), GPT_HEADER_SIZE);

    return PSA_SUCCESS;
}

/* Load MBR from flash */
psa_status_t mbr_load(struct mbr_t *mbr)
{
    /* Read the beginning of the first block of flash, which will contain either
     * a legacy MBR or a protective MBR (in the case of GPT). The first
     * MBR_UNUSED_BYTES are unused and so do not need to be considered.
    */
    uint8_t *lba_buf = get_lba_buf();
    ssize_t ret = get_plat_flash_driver()->read(MBR_LBA, lba_buf);

    if (ret != TFM_GPT_BLOCK_SIZE) {
        ERROR("Unable to read from flash at block 0x%08x%08x\n",
                (uint32_t)(MBR_LBA >> 32),
                (uint32_t)MBR_LBA);
        return PSA_ERROR_STORAGE_FAILURE;
    }
    memcpy(mbr, lba_buf + MBR_UNUSED_BYTES, sizeof(*mbr));

    /* Check MBR boot signature */
    if (mbr->sig != MBR_SIG) {
        ERROR("MBR signature incorrect\n");
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    return PSA_SUCCESS;
}
