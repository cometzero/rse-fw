/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * \file
 * Implementation of read I/O that is not cache aware
 */

#include "io/gpt_io_read.h"
#include "io/gpt_io.h"
#include "psa/error.h"
#include "gpt_defs.h"
#include "gpt_flash.h"
#include "tfm_log.h"

psa_status_t read_from_flash(uint64_t required_lba)
{
    if (required_lba != get_cached_lba()) {
        ssize_t ret = get_plat_flash_driver()->read(required_lba, get_lba_buf());

        if (ret != TFM_GPT_BLOCK_SIZE) {
            ERROR("Unable to read from flash at block 0x%08x%08x\n",
                    (uint32_t)(required_lba >> 32),
                    (uint32_t)required_lba);
            return PSA_ERROR_STORAGE_FAILURE;
        }
        set_cached_lba(required_lba);
    }

    return PSA_SUCCESS;
}
