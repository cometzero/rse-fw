/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __FWU_PRIVATE_METADATA_H_
#define __FWU_PRIVATE_METADATA_H_

#include "psa/error.h"
#include "psa/update.h"
#include <stdint.h>

/* ESRT entries */
struct esrt_info_entry {
    uint32_t lowest_supported_fw_version[NR_OF_FW_BANKS];
    uint32_t last_attempt_version;
    uint32_t last_attempt_status;
} __attribute__((packed));

/**
 * Apollo FVP specific FWU Private metadata is stored in RSE FLASH
 */
struct fwu_private_metadata {
    /* Checksum of fwu_private_metadata fields. */
    uint32_t crc32;

    /* The bank from which system is booted */
    uint8_t boot_index;

    /* The bank used in last trial boot */
    uint8_t last_trial_index;

    /* FWU state of image component */
    uint8_t fwu_image_state[FWU_COMPONENT_NUMBER];

    struct esrt_info_entry esrt_entries[FWU_COMPONENT_NUMBER];
} __attribute__((packed));

psa_status_t fwu_private_metadata_init(void);
psa_status_t fwu_private_metadata_deinit(void);
psa_status_t fwu_private_metadata_read(struct fwu_private_metadata *metadata);
psa_status_t fwu_private_metadata_write(const struct fwu_private_metadata *metadata);

#endif /* __FWU_PRIVATE_METADATA_H_ */
