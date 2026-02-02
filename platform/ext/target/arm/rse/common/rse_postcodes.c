/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <assert.h>

#include "rse_postcodes.h"
#include "dcsu_drv.h"
#include "device_definition.h"

/* BOOT_INFO[31:24] is POSTCODE_MAJOR */
#define POSTCODE_MAJOR_OFFSET 24
#define POSTCODE_MAJOR_MASK 0xFF

/* BOOT_INFO[23:0] is POSTCODE_MINOR */
#define POSTCODE_MINOR_OFFSET 0
#define POSTCODE_MINOR_MASK 0xFFFFFF

void rse_set_major_postcode(uint8_t major_postcode)
{
#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
    uint32_t boot_info_val;

    /* Postcode major cannot be one of the
     * HW or DMA ICS reserved values
     */
    assert(major_postcode >= RSE_MAJOR_POSTCODE_ROM_BOOT_START);

    dcsu_read_boot_info(&DCSU_DEV_S, &boot_info_val);
    boot_info_val &= ~(POSTCODE_MAJOR_MASK << POSTCODE_MAJOR_OFFSET);
    boot_info_val |= (major_postcode & POSTCODE_MAJOR_MASK) << POSTCODE_MAJOR_OFFSET;

    dcsu_write_boot_info(&DCSU_DEV_S, boot_info_val);
#else
    (void)major_postcode;
#endif /* RSE_ENABLE_DCSU_PROVISIONING_COMMS */
}

void rse_set_minor_postcode(uint32_t minor_postcode)
{
#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
    uint32_t boot_info_val;

    dcsu_read_boot_info(&DCSU_DEV_S, &boot_info_val);
    boot_info_val &= ~(POSTCODE_MINOR_MASK << POSTCODE_MINOR_OFFSET);
    boot_info_val |= (minor_postcode & POSTCODE_MINOR_MASK) << POSTCODE_MINOR_OFFSET;

    dcsu_write_boot_info(&DCSU_DEV_S, boot_info_val);
#else
    (void)minor_postcode;
#endif /* RSE_ENABLE_DCSU_PROVISIONING_COMMS */
}
