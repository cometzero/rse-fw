/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#include "scr_drv.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "tfm_hal_device_header.h"

/* Check if CL1 is present */
bool scr_sid_is_cl1_present(const struct scr_dev_t *dev)
{
    scr_t *scr;

    if (dev == NULL) {
        return false;
    }

    scr = (scr_t *)(dev->scr_base);
    return ((scr->sid_system_cfg & SCR_SID_SYSTEM_CFG_CL1_PRESENT_MASK) != 0U);
}

/* Halts cores in CL0 and CL1(if cl1 is present) */
void scr_cfg_cpuhalt(const struct scr_dev_t *dev, bool halt_val)
{
    scr_t *scr;
    uint32_t cpuhalt_val = 0U;
    uint32_t set_mask = 0U;

    if (dev == NULL) {
        return;
    }

    scr = (scr_t *)(dev->scr_base);
    cpuhalt_val = scr->cpuhalt;

    /* configure cl0 cores */
    set_mask |= SCR_CPUHALT_CL0_C0_MASK;

    /* configure cl1 cores only if cl1 is present */
    if ((scr->sid_system_cfg & SCR_SID_SYSTEM_CFG_CL1_PRESENT_MASK) != 0U) {
        set_mask |= SCR_CPUHALT_CL1_C0_MASK;
        set_mask |= SCR_CPUHALT_CL1_C1_MASK;
        set_mask |= SCR_CPUHALT_CL1_C2_MASK;
        set_mask |= SCR_CPUHALT_CL1_C3_MASK;
    }

    if (halt_val) {
        cpuhalt_val |= set_mask;
    } else {
        cpuhalt_val &= ~set_mask;
    }

    scr->cpuhalt = cpuhalt_val;
}
