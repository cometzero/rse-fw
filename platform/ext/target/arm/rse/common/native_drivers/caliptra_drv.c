/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stddef.h>

#include "caliptra_drv.h"
#include "device_definition.h"
#include "platform_base_address.h"
#include "platform_regs.h"

#define SKU_ENABLED_VALUE (0xAAAAAAAA)
#define CALIPTRA_SS_INIT_KICKSTART (0b1)
#define MAX_TIMEOUT_ITER (1000)
#define SYSCONFIG1_HAS_CALIPTRA (1 << 13)

/* CALIPTRA_SS_STATUS_0.INIT_STAT bitfield macros */
#define SS_INIT_STAT_SHIFT (3)
#define SS_INIT_STAT_VALUE (0x7FF)
#define SS_INIT_STAT_MASK (SS_INIT_STAT_VALUE << SS_INIT_STAT_SHIFT)

/**
 * \brief Caliptra subsystem register map structure
 */
struct _caliptra_ss_reg_map_t {
    /** Offset: 0x0000 (RW) CALIPTRA_SS_RESET_CONTROL - Caliptra reset control register */
    volatile uint32_t reset_control;
    /** Offset: 0x0004 (RW) CALIPTRA_SS_CONTROL_0 - Control #0 register, controls init start */
    volatile uint32_t control_0;
    /** Offset: 0x0008 (RW) CALIPTRA_SS_BRKPOINT_CONTROL - Break point control register */
    volatile uint32_t brkpoint_control;
    /** Offset: 0x000C (RW) CALIPTRA_SS_GENERIC_CONTROL_WIRES_0 - Caliptra core generic control wires #0 register */
    volatile uint32_t generic_control_wires_0;
    /** Offset: 0x0010 (RW) CALIPTRA_SS_GENERIC_CONTROL_WIRES_1 - Caliptra core generic control wires #1 register */
    volatile uint32_t generic_control_wires_1;
    /** Offset: 0x0014–0x00FC (RAZ/WI) Reserved */
    volatile uint32_t reserved_0[59];
    /** Offset: 0x0100 (RO) CALIPTRA_SS_STATUS_0 - Caliptra subsystem status register #0 */
    volatile const uint32_t status_0;
    /** Offset: 0x0104 (RO) CALIPTRA_SS_ZC_ERR_ADDRESS - Zero count error address register */
    volatile const uint32_t zc_err_address;
    /** Offset: 0x0108 (RO) CALIPTRA_SS_GENERIC_STATUS_WIRES_0 - Caliptra core generic wires status #0 register */
    volatile const uint32_t generic_status_wires_0;
    /** Offset: 0x010C (RO) CALIPTRA_SS_GENERIC_STATUS_WIRES_1 - Caliptra core generic wires status #1 register */
    volatile const uint32_t generic_status_wires_1;
    /** Offset: 0x0110–0x01FC (RAZ/WI) Reserved */
    volatile uint32_t reserved_1[60];
    /** Offset: 0x0200 (RW) CALIPTRA_SS_VERIFIER_DATA - Verifier expected data register */
    volatile uint32_t verifier_data;
    /** Offset: 0x0204 (RW) CALIPTRA_SS_VERIFIER_ADDRESS - Verifier address to compare register */
    volatile uint32_t verifier_address;
    /** Offset: 0x0208 (RW) CALIPTRA_SS_VERIFIER_CTRL - Verifier control register */
    volatile uint32_t verifier_ctrl;
    /** Offset: 0x020C (RO) CALIPTRA_SS_VERIFIER_STATUS - Verifier status register */
    volatile const uint32_t verifier_status;
    /** Offset: 0x0210–0x02FC (RAZ/WI) Reserved */
    volatile uint32_t reserved_2[60];
    /** Offset: 0x0300 (RW1C) CALIPTRA_SS_NOTIFICATION_STATUS - Notifications unit status register */
    volatile uint32_t notification_status;
    /** Offset: 0x0304 (RW) CALIPTRA_SS_INT_MASK - Notifications unit interrupt mask control register */
    volatile uint32_t int_mask;
    /** Offset: 0x0308 (RW) CALIPTRA_SS_ALARM_MASK - Notifications unit alarm mask control register */
    volatile uint32_t alarm_mask;
    /** Offset: 0x030C–0x03FC (RAZ/WI) Reserved */
    volatile uint32_t reserved_3[61];
    /** Offset: 0x0400 (RO) CALIPTRA_SS_PARAM_STATUS_0 - Design Parameters status register #0 */
    volatile const uint32_t param_status_0;
    /** Offset: 0x0404 (RO) CALIPTRA_SS_PARAM_STATUS_1 - Design Parameters status register #1 */
    volatile const uint32_t param_status_1;
    /** Offset: 0x0408 (RO) CALIPTRA_SS_PARAM_STATUS_2 - Design Parameters status register #2 */
    volatile const uint32_t param_status_2;
    /** Offset: 0x040C (RO) CALIPTRA_SS_PARAM_STATUS_3 - Design Parameters status register #3 */
    volatile const uint32_t param_status_3;
    /** Offset: 0x0410 (RO) CALIPTRA_SS_PARAM_STATUS_4 - Design Parameters status register #4 */
    volatile const uint32_t param_status_4;
    /** Offset: 0x0414–0x07FC (RAZ/WI) Reserved */
    volatile uint32_t reserved_4[251];
    /** Offset: 0x0800 (RW) CALIPTRA_SS_OBF_KEY_SEL - Caliptra obfuscation key select register */
    volatile uint32_t obf_key_sel;
    /** Offset: 0x0804 (RW) CALIPTRA_SS_SKU_EN - Caliptra SKU enable register */
    volatile uint32_t sku_en;
    /** Offset: 0x0808 (RW) CALIPTRA_SS_ENTROPY_SRC_SEL - Entropy source select register */
    volatile uint32_t entropy_src_sel;
    /** Offset: 0x080C–0x0FEC (RAZ/WI) Reserved */
    volatile uint32_t reserved_5[497];
    /** Offset: 0x0FD0 (RO) PIDR4 - Peripheral ID 4 */
    volatile const uint32_t pidr4;
    /** Offset: 0x0FD4–0x0FDC (RAZ/WI) Reserved */
    volatile uint32_t reserved_6[3];
    /** Offset: 0x0FE0 (RO) PIDR0 - Peripheral ID 0 */
    volatile const uint32_t pidr0;
    /** Offset: 0x0FE4 (RO) PIDR1 - Peripheral ID 1 */
    volatile const uint32_t pidr1;
    /** Offset: 0x0FE8 (RO) PIDR2 - Peripheral ID 2 */
    volatile const uint32_t pidr2;
    /** Offset: 0x0FEC (RO) PIDR3 - Peripheral ID 3 */
    volatile const uint32_t pidr3;
    /** Offset: 0x0FF0 (RO) CIDR0 - Component ID 0 */
    volatile const uint32_t cidr0;
    /** Offset: 0x0FF4 (RO) CIDR1 - Component ID 1 */
    volatile const uint32_t cidr1;
    /** Offset: 0x0FF8 (RO) CIDR2 - Component ID 2 */
    volatile const uint32_t cidr2;
    /** Offset: 0x0FFC (RO) CIDR3 - Component ID 3 */
    volatile const uint32_t cidr3;
};

enum caliptra_error_t caliptra_is_available(struct caliptra_dev_t *caliptra_dev, bool *is_enabled)
{
    struct _caliptra_ss_reg_map_t *p_caliptra = NULL;
    const struct rse_sysinfo_t *rse_sysinfo = (const struct rse_sysinfo_t *)RSE_SYSINFO_BASE_S;

    if ((caliptra_dev == NULL) || (is_enabled == NULL)) {
        return CALIPTRA_ERROR_INVALID_ARGUMENT;
    }

    p_caliptra = (struct _caliptra_ss_reg_map_t *)caliptra_dev->cfg->ss_base;

    /* Check if Caliptra is available in the system */
    *is_enabled = (rse_sysinfo->sys_config1 & SYSCONFIG1_HAS_CALIPTRA) &&
        (p_caliptra->sku_en == SKU_ENABLED_VALUE);


    return CALIPTRA_ERROR_NONE;
}

enum caliptra_error_t caliptra_init(struct caliptra_dev_t *caliptra_dev)
{
    struct _caliptra_ss_reg_map_t *p_caliptra = NULL;
    uint32_t timeout = MAX_TIMEOUT_ITER;

    if (caliptra_dev == NULL) {
        return CALIPTRA_ERROR_INVALID_ARGUMENT;
    }

    p_caliptra = (struct _caliptra_ss_reg_map_t *)caliptra_dev->cfg->ss_base;

    /* If everything went properly, let's kickstart Caliptra and wait for init_fsm */
    p_caliptra->control_0 = CALIPTRA_SS_INIT_KICKSTART;

    while ((p_caliptra->status_0 & SS_INIT_STAT_MASK) != SS_INIT_STAT_MASK) {
        if (--timeout == 0) {
                return CALIPTRA_ERROR_FATAL_ERROR;
        }
    }

    caliptra_dev->is_initialized = true;
    return CALIPTRA_ERROR_NONE;
}
