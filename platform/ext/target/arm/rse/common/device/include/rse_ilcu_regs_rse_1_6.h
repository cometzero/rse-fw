/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __RSE_ILCU_REGS_RSE_1_6_H__
#define __RSE_ILCU_REGS_RSE_1_6_H__

#include "tfm_hal_device_header.h"

#include <stdint.h>

/**
 * \brief Integration Layer Control Unit registers for the RSE 1.6 layout.
 */
typedef __PACKED_STRUCT {
    __IM  uint32_t ilcu_cfg;                    /* 0x000 */
    __IOM uint32_t trig_mux_ctrl;               /* 0x004 */
    __IOM uint32_t irq_mux_ctrl;                /* 0x008 */
    __IOM uint32_t crypto_clock_divider_ctrl;   /* 0x00C */
    __IOM uint32_t secure_gpo;                  /* 0x010 */
    __IOM uint32_t crypto_clock_mux_ctrl;       /* 0x014 */
    __IOM uint32_t rse_clock_divider_ctrl;      /* 0x018 */
    __IOM uint32_t rse_clock_mux_ctrl;          /* 0x01C */
    __IOM uint32_t caliptra_clock_divider_ctrl; /* 0x020 */
    __IOM uint32_t caliptra_clock_mux_ctrl;     /* 0x024 */
    __IOM uint32_t vd_ctrl_status;              /* 0x028 */
    const uint32_t reserved0;                   /* 0x02C */
    __IM  uint32_t il_crypto_block_rosc_cfg;    /* 0x030 */
    const uint32_t reserved1[11];               /* 0x034..0x05C */
    __OM  uint32_t lcm_seed0;                   /* 0x060 */
    __OM  uint32_t lcm_seed1;                   /* 0x064 */
    __IOM uint32_t lcm_seed_ctrl;               /* 0x068 */
    const uint32_t reserved2[985];              /* 0x06C..0xFCC */
    __IM  uint32_t pidr4;                       /* 0xFD0 */
    const uint32_t reserved3[3];                /* 0xFD4..0xFDC */
    __IM  uint32_t pidr0;                       /* 0xFE0 */
    __IM  uint32_t pidr1;                       /* 0xFE4 */
    __IM  uint32_t pidr2;                       /* 0xFE8 */
    __IM  uint32_t pidr3;                       /* 0xFEC */
    __IM  uint32_t cidr0;                       /* 0xFF0 */
    __IM  uint32_t cidr1;                       /* 0xFF4 */
    __IM  uint32_t cidr2;                       /* 0xFF8 */
    __IM  uint32_t cidr3;                       /* 0xFFC */
} rse_ilcu_t;

/* Field definitions for the ILCU clock divider registers */
#define RSE_ILCU_CLKDIV_SELECT_POS      (0u)
#define RSE_ILCU_CLKDIV_SELECT_MSK      (0x1Fu << RSE_ILCU_CLKDIV_SELECT_POS)
#define RSE_ILCU_CLKDIV_CUR_POS         (16u)
#define RSE_ILCU_CLKDIV_CUR_MSK         (0x1Fu << RSE_ILCU_CLKDIV_CUR_POS)

/* Field definitions for the ILCU clock mux registers */
#define RSE_ILCU_CLKMUX_CLKSELECT_POS      (0u)
#define RSE_ILCU_CLKMUX_CLKSELECT_MSK      (0xFFu << RSE_ILCU_CLKMUX_CLKSELECT_POS)
#define RSE_ILCU_CLKMUX_CLKSELECT_CUR_POS  (8u)
#define RSE_ILCU_CLKMUX_CLKSELECT_CUR_MSK  (0xFFu << RSE_ILCU_CLKMUX_CLKSELECT_CUR_POS)

#define RSE_ILCU_CLKMUX_CLKSELECT_REFCLK            (0x1u)
#define RSE_ILCU_CLKMUX_CLKSELECT_DIVIDED_SYSPLLCLK (0x2u)

#endif /* __RSE_ILCU_REGS_RSE_1_6_H__ */
