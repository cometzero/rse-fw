/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __RSE_ILCU_REGS_RSE_1_5_H__
#define __RSE_ILCU_REGS_RSE_1_5_H__

#include "tfm_hal_device_header.h"

#include <stdint.h>

/**
 * \brief Integration Layer Control Unit registers for the pre-RSE 1.6 layout.
 */
typedef __PACKED_STRUCT {
    __IM  uint32_t ilcu_cfg;            /* 0x000 */
    __IOM uint32_t trig_mux_ctrl;       /* 0x004 */
    __IOM uint32_t irq_mux_ctrl;        /* 0x008 */
    __IOM uint32_t clock_divider_ctrl;  /* 0x00C */
    __IOM uint32_t secure_gpo;          /* 0x010 */
    const uint32_t reserved0[19];       /* 0x014..0x05C */
    __OM  uint32_t lcm_seed0;           /* 0x060 */
    __OM  uint32_t lcm_seed1;           /* 0x064 */
    __IOM uint32_t lcm_seed_ctrl;       /* 0x068 */
    const uint32_t reserved1[985];      /* 0x06C..0xFCC */
    __IM  uint32_t pidr4;               /* 0xFD0 */
    const uint32_t reserved2[3];        /* 0xFD4..0xFDC */
    __IM  uint32_t pidr0;               /* 0xFE0 */
    __IM  uint32_t pidr1;               /* 0xFE4 */
    __IM  uint32_t pidr2;               /* 0xFE8 */
    __IM  uint32_t pidr3;               /* 0xFEC */
    __IM  uint32_t cidr0;               /* 0xFF0 */
    __IM  uint32_t cidr1;               /* 0xFF4 */
    __IM  uint32_t cidr2;               /* 0xFF8 */
    __IM  uint32_t cidr3;               /* 0xFFC */
} rse_ilcu_t;

/* Field definitions for CLOCK_DIVIDER_CTRL register */
#define RSE_ILCU_CLKDIVCTRL_SEL_POS      (0u)
#define RSE_ILCU_CLKDIVCTRL_SEL_MSK      (0x7u << RSE_ILCU_CLKDIVCTRL_SEL_POS)
#define RSE_ILCU_CLKDIVCTRL_CUR_POS      (8u)
#define RSE_ILCU_CLKDIVCTRL_CUR_MSK      (0x7u << RSE_ILCU_CLKDIVCTRL_CUR_POS)

#endif /* __RSE_ILCU_REGS_RSE_1_5_H__ */
