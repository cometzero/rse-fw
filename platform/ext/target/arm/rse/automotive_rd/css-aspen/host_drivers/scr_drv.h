/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __SCR_DRV_H__
#define __SCR_DRV_H__

#include <stdbool.h>
#include <stdint.h>

#include "tfm_hal_device_header.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SCR_SID_SYSTEM_CFG_CL1_PRESENT_SHIFT (0UL)
#define SCR_SID_SYSTEM_CFG_CL1_PRESENT_MASK  (0x1UL << SCR_SID_SYSTEM_CFG_CL1_PRESENT_SHIFT)

#define SCR_CPUHALT_CL0_C0_SHIFT             (0UL)
#define SCR_CPUHALT_CL1_C0_SHIFT             (8UL)
#define SCR_CPUHALT_CL1_C1_SHIFT             (9UL)
#define SCR_CPUHALT_CL1_C2_SHIFT             (10UL)
#define SCR_CPUHALT_CL1_C3_SHIFT             (11UL)

#define SCR_CPUHALT_CL0_C0_MASK              (0x1UL << SCR_CPUHALT_CL0_C0_SHIFT)
#define SCR_CPUHALT_CL1_C0_MASK              (0x1UL << SCR_CPUHALT_CL1_C0_SHIFT)
#define SCR_CPUHALT_CL1_C1_MASK              (0x1UL << SCR_CPUHALT_CL1_C1_SHIFT)
#define SCR_CPUHALT_CL1_C2_MASK              (0x1UL << SCR_CPUHALT_CL1_C2_SHIFT)
#define SCR_CPUHALT_CL1_C3_MASK              (0x1UL << SCR_CPUHALT_CL1_C3_SHIFT)

/**
 * \brief SCR register map.
 */
typedef struct scr_type {
    __IOM uint32_t cl0_config_0;        /* 0x0 */
    __IOM uint32_t cl0_config_1;        /* 0x4 */
    __IOM uint32_t cl0_config_2;        /* 0x8 */
    const uint8_t reserved0[4];         /* reserved 4 bytes */
    __IOM uint32_t cl0_c0_config_0;     /* 0x10 */
    __IOM uint32_t cl0_c0_config_1;     /* 0x14 */
    __IOM uint32_t cl0_c0_config_2;     /* 0x18 */
    __IOM uint32_t cl0_c0_config_3;     /* 0x1C */
    const uint8_t reserved1[32];        /* reserved 32 bytes */
    __IM  uint32_t sid_system_id;       /* 0x40 */
    const uint8_t reserved2[12];        /* reserved 12 bytes */
    __IM  uint32_t sid_soc_id;          /* 0x50 */
    const uint8_t reserved3[12];        /* reserved 12 bytes */
    __IM  uint32_t sid_chip_id;         /* 0x60 */
    const uint8_t reserved4[12];        /* reserved 12 bytes */
    __IM  uint32_t sid_system_cfg;      /* 0x70 */
    const uint8_t reserved5[652];       /* reserved 652 bytes */
    __IOM uint32_t cpuhalt;             /* 0x300 */
    const uint8_t reserved6[764];       /* reserved 764 bytes */
    __IOM uint32_t safectlr;            /* 0x600 */
    const uint8_t reserved7[2556];      /* reserved 2556 bytes */
} scr_t;

/**
 * \brief SCR device definition.
 */
struct scr_dev_t {
    /* Base address of SCR registers */
    const uintptr_t scr_base;
};

/**
 * \brief Check whether cluster 1 is present.
 *
 * \param dev SCR device pointer.
 *
 * \return true if CL1 is present, false otherwise.
 */
bool scr_sid_is_cl1_present(const struct scr_dev_t *dev);

/**
 * \brief Halt or release cores in CL0 and CL1 (if present).
 *
 * \param dev SCR device pointer.
 * \param halt_val true to halt, false to release.
 */
void scr_cfg_cpuhalt(const struct scr_dev_t *dev, bool halt_val);

#ifdef __cplusplus
}
#endif

#endif /* __SCR_DRV_H__ */
