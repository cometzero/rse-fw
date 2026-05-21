/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __FLASH_LAYOUT_COMMON_H__
#define __FLASH_LAYOUT_COMMON_H__

#include "rse_memory_sizes.h"

#define SIC_PAGE_SIZE 1024
#define SIC_HASH_SIZE 32

#ifndef FLASH_SIC_TABLE_SIZE
#ifdef RSE_XIP
#define FLASH_SIC_TABLE_SIZE (((FLASH_MAX_PARTITION_SIZE + SIC_PAGE_SIZE - 1) / SIC_PAGE_SIZE) * SIC_HASH_SIZE) + \
                             BL2_HEADER_SIZE
#else
#define FLASH_SIC_TABLE_SIZE 0
#endif /* RSE_XIP */
#endif /* !FLASH_SIC_TABLE_SIZE */

#ifdef TFM_BL1_MAIN_ENABLE_MLDSA
#if defined(RSE_BL1_TEST_BINARY)
/* Testing uses memory optimized MLDSA functions that are not used in production */
#define MLDSA_DATA_SIZE   (0x27900) /* 158.25 KiB */
#else
#define MLDSA_DATA_SIZE   (0x33900) /* 206.25 KiB */
#endif /* RSE_BL1_TEST_BINARY */
#else
#define MLDSA_DATA_SIZE   (0)
#endif

#define MLDSA_DATA_START \
     (((VM1_SIZE - RETAINED_RAM_SIZE - PROVISIONING_BUNDLE_DATA_SIZE) < 0 ? \
      VM1_BASE_S + PROVISIONING_BUNDLE_DATA_SIZE : \
      VM1_BASE_S + VM1_SIZE - RETAINED_RAM_SIZE) - MLDSA_DATA_SIZE)
#define MLDSA_DATA_LIMIT  (MLDSA_DATA_START + MLDSA_DATA_SIZE - 1)

/* Image load addresses used by imgtool.py. These must be secure addresses.
 */
#ifdef RSE_XIP
#define S_IMAGE_LOAD_ADDRESS            (VM0_BASE_S)
#define NS_IMAGE_LOAD_ADDRESS           (VM0_BASE_S + FLASH_SIC_TABLE_SIZE)
#elif defined(TFM_BL1_MAIN_ENABLE_MLDSA) && !defined(BL2)
#define S_IMAGE_LOAD_ADDRESS            (MLDSA_DATA_START - \
                                         FLASH_S_PARTITION_SIZE)
#else
#define S_IMAGE_LOAD_ADDRESS            (VM1_BASE_S + VM1_SIZE - \
                                         PERSISTENT_DATA_SIZE - \
                                         RSE_OTP_EMULATION_SRAM_SIZE - \
                                         FLASH_S_PARTITION_SIZE)
#endif /* RSE_XIP */
#ifndef RSE_XIP
#define NS_IMAGE_LOAD_ADDRESS           (S_IMAGE_LOAD_ADDRESS - \
                                         FLASH_NS_PARTITION_SIZE)
#endif /* !RSE_XIP */

#endif /* __FLASH_LAYOUT_COMMON_H__ */
