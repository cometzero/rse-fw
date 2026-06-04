/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

/**
 * \file host_atu_base_address.h
 * \brief This file defines the host memory ATU addresses.
 */

#ifndef __HOST_ATU_BASE_ADDRESS_H__
#define __HOST_ATU_BASE_ADDRESS_H__

#include "flash_layout.h"
#include "image_size_defs.h"
#include "platform_base_address.h"
#include "tfm_utils.h"

/*
 * ATU controller enforces a minimum size and all regions are restricted to
 * align with it
 */
#define RSE_ATU_PAGE_SIZE       0x2000U /* 8KB */

/*
 * In flash the image is layered out like so:
 *
 * ┌────────┬──────┬─────────┐
 * │ HEADER │ CODE │ TRAILER │
 * ├────────┴──────┴─────────┤
 * │ Flash Image             │
 * └─────────────────────────┘
 *
 * However, when the image is loaded the CODE region needs to be at the start
 * of the memory for the host firmware to load.
 *
 * ┌──────┐
 * │ CODE │
 * ├──────┴─────────┐
 * │ ITCM           │
 * └────────────────┘
 *
 * MCUBoot requires a contiguous copy. To allow this while moving the header to
 * a different memory region, the ATU can be used to remap contiguous logical
 * addresses to different locations.
 *
 * The ATU has a fixed size page which limits where boundaries can be. In order
 * to have the ATU boundary match the header code boundary of the image, the
 * image is aligned in logical memory so the boundaries match.
 *
 *                  ┌───────────┐         ┌─────────────────────────┐
 * Physical Memory  │ Somewhere │         │ ITCM                    │
 *                  └──┬────────┤         ├──────┬─────────┬────────┘
 *                     │ HEADER │         │ CODE │ TRAILER │
 *                     └───▲────┘         └──────┴─▲───────┘
 *                         │                       │
 *                         │                       │
 *                  ┌──────┴─────┬─────────────────┴───────┐
 *  Logical Memory  │ ATU HEADER │ ATU CODE                │
 *                  └───┬────────┼──────┬─────────┬────────┘
 *                      │ HEADER │ CODE │ TRAILER │
 *                      └────────┴──────┴─────────┘
 *
 * If there is space at the end of the ITCM then the header can be placed there
 * effectively wrapping the start of the copy to end.
 *
 *                     ┌──────┬─────────┬────────┐
 *  Bootable Image     │ CODE │ TRAILER │ HEADER │
 *                     ├──────┴─────────┴────────┤
 *                     │ ATU CODE + TRAILER      │
 *  ATU window in host └──────────▲─┬────────────┤
 *  memory space                  │ │ ATU HEADER │
 *                                │ └──────▲─────┘
 *                            ┌───┼────────┘
 *                            │   └────────────┐
 *  ATU window in      ┌──────┴─────┬──────────┴──────────────┐
 *  local memory space │ ATU HEADER │ ATU CODE + TRAILER      │
 *                     ├───┬────────┼──────┬─────────┬────────┘
 *  MCUBoot Image      │   │ HEADER │ CODE │ TRAILER │
 *                     │   ├────────┼──────┴─────────┘
 *                     │   │        │
 *                     │   │        └─────► HOST_<IMG>_IMG_CODE_BASE_S
 *                     │   │
 *                     │   └──────────────► HOST_<IMG>_IMG_HDR_BASE_S
 *                     │
 *                     └──────────────────► HOST_<IMG>_HDR_ATU_WINDOW_BASE_S
 *
 * Alternatively the header and/or trailer could be mapped to a different
 * memory such as the DTCM allowing the total image to be larger than the
 * original memory as long as the code fits. Remapping the trailer as well will
 * require an additional ATU region.
 *
 * Note: Regions not to scale
 */

/*
 * The ATU has a minimum page size of 8K and the page must be aligned to the
 * same sized block. The BL2_HEADER_SIZE is typically smaller than that at 1K.
 * The end of the header needs to align to the end of the ATU so the code can
 * be at the start of the next ATU region. So create an ATU window of 8K and
 * place the header at 7K offset.
 */
#define RSE_IMG_HDR_ATU_WINDOW_SIZE ALIGN_UP(BL2_HEADER_SIZE, RSE_ATU_PAGE_SIZE)

/*
 * RSE ATU Regions for image loading
 * Note: these need to consistent with values used when signing the images.
 * Note: MCUBoot requires that the logical addresses do not overlap.
 */

/* AP BL2 */

/* AP BL2 ATU HEADER logical address start */
#define HOST_AP_BL2_HDR_ATU_WINDOW_BASE_S HOST_ACCESS_BASE_S
/* AP BL2 Image address start, offset so end of HEADER at end of ATU HEADER */
#define HOST_AP_BL2_IMG_HDR_BASE_S        (HOST_AP_BL2_HDR_ATU_WINDOW_BASE_S + \
                                           RSE_IMG_HDR_ATU_WINDOW_SIZE -       \
                                           BL2_HEADER_SIZE)
/* AP BL2 Code region logical address start */
#define HOST_AP_BL2_IMG_CODE_BASE_S       (HOST_AP_BL2_HDR_ATU_WINDOW_BASE_S + \
                                           RSE_IMG_HDR_ATU_WINDOW_SIZE)
/* AP BL2 Shared SRAM physical address start */
#define HOST_AP_BL2_PHYS_BASE             (HOST_AP_SHARED_SRAM_PHYS_BASE +     \
                                           0x82000UL)
/* AP BL2 ATU CODE size */
#define HOST_AP_BL2_ATU_SIZE              ALIGN_UP(SIZE_DEF_AP_BL2_IMAGE,      \
                                                   RSE_ATU_PAGE_SIZE)
/* AP BL2 HEADER physical address start (mapped to end of AP ITCM) */
#define HOST_AP_BL2_HDR_PHYS_BASE         (HOST_AP_BL2_PHYS_BASE +             \
                                           HOST_AP_BL2_ATU_SIZE -              \
                                           RSE_IMG_HDR_ATU_WINDOW_SIZE)

/* SI CL0 */

/* SI CL0 ATU HEADER logical address start */
#define HOST_SI_CL0_HDR_ATU_WINDOW_BASE_S (HOST_AP_BL2_IMG_CODE_BASE_S +       \
                                           HOST_AP_BL2_ATU_SIZE)
/* SI CL0 Image address start, offset so end of HEADER at end of ATU HEADER */
#define HOST_SI_CL0_IMG_HDR_BASE_S        (HOST_SI_CL0_HDR_ATU_WINDOW_BASE_S + \
                                           RSE_IMG_HDR_ATU_WINDOW_SIZE -       \
                                           BL2_HEADER_SIZE)
/* SI CL0 Code region logical address start */
#define HOST_SI_CL0_IMG_CODE_BASE_S       (HOST_SI_CL0_HDR_ATU_WINDOW_BASE_S + \
                                           RSE_IMG_HDR_ATU_WINDOW_SIZE)
/* SI CL0 Shared SRAM physical address start */
#define HOST_SI_CL0_PHYS_BASE             HOST_SI_CL0_SRAM_PHYS_BASE
/* SI CL0 ATU CODE size */
#define HOST_SI_CL0_ATU_SIZE              ALIGN_UP(SIZE_DEF_SI_CL0_IMAGE,      \
                                                   RSE_ATU_PAGE_SIZE)
/* SI CL0 HEADER physical address start (mapped to end of SI CL0 ITCM) */
#define HOST_SI_CL0_HDR_PHYS_BASE         (HOST_SI_CL0_PHYS_BASE +             \
                                           HOST_SI_CL0_ATU_SIZE -              \
                                           RSE_IMG_HDR_ATU_WINDOW_SIZE)

/* SI CL1 */

/* SI CL1 ATU HEADER logical address start */
#define HOST_SI_CL1_HDR_ATU_WINDOW_BASE_S (HOST_SI_CL0_IMG_CODE_BASE_S +       \
                                           HOST_SI_CL0_ATU_SIZE)
/* SI CL1 Image address start, offset so end of HEADER at end of ATU HEADER */
#define HOST_SI_CL1_IMG_HDR_BASE_S        (HOST_SI_CL1_HDR_ATU_WINDOW_BASE_S + \
                                           RSE_IMG_HDR_ATU_WINDOW_SIZE -       \
                                           BL2_HEADER_SIZE)
/* SI CL1 Code region and SCP ATU CODE logical address start */
#define HOST_SI_CL1_IMG_CODE_BASE_S       (HOST_SI_CL1_HDR_ATU_WINDOW_BASE_S + \
                                           RSE_IMG_HDR_ATU_WINDOW_SIZE)
/* SI CL1 Shared SRAM physical address start */
#define HOST_SI_CL1_PHYS_BASE             HOST_SI_CL1_SRAM_PHYS_BASE
/* SI CL1 ATU CODE size (aligned size of Zephyr image) */
#define HOST_SI_CL1_ATU_SIZE              ALIGN_UP(SIZE_DEF_SI_CL1_IMAGE,      \
                                                   RSE_ATU_PAGE_SIZE)
/* SI CL1 HEADER physical address start (mapped to end of SI CL1 ITCM) */
#define HOST_SI_CL1_HDR_PHYS_BASE         (HOST_SI_CL1_PHYS_BASE +             \
                                           HOST_SI_CL1_ATU_SIZE -              \
                                           RSE_IMG_HDR_ATU_WINDOW_SIZE)
/* Last RSE logical address used for loading images */
#define RSE_IMAGE_LOADING_END             (HOST_SI_CL1_IMG_CODE_BASE_S +       \
                                           HOST_SI_CL1_ATU_SIZE)

/* SI CL0 Cluster Utility Bus physical address start */
#define HOST_SI_CL0_CUB_BASE              HOST_SI_CL0_CL_UTIL_BASE
/* SI CL0 Cluster Utility Bus ATU size */
#define HOST_SI_CL0_CUB_SIZE              ALIGN_UP(0x120000U,                  \
                                                   RSE_ATU_PAGE_SIZE)

/*
 * ATU region mapping to access AP secure flash.
 *
 * HOST_AP_FLASH_PHY_BASE maps from the start of flash (offset 0) and
 * HOST_AP_FLASH_MAPPED_SIZE covers up to the end of the secondary FIP
 * partition: ALIGN_UP(0x7000 + 2 * FIP_SIZE, PAGE_SIZE) = 0x488000.
 * This means the ATU window covers [0x0, 0x488000), which includes
 * both FWU metadata (at 0x5000) and the full FIP primary+secondary
 * range (0x7000 to 0x487000).
 */
#define HOST_AP_FLASH_BASE         RSE_IMAGE_LOADING_END
#define HOST_AP_FLASH_SIZE         ALIGN_UP(AP_BOOT_FLASH_SIZE, RSE_ATU_PAGE_SIZE)
#define HOST_AP_FLASH_MAPPED_SIZE  ALIGN_UP(AP_FLASH_FIP_OFFSET +             \
                                            (2 * FLASH_AP_FIP_PARTITION_SIZE), \
                                            RSE_ATU_PAGE_SIZE)
#define HOST_AP_FLASH_PHY_BASE     (HOST_AP_MEM_EXP_PHYS_BASE +               \
                                    HOST_AP_MEM_EXP_FLASH_OFFSET)


/* ATU region mapping to access MHUs from RSE in SI memory */
#define HOST_RSE_SI_MHU_ATU_BASE_S     (HOST_AP_FLASH_BASE + HOST_AP_FLASH_MAPPED_SIZE)
#define HOST_RSE_SI_MHU_ATU_PHYS_BASE  0x400003c000000ULL
#define HOST_RSE_SI_MHU_ATU_SIZE       ALIGN_UP(0x1000000, RSE_ATU_PAGE_SIZE)

/* ATU region mapping to access shared memory SRAM bank group 0 in SI */
#define HOST_RSE_SI_SSRAM_ATU_BASE_S     (HOST_RSE_SI_MHU_ATU_BASE_S +         \
                                          HOST_RSE_SI_MHU_ATU_SIZE)
#define HOST_RSE_SI_SSRAM_ATU_PHYS_BASE  0x4000040000000ULL
#define HOST_RSE_SI_SSRAM_ATU_SIZE       ALIGN_UP(0x40000, RSE_ATU_PAGE_SIZE)

/* SI ATU physical address and size (dynamically mapped in BL2) */
#define HOST_SI_ATU_PHYS_BASE      0x4000031000000ULL
#define HOST_SI_ATU_GPV_SIZE       ALIGN_UP(0x10000, RSE_ATU_PAGE_SIZE)

/* ATU region mapping to access AP's ATU from RSE */
#define HOST_AP_ATU_BASE_S         (HOST_RSE_SI_SSRAM_ATU_BASE_S +             \
                                    HOST_RSE_SI_SSRAM_ATU_SIZE)
#define HOST_AP_ATU_PHYS_BASE      0x20000D0080000ULL
#define HOST_AP_ATU_GPV_SIZE       ALIGN_UP(0x10000, RSE_ATU_PAGE_SIZE)

/*
 * ATU region for AP<->RSE MHU outband message buffer
 * HOST_AP_RSE_MAILBOX_BASE_S: Logical address at which the RSE should access
 *                             the AP<->RSE outband msg buffer.
 *
 * HOST_AP_RSE_MAILBOX_PHYS_BASE: Physical address of outband msg buffer
 *                                located in the AP Shared RAM region.
 *
 * HOST_AP_RSE_MAILBOX_ATU_SIZE: Size of outband msg buffer.
 */
#define HOST_AP_RSE_MAILBOX_BASE_S     (HOST_AP_ATU_BASE_S + HOST_AP_ATU_GPV_SIZE)
#define HOST_AP_RSE_MAILBOX_PHYS_BASE  UINT64_C(0xFFFFC000)
#define HOST_AP_RSE_MAILBOX_ATU_SIZE   ALIGN_UP(0x4000, RSE_ATU_PAGE_SIZE)

/* SI PIK base address */
#define HOST_SI_PIK_PHYS_BASE         0x400002A600000ULL
/* SI PIK ATU size */
#define HOST_SI_PIK_SIZE              ALIGN_UP(0x10000U, RSE_ATU_PAGE_SIZE)

/* SI CL1 Cluster Utility Bus physical address start */
#define HOST_SI_CL1_CUB_BASE              HOST_SI_CL1_CL_UTIL_BASE
/* SI CL1 Cluster Utility Bus ATU size */
#define HOST_SI_CL1_CUB_SIZE              ALIGN_UP(0x120000U,         \
                                                   RSE_ATU_PAGE_SIZE)

/* SI CL SCR Base Address */
#define HOST_SI_SCR_PHYS_BASE         0x400002A6B0000ULL
/* SI CL SCR ATU size */
#define HOST_SI_SCR_SIZE              ALIGN_UP(0x10000U,         \
                                               RSE_ATU_PAGE_SIZE)

/* SMD Expansion to SMD ATU physical address and size */
#define HOST_SMDEXP2SMD_ATU_PHYS_BASE  0x20000D0070000ULL
#define HOST_SMDEXP2SMD_ATU_GPV_SIZE   ALIGN_UP(0x10000U, RSE_ATU_PAGE_SIZE)

/* Systop PIK base address */
#define HOST_SYSTOP_PIK_PHYS_BASE         0x20000D0200000ULL
/* Systop PIK ATU size */
#define HOST_SYSTOP_PIK_SIZE              ALIGN_UP(0x10000U, RSE_ATU_PAGE_SIZE)

/* SMD NCI base address */
#define HOST_SMD_NCI_PHYS_BASE            UINT64_C(0x20000d3020000)
/* SMD NCI size */
#define HOST_SMD_NCI_SIZE                 ALIGN_UP(0x40000, RSE_ATU_PAGE_SIZE)

/* SYSCTRL NCI base address */
#define HOST_SYSCTRL_NCI_PHYS_BASE        UINT64_C(0x11000000)
/* SYSCTRL NCI size */
#define HOST_SYSCTRL_NCI_SIZE             ALIGN_UP(0x40000, RSE_ATU_PAGE_SIZE)

/* Peripheral Block NCI base address */
#define HOST_PERIPHERAL_BLOCK_NCI_PHYS_BASE  UINT64_C(0x12000000)
/* Peripheral Block NCI size */
#define HOST_PERIPHERAL_BLOCK_NCI_SIZE  ALIGN_UP(0x400000, RSE_ATU_PAGE_SIZE)

/* DSU Cluster0 NCI base address */
#define HOST_DSU_CLUSTER0_NCI_PHYS_BASE  UINT64_C(0x140E20000)
/* DSU Cluster0 NCI size */
#define HOST_DSU_CLUSTER0_NCI_SIZE       ALIGN_UP(0x400000, RSE_ATU_PAGE_SIZE)

/* DSU Cluster1 NCI base address */
#define HOST_DSU_CLUSTER1_NCI_PHYS_BASE  UINT64_C(0x144E20000)
/* DSU Cluster1 NCI size */
#define HOST_DSU_CLUSTER1_NCI_SIZE       ALIGN_UP(0x400000, RSE_ATU_PAGE_SIZE)

/* DSU Cluster2 NCI base address */
#define HOST_DSU_CLUSTER2_NCI_PHYS_BASE  UINT64_C(0x148E20000)
/* DSU Cluster2 NCI size */
#define HOST_DSU_CLUSTER2_NCI_SIZE       ALIGN_UP(0x400000, RSE_ATU_PAGE_SIZE)

/* DSU Cluster3 NCI base address */
#define HOST_DSU_CLUSTER3_NCI_PHYS_BASE  UINT64_C(0x14CE20000)
/* DSU Cluster3 NCI size */
#define HOST_DSU_CLUSTER3_NCI_SIZE       ALIGN_UP(0x400000, RSE_ATU_PAGE_SIZE)

/* ATU region mapping to access Protected Storage */
#define HOST_FLASH0_PS_BASE        (0x8000060000000ULL + RSE_FLASH_IMG_SIZE)
#define HOST_FLASH0_PS_SIZE        RSE_FLASH_PS_SIZE

/* ATU region mapping to access Internal Storage */
#define HOST_ACCESS_ITS_BASE_S      (HOST_ACCESS_PS_BASE_S + \
                                     HOST_FLASH0_PS_SIZE)
#define HOST_ACCESS_ITS_BASE_OFFSET (HOST_ACCESS_PS_BASE_OFFSET + \
                                     HOST_FLASH0_PS_SIZE)
#define HOST_FLASH0_ITS_BASE        (HOST_FLASH0_PS_BASE + HOST_FLASH0_PS_SIZE)
#define HOST_FLASH0_ITS_SIZE        RSE_FLASH_ITS_SIZE

#endif  /* __HOST_ATU_BASE_ADDRESS_H__ */
