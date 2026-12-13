/*
* Copyright (c) 2026, Arm Limited. All rights reserved.
*
* SPDX-License-Identifier: BSD-3-Clause
*
*/

#include "ni_710ae_lib.h"

#include "bootutil/bootutil_log.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include "tfm_utils.h"

#define NI710AE_PERIPHERAL_ID0_OFFSET  0xFE0U
#define NI710AE_PART_NUM_MASK          0xFFU
#define NI710AE_PART_NUMBER            0x3DU

/* Hardware is configured with 8 APU regions by default. */
#define NI710AE_APU_SUPPORTED_REGIONS 8U

#define NCI_ENTITY_CFG(id_valid_, id0_, id1_, id2_, id3_, \
                       perm0_, perm1_, perm2_, perm3_)   \
    .id_valid = (id_valid_),                              \
    .entity_ids = { (id0_), (id1_), (id2_), (id3_) },     \
    .entity_permissions = {                               \
        (perm0_), (perm1_), (perm2_), (perm3_)            \
    }

/* Apollo QVP NI-710AE APU requester IDs. */
#define NI710AE_APU_ID_AP        0U
#define NI710AE_APU_ID_RSE      62U
#define NI710AE_APU_ID_SI_MIN   32U
#define NI710AE_APU_ID_SI_MID   34U
#define NI710AE_APU_ID_SMB_EXP  16U

/*
 * Maximum discovery tree usage observed per NI-710AE instance:
 *
 * SMD NCI        : 41 nodes
 * SYSCTRL NCI    : 29 nodes
 * Peripheral NCI : 16 nodes
 * DSU NCI        : 20 nodes
 *
 * The discovery pool is reused for each discovery run.
 */
#define STATIC_MEMORY_SIZE_FOR_NCI_DISCOVERY 64U
static struct ni710ae_discovery_tree_t
    discovery_mem_pool[STATIC_MEMORY_SIZE_FOR_NCI_DISCOVERY];

enum smd_amni_ids {
    SMD_AMNI_AP_EXP = 0,
    SMD_AMNI_SI_RSEMM,
    SMD_AMNI_SI_RSEMHU,
    SMD_AMNI_SI_PCMHU,
    SMD_AMNI_SMB_EXP,
    SMD_AMNI_SMB_SRAM,
    SMD_AMNI_SMD_AHB2AXI,
};

static const struct ni_710ae_apu_subregion_configs smd_ap_expansion[] = {
    {
        .base_addr = 0x0000000000000000ULL,
        .end_addr = 0x000000001B5FFFFFULL,
        .br = NCI_BACKGROUND,
        .region = 0U,
        NCI_ENTITY_CFG(
            NCI_ID_0_VALID | NCI_ID_1_VALID | NCI_ID_2_VALID | NCI_ID_3_VALID,
            NI710AE_APU_ID_AP,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NI710AE_APU_ID_SI_MID,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW),
    },
    {
        .base_addr = 0x000000001B6C0000ULL,
        .end_addr = 0x00000000FFFFFFFFULL,
        .br = NCI_BACKGROUND,
        .region = 1U,
        NCI_ENTITY_CFG(
            NCI_ID_0_VALID | NCI_ID_1_VALID | NCI_ID_2_VALID | NCI_ID_3_VALID,
            NI710AE_APU_ID_AP,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NI710AE_APU_ID_SI_MID,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW),
    },
    {
        .base_addr = 0x00000140000000ULL,
        .end_addr = 0x00000FFFFFFFFFULL,
        .br = NCI_BACKGROUND,
        .region = 2U,
        NCI_ENTITY_CFG(
            NCI_ID_0_VALID | NCI_ID_1_VALID | NCI_ID_2_VALID | NCI_ID_3_VALID,
            NI710AE_APU_ID_AP,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NI710AE_APU_ID_SI_MID,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW),
    },
};

static const struct ni_710ae_apu_subregion_configs smd_expansion[] = {
    {
        .base_addr = 0x020000D8000000ULL,
        .end_addr = 0x020000DFFFFFFFULL,
        .br = NCI_BACKGROUND,
        .region = 0U,
        NCI_ENTITY_CFG(
            NCI_ID_1_VALID | NCI_ID_2_VALID,
            NCI_ID_UNASSIGNED,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NCI_ID_UNASSIGNED,
            NCI_ID_PERMISSION_UNASSIGNED,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_ID_PERMISSION_UNASSIGNED),
    },
};

static const struct ni_710ae_apu_subregion_configs smd_sram[] = {
    {
        .base_addr = 0x02000060000000ULL,
        .end_addr = 0x020000600FFFFFULL,
        .br = NCI_BACKGROUND,
        .region = 0U,
        NCI_ENTITY_CFG(
            NCI_ID_1_VALID | NCI_ID_2_VALID | NCI_ID_3_VALID,
            NI710AE_APU_ID_AP,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NI710AE_APU_ID_SMB_EXP,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW),
    },
};

static const struct ni_710ae_component_apu_config ni_710ae_smd_apu_cfg[] = {
    {
        .component_id = SMD_AMNI_AP_EXP,
        .component_type = NI710AE_NODE_TYPE_AMNI,
        .regions = smd_ap_expansion,
        .apu_subregion_count = ARRAY_SIZE(smd_ap_expansion),
    },
    {
        .component_id = SMD_AMNI_SMB_EXP,
        .component_type = NI710AE_NODE_TYPE_AMNI,
        .regions = smd_expansion,
        .apu_subregion_count = ARRAY_SIZE(smd_expansion),
    },
    {
        .component_id = SMD_AMNI_SMB_SRAM,
        .component_type = NI710AE_NODE_TYPE_AMNI,
        .regions = smd_sram,
        .apu_subregion_count = ARRAY_SIZE(smd_sram),
    },
};

enum sysctrl_amni_ids {
    DMC_000 = 0,
    DMC_001,
    DMC_002,
    DMC_003,
    DMC_004,
    DMC_005,
    DMC_006,
    DMC_007,
    GIC_PROG_AXI_IF,
    STM_MST_AXI_IF,
};

static const struct ni_710ae_apu_subregion_configs sysctrl_nci_amni_gic[] = {
    /* GIC programming interface */
    {
        .base_addr = 0x0020000000ULL,
        .end_addr = 0x0027FFFFFFULL,
        .br = NCI_BACKGROUND,
        .region = 0U,
        NCI_ENTITY_CFG(
            NCI_ID_0_VALID | NCI_ID_1_VALID | NCI_ID_2_VALID | NCI_ID_3_VALID,
            NI710AE_APU_ID_SMB_EXP,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NI710AE_APU_ID_AP,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_ALL_PERM),
    },
};

static const struct ni_710ae_component_apu_config
    ni_710ae_sysctrl_apu_config[] = {
         {
            .component_id = GIC_PROG_AXI_IF,
            .component_type = NI710AE_NODE_TYPE_AMNI,
            .regions = sysctrl_nci_amni_gic,
            .apu_subregion_count = ARRAY_SIZE(sysctrl_nci_amni_gic),
        },
};

enum peripheral_asni_ids {
    FMU_UNUSED = 0,
    PERIPHERAL_AXI_IF,
};

static const struct ni_710ae_apu_subregion_configs
peripheral_nci_asni[] = {
    /*
     * The region names below describe the peripheral function of each window.
     * The AP is intentionally granted full access to all peripheral regions,
     * while access permissions for other requesters are controlled through the
     * corresponding NCI_ENTITY_CFG() entries.
     */
    /* Shared SRAM */
    {
        .base_addr = 0x0000000000ULL,
        .end_addr = 0x0007FFFFFFULL,
        .br = NCI_BACKGROUND,
        .region = 0U,
        NCI_ENTITY_CFG(
            NCI_ID_0_VALID | NCI_ID_1_VALID | NCI_ID_2_VALID | NCI_ID_3_VALID,
            NI710AE_APU_ID_SI_MID,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NI710AE_APU_ID_AP,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_ALL_PERM),
    },
    /* REFCLK and Secure/Non-secure GTimer block */
    {
        .base_addr = 0x001A800000ULL,
        .end_addr = 0x001A86FFFFULL,
        .br = NCI_BACKGROUND,
        .region = 1U,
        NCI_ENTITY_CFG(
            NCI_ID_0_VALID | NCI_ID_1_VALID | NCI_ID_2_VALID | NCI_ID_3_VALID,
            NI710AE_APU_ID_SMB_EXP,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NI710AE_APU_ID_AP,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_ALL_PERM),
    },
    /* Secure G timer */
    {
        .base_addr = 0x001A820000ULL,
        .end_addr = 0x001A82FFFFULL,
        .br = NCI_FOREGROUND,
        .region = 2U,
        NCI_ENTITY_CFG(
            NCI_ID_0_VALID | NCI_ID_1_VALID | NCI_ID_2_VALID | NCI_ID_3_VALID,
            NI710AE_APU_ID_SMB_EXP,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NI710AE_APU_ID_AP,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_ALL_PERM),
    },
    /* Secure/Non-secure UART and WatchDog block */
    {
        .base_addr = 0x001A400000ULL,
        .end_addr = 0x001A49FFFFULL,
        .br = NCI_BACKGROUND,
        .region = 3U,
        NCI_ENTITY_CFG(
            NCI_ID_0_VALID | NCI_ID_1_VALID | NCI_ID_2_VALID | NCI_ID_3_VALID,
            NI710AE_APU_ID_SMB_EXP,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NI710AE_APU_ID_AP,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_ALL_PERM),
    },
    /* Secure watchdog */
    {
        .base_addr = 0x001A460000ULL,
        .end_addr = 0x001A49FFFFULL,
        .br = NCI_FOREGROUND,
        .region = 4U,
        NCI_ENTITY_CFG(
            NCI_ID_0_VALID | NCI_ID_1_VALID | NCI_ID_2_VALID | NCI_ID_3_VALID,
            NI710AE_APU_ID_SMB_EXP,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NI710AE_APU_ID_AP,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_ALL_PERM),
    },
    /* Secure UART */
    {
        .base_addr = 0x001A410000ULL,
        .end_addr = 0x001A41FFFFULL,
        .br = NCI_FOREGROUND,
        .region = 5U,
        NCI_ENTITY_CFG(
            NCI_ID_0_VALID | NCI_ID_1_VALID | NCI_ID_2_VALID | NCI_ID_3_VALID,
            NI710AE_APU_ID_SMB_EXP,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NI710AE_APU_ID_AP,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_ALL_PERM),
    },
    /* System ID */
    {
        .base_addr = 0x001A4A0000ULL,
        .end_addr = 0x001A4AFFFFULL,
        .br = NCI_BACKGROUND,
        .region = 6U,
        NCI_ENTITY_CFG(
            NCI_ID_0_VALID | NCI_ID_1_VALID | NCI_ID_2_VALID | NCI_ID_3_VALID,
            NI710AE_APU_ID_SMB_EXP,
            NI710AE_APU_ID_RSE,
            NI710AE_APU_ID_SI_MIN,
            NI710AE_APU_ID_AP,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_SEC_RW,
            NCI_ALL_PERM),
    },
};

static const struct ni_710ae_component_apu_config
ni_710ae_peripheral_apu_cfg[] = {
    {
        .component_id = PERIPHERAL_AXI_IF,
        .component_type = NI710AE_NODE_TYPE_ASNI,
        .regions = peripheral_nci_asni,
        .apu_subregion_count = ARRAY_SIZE(peripheral_nci_asni),
    },
};

static void init_discovery_root(struct ni710ae_discovery_tree_t *root)
{
    memset(root, 0, sizeof(*root));

    root->type = NI710AE_NODE_TYPE_GCN;
    root->node_class = NI710AE_NODE_CLASS_DOMAIN;
}

static void reset_discovery_state(void)
{
    memset(discovery_mem_pool, 0, sizeof(discovery_mem_pool));
}

static ni710ae_status_t discover_nci(
    uintptr_t periphbase_addr,
    size_t periph_size,
    struct ni710ae_discovery_tree_t *discovery_tree)
{
    uint32_t part_number;
    uint16_t memory_index = 0U;

    if (periph_size < (NI710AE_PERIPHERAL_ID0_OFFSET + sizeof(uint32_t))) {
        return NI710AE_ERR_INVALID_ARG;
    }

    /* Read Peripheral ID0 register and validate NI-710AE part number */
    part_number = *((volatile uint32_t *)((uintptr_t)periphbase_addr +
                              NI710AE_PERIPHERAL_ID0_OFFSET));

    if ((uint8_t)(part_number & NI710AE_PART_NUM_MASK) != NI710AE_PART_NUMBER) {
        return NI710AE_ERR_INVALID_ARG;
    }

    reset_discovery_state();
    init_discovery_root(discovery_tree);

    return ni710ae_discovery_walk(
        discovery_tree,
        periphbase_addr,
        periph_size,
        discovery_mem_pool,
        &memory_index,
        ARRAY_SIZE(discovery_mem_pool),
        0U);
}

static bool ni710ae_apu_is_valid_entity_id(uint8_t entity_id)
{
    switch (entity_id) {
    case NI710AE_APU_ID_AP:
    case NI710AE_APU_ID_RSE:
    case NI710AE_APU_ID_SI_MIN:
    case NI710AE_APU_ID_SI_MID:
    case NI710AE_APU_ID_SMB_EXP:
        return true;
    default:
        return false;
    }
}

static ni710ae_status_t ni710ae_apollo_qvp_validate_apu_config(
    const struct ni_710ae_component_apu_config *cfg,
    uint16_t cfg_count)
{
    uint16_t cfg_idx;
    uint16_t r_idx;
    uint32_t id_idx;
    uint8_t id_valid;
    const struct ni_710ae_apu_subregion_configs *regions;

    for (cfg_idx = 0U; cfg_idx < cfg_count; cfg_idx++) {
        regions = cfg[cfg_idx].regions;

        if (regions == NULL) {
            return NI710AE_ERR_INVALID_ARG;
        }

        for (r_idx = 0U;
             r_idx < cfg[cfg_idx].apu_subregion_count;
             r_idx++) {
            id_valid = regions[r_idx].id_valid;

            for (id_idx = 0U;
                 id_idx < NCI_MAX_NUMBER_OF_IDS;
                 id_idx++) {
                if ((id_valid & (1U << id_idx)) == 0U) {
                    continue;
                }

                if (!ni710ae_apu_is_valid_entity_id(
                        regions[r_idx].entity_ids[id_idx])) {
                    return NI710AE_ERR_INVALID_ARG;
                }
            }
        }
    }

    return NI710AE_STATUS_SUCCESS;
}

static ni710ae_status_t nci_discover_and_program_apu(
    uintptr_t nci_addr,
    size_t periph_size,
    const struct ni_710ae_component_apu_config *cfg,
    size_t cfg_count)
{
    struct ni710ae_discovery_tree_t discovery_tree;
    ni710ae_status_t status;

    status = ni710ae_apollo_qvp_validate_apu_config(cfg, cfg_count);
    if (status != NI710AE_STATUS_SUCCESS) {
        return status;
    }

    status = discover_nci(nci_addr, periph_size, &discovery_tree);
    if (status != NI710AE_STATUS_SUCCESS) {
        return status;
    }

    return program_ni_710ae_apu(
        cfg,
        cfg_count,
        nci_addr,
        NI710AE_APU_SUPPORTED_REGIONS,
        &discovery_tree);
}

ni710ae_status_t program_sysctrl_nci(uintptr_t nci_addr, size_t periph_size)
{
    ni710ae_status_t status;

    status = nci_discover_and_program_apu(
        nci_addr,
        periph_size,
        ni_710ae_sysctrl_apu_config,
        ARRAY_SIZE(ni_710ae_sysctrl_apu_config));

    if (status == NI710AE_STATUS_SUCCESS) {
        BOOT_LOG_INF("BL2: NCI Sysctrl APU programming successful");
    }

    return status;
}

ni710ae_status_t program_peripheral_nci(uintptr_t nci_addr, size_t periph_size)
{
    ni710ae_status_t status;

    status = nci_discover_and_program_apu(
        nci_addr,
        periph_size,
        ni_710ae_peripheral_apu_cfg,
        ARRAY_SIZE(ni_710ae_peripheral_apu_cfg));

    if (status == NI710AE_STATUS_SUCCESS) {
        BOOT_LOG_INF("BL2: NCI Peripheral APU programming successful");
    }

    return status;
}

ni710ae_status_t program_smd_nci(uintptr_t nci_addr, size_t periph_size)
{
    ni710ae_status_t status;

    status = nci_discover_and_program_apu(
        nci_addr,
        periph_size,
        ni_710ae_smd_apu_cfg,
        ARRAY_SIZE(ni_710ae_smd_apu_cfg));

    if (status == NI710AE_STATUS_SUCCESS) {
        BOOT_LOG_INF("BL2: NCI SMD APU programming successful");
    }

    return status;
}

ni710ae_status_t program_dsu_nci(uintptr_t nci_addr, size_t periph_size)
{
    struct ni710ae_discovery_tree_t discovery_tree;

    return discover_nci(nci_addr, periph_size, &discovery_tree);
}
