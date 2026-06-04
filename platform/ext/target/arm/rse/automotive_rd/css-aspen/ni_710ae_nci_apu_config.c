/*
* Copyright (c) 2026, Arm Limited. All rights reserved.
*
* SPDX-License-Identifier: BSD-3-Clause
*
*/

#include "ni_710ae_lib.h"

#include "bootutil/bootutil_log.h"
#include <stdint.h>
#include <string.h>

#define STATIC_MEMORY_SIZE_FOR_NCI_DISCOVERY 180U
#define FWK_ARRAY_SIZE(A) (sizeof(A) / sizeof((A)[0]))

#define NI710AE_PERIPHERAL_ID0_OFFSET  0xFE0U
#define NI710AE_PART_NUM_MASK          0xFFU
#define NI710AE_PART_NUMBER            0x3DU

#define NI710AE_APU_ID_AP        0U
#define NI710AE_APU_ID_RSE      62U
#define NI710AE_APU_ID_SI       32U
#define NI710AE_APU_ID_SMB_EXP  16U

/* Hardware is configured with 8 APU regions by default. */
#define NI710AE_APU_SUPPORTED_REGIONS 8U

#define NCI_ENTITY_CFG(id_valid_, id0_, id1_, id2_, id3_, \
                       perm0_, perm1_, perm2_, perm3_)   \
    .id_valid = (id_valid_),                              \
    .entity_ids = { (id0_), (id1_), (id2_), (id3_) },     \
    .entity_permissions = {                               \
        (perm0_), (perm1_), (perm2_), (perm3_)            \
    }

static struct ni710ae_discovery_tree_t
    discovery_mem_pool[STATIC_MEMORY_SIZE_FOR_NCI_DISCOVERY];

static uint16_t memory_index;

static void init_discovery_root(struct ni710ae_discovery_tree_t *root)
{
    memset(root, 0, sizeof(*root));

    root->type = NI710AE_NODE_TYPE_GCN;
    root->node_class = NI710AE_NODE_CLASS_DOMAIN;
}

static void reset_discovery_state(void)
{
    memset(discovery_mem_pool, 0, sizeof(discovery_mem_pool));
    memory_index = 0U;
}

static ni710ae_status_t discover_nci(
    uintptr_t periphbase_addr,
    size_t periph_size,
    struct ni710ae_discovery_tree_t *discovery_tree)
{
    uint32_t part_number;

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
        (uint16_t)FWK_ARRAY_SIZE(discovery_mem_pool),
        0U);
}

static ni710ae_status_t __attribute__((unused)) nci_discover_and_program_apu(
    uintptr_t nci_addr,
    size_t periph_size,
    const struct ni_710ae_component_apu_config *cfg,
    uint16_t cfg_count)
{
    struct ni710ae_discovery_tree_t discovery_tree;
    ni710ae_status_t status;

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
    struct ni710ae_discovery_tree_t discovery_tree;

    return discover_nci(nci_addr, periph_size, &discovery_tree);
}

ni710ae_status_t program_peripheral_nci(uintptr_t nci_addr, size_t periph_size)
{
    struct ni710ae_discovery_tree_t discovery_tree;

    return discover_nci(nci_addr, periph_size, &discovery_tree);
}

ni710ae_status_t program_smd_nci(uintptr_t nci_addr, size_t periph_size)
{
    struct ni710ae_discovery_tree_t discovery_tree;

    return discover_nci(nci_addr, periph_size, &discovery_tree);
}

ni710ae_status_t program_dsu_nci(uintptr_t nci_addr, size_t periph_size)
{
    struct ni710ae_discovery_tree_t discovery_tree;

    return discover_nci(nci_addr, periph_size, &discovery_tree);
}
