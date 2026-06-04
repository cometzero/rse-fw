/*
* Copyright (c) 2026, Arm Limited. All rights reserved.
*
* SPDX-License-Identifier: BSD-3-Clause
*
*/

#include "ni_710ae_discovery_drv.h"
#include "ni_710ae_discovery_reg.h"

#include "bootutil/bootutil_log.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define INVALID_PTR ((uintptr_t)UINTPTR_MAX)

#define NI710AE_NODE_TYPE_MASK          0xFFFFU
#define NI710AE_NODE_ID_OFFSET          16U
#define NI710AE_SUBFEATURE_TYPE_MASK    0xFFFFU
#define NI710AE_CHILD_COUNT_MASK        0xFFFFU
#define NI710AE_CHILD_ALIGN_MASK        0xFFFU
#define NI710AE_MAX_DISCOVERY_DEPTH     16U

/* clang-format off */
#define NI710AE_TYPE_IS_DOMAIN(type)                                      \
    (((type) == NI710AE_NODE_TYPE_CFGNI) ||                               \
     ((type) == NI710AE_NODE_TYPE_VD) ||                                  \
     ((type) == NI710AE_NODE_TYPE_PD) ||                                  \
     ((type) == NI710AE_NODE_TYPE_CD) ||                                  \
     ((type) == NI710AE_NODE_TYPE_GCN))

#define NI710AE_TYPE_IS_COMPONENT(type)                                   \
    (((type) == NI710AE_NODE_TYPE_ASNI) ||                                \
     ((type) == NI710AE_NODE_TYPE_AMNI) ||                                \
     ((type) == NI710AE_NODE_TYPE_PMU) ||                                 \
     ((type) == NI710AE_NODE_TYPE_HSNI) ||                                \
     ((type) == NI710AE_NODE_TYPE_HMNI) ||                                \
     ((type) == NI710AE_NODE_TYPE_PMNI) ||                                \
     ((type) == NI710AE_NODE_TYPE_FMU) ||                                 \
     ((type) == NI710AE_NODE_TYPE_CC) ||                                  \
     ((type) == NI710AE_NODE_TYPE_PC))

#define NI710AE_TYPE_IS_SUBFEATURE(type)                                  \
    (((type) == NI710AE_NODE_TYPE_SUBFEATURE_APU) ||                      \
     ((type) == NI710AE_NODE_TYPE_SUBFEATURE_SAM) ||                      \
     ((type) == NI710AE_NODE_TYPE_SUBFEATURE_FCU) ||                      \
     ((type) == NI710AE_NODE_TYPE_SUBFEATURE_IDM) ||                      \
     ((type) == NI710AE_NODE_TYPE_SUBFEATURE_RAS))
/* clang-format on */

static bool ni710ae_range_in_bounds(uintptr_t offset,
                                    size_t access_size,
                                    size_t periph_size)
{
    return (offset < periph_size) &&
           (access_size <= (periph_size - offset));
}

static struct ni710ae_discovery_tree_t *allocate_node(
    struct ni710ae_discovery_tree_t *memory_pool,
    uint16_t *memory_index,
    uint16_t max_node_count)
{
    struct ni710ae_discovery_tree_t *node;

    if ((memory_pool == NULL) || (memory_index == NULL)) {
        return NULL;
    }

    if (*memory_index >= max_node_count) {
        return NULL;
    }

    node = &memory_pool[*memory_index];
    (*memory_index)++;

    memset(node, 0, sizeof(*node));

    return node;
}

static enum ni710ae_err_t decode_domain_child(
    uintptr_t periphbase_addr,
    size_t periph_size,
    uintptr_t parent_offset,
    uint32_t child_index,
    uintptr_t *address,
    uint16_t *type,
    uint16_t *id,
    enum ni710ae_node_class_t *node_class)
{
    ni710ae_domain_cfg_hdr *parent_hdr;
    ni710ae_domain_cfg_hdr *child_hdr;
    uintptr_t child_ptr_offset;
    uint16_t decoded_type;
    uint16_t decoded_id;

    if ((address == NULL) || (type == NULL) || (id == NULL) ||
        (node_class == NULL)) {
        return NI710AE_ERR_INVALID_ARG;
    }

    child_ptr_offset = parent_offset +
        offsetof(ni710ae_domain_cfg_hdr, x_pointers) +
        (child_index * sizeof(uint32_t));

    if (!ni710ae_range_in_bounds(child_ptr_offset,
                                 sizeof(uint32_t),
                                 periph_size)) {
        BOOT_LOG_ERR("[NI710AE] Child pointer out of NCI range");
        return NI710AE_ERR_INVALID_ARG;
    }

    parent_hdr = (ni710ae_domain_cfg_hdr *)(periphbase_addr + parent_offset);
    *address = parent_hdr->x_pointers[child_index];

    /* Ensure child pointer is 4KB aligned as per NI-710AE spec. */
    if ((*address & NI710AE_CHILD_ALIGN_MASK) != 0U) {
        BOOT_LOG_ERR("[NI710AE] Invalid alignment address");
        return NI710AE_ERR;
    }

    if (!ni710ae_range_in_bounds(*address,
                                 sizeof(uint32_t),
                                 periph_size)) {
        BOOT_LOG_ERR("[NI710AE] Child node header out of NCI range");
        return NI710AE_ERR_INVALID_ARG;
    }

    child_hdr = (ni710ae_domain_cfg_hdr *)(periphbase_addr + *address);
    decoded_type = (uint16_t)(child_hdr->node_type & NI710AE_NODE_TYPE_MASK);
    decoded_id = (uint16_t)(child_hdr->node_type >> NI710AE_NODE_ID_OFFSET);

    *type = decoded_type;
    *id = decoded_id;

    if (NI710AE_TYPE_IS_DOMAIN(decoded_type)) {
        *node_class = NI710AE_NODE_CLASS_DOMAIN;
    } else if (NI710AE_TYPE_IS_COMPONENT(decoded_type)) {
        *node_class = NI710AE_NODE_CLASS_COMPONENT;
    } else {
        BOOT_LOG_ERR("[NI710AE] Invalid child node type 0x%x from domain",
                     decoded_type);
        return NI710AE_ERR;
    }

    return NI710AE_SUCCESS;
}

static enum ni710ae_err_t decode_component_child(
    uintptr_t periphbase_addr,
    size_t periph_size,
    uintptr_t parent_offset,
    uint32_t child_index,
    uintptr_t *address,
    uint16_t *type,
    uint16_t *id,
    uint16_t parent_id,
    enum ni710ae_node_class_t *node_class)
{
    ni710ae_component_cfg_hdr *parent_hdr;
    uintptr_t subfeature_offset;
    uint32_t subfeature_type;

    if ((address == NULL) || (type == NULL) || (id == NULL) ||
        (node_class == NULL)) {
        return NI710AE_ERR_INVALID_ARG;
    }

    subfeature_offset = parent_offset +
        offsetof(ni710ae_component_cfg_hdr, sub_feature) +
        (child_index * sizeof(ni710ae_sub_feature_cfg_attr));

    if (!ni710ae_range_in_bounds(subfeature_offset,
                                 sizeof(ni710ae_sub_feature_cfg_attr),
                                 periph_size)) {
        BOOT_LOG_ERR("[NI710AE] Subfeature entry out of NCI range");
        return NI710AE_ERR_INVALID_ARG;
    }

    parent_hdr = (ni710ae_component_cfg_hdr *)(periphbase_addr + parent_offset);

    *address = parent_hdr->sub_feature[child_index].pointer;
    subfeature_type = parent_hdr->sub_feature[child_index].type;

    *type = (uint16_t)(subfeature_type & NI710AE_SUBFEATURE_TYPE_MASK);
    *id = parent_id;

    /* Ensure child pointer is 4KB aligned as per NI-710AE spec. */
    if ((*address & NI710AE_CHILD_ALIGN_MASK) != 0U) {
        BOOT_LOG_ERR("[NI710AE] Invalid alignment address");
        return NI710AE_ERR;
    }

    if (!ni710ae_range_in_bounds(*address,
                                 sizeof(uint32_t),
                                 periph_size)) {
        BOOT_LOG_ERR("[NI710AE] Subfeature offset out of NCI range");
        return NI710AE_ERR_INVALID_ARG;
    }

    if (!NI710AE_TYPE_IS_SUBFEATURE(*type)) {
        BOOT_LOG_ERR("[NI710AE] Invalid subfeature type 0x%x", *type);
        return NI710AE_ERR;
    }

    *node_class = NI710AE_NODE_CLASS_SUBFEATURE;

    return NI710AE_SUCCESS;
}

enum ni710ae_err_t ni710ae_discovery_walk(
    struct ni710ae_discovery_tree_t *cfg_node,
    uintptr_t periphbase_addr,
    size_t periph_size,
    struct ni710ae_discovery_tree_t *memory_pool,
    uint16_t *memory_index,
    uint16_t max_node_count,
    uint8_t depth)
{
    uint16_t type = 0U;
    uint16_t id = 0U;
    uintptr_t address = 0U;
    uint32_t child_count = 0U;
    uint32_t c_idx;
    uintptr_t node_offset;
    uintptr_t hdr_base;
    struct ni710ae_discovery_tree_t *node;
    struct ni710ae_discovery_tree_t *prev_sibling = NULL;
    enum ni710ae_node_class_t node_class;
    enum ni710ae_err_t err;

    if ((cfg_node == NULL) || (memory_pool == NULL) ||
        (memory_index == NULL)) {
        return NI710AE_ERR_INVALID_ARG;
    }

    if (depth >= NI710AE_MAX_DISCOVERY_DEPTH) {
        return NI710AE_ERR;
    }

    node_offset = cfg_node->address;

    if (!ni710ae_range_in_bounds(node_offset,
                                 sizeof(uint32_t),
                                 periph_size)) {
        return NI710AE_ERR_INVALID_ARG;
    }

    hdr_base = periphbase_addr + node_offset;

    cfg_node->child = NULL;
    cfg_node->children = 0U;

    switch (cfg_node->node_class) {
    case NI710AE_NODE_CLASS_DOMAIN:
        if (!ni710ae_range_in_bounds(node_offset,
                                     offsetof(ni710ae_domain_cfg_hdr,
                                              x_pointers),
                                     periph_size)) {
            return NI710AE_ERR_INVALID_ARG;
        }

        child_count =
            ((ni710ae_domain_cfg_hdr *)hdr_base)->child_node_info &
            NI710AE_CHILD_COUNT_MASK;
        break;

    case NI710AE_NODE_CLASS_COMPONENT:
        if ((cfg_node->type == NI710AE_NODE_TYPE_PMU) ||
            (cfg_node->type == NI710AE_NODE_TYPE_CC) ||
            (cfg_node->type == NI710AE_NODE_TYPE_PC) ||
            (cfg_node->type == NI710AE_NODE_TYPE_FMU)) {
            return NI710AE_SUCCESS;
        }

        if (!ni710ae_range_in_bounds(node_offset,
                                     offsetof(ni710ae_component_cfg_hdr,
                                              sub_feature),
                                     periph_size)) {
            return NI710AE_ERR_INVALID_ARG;
        }

        child_count =
            ((ni710ae_component_cfg_hdr *)hdr_base)->num_sub_features;
        break;

    case NI710AE_NODE_CLASS_SUBFEATURE:
        return NI710AE_SUCCESS;

    default:
        return NI710AE_ERR_INVALID_ARG;
    }

    if (child_count > (max_node_count - *memory_index)) {
        return NI710AE_ERR_NO_MEM;
    }

    for (c_idx = 0U; c_idx < child_count; c_idx++) {
        if (cfg_node->node_class == NI710AE_NODE_CLASS_DOMAIN) {
            err = decode_domain_child(
                periphbase_addr,
                periph_size,
                node_offset,
                c_idx,
                &address,
                &type,
                &id,
                &node_class);
        } else {
            err = decode_component_child(
                periphbase_addr,
                periph_size,
                node_offset,
                c_idx,
                &address,
                &type,
                &id,
                cfg_node->id,
                &node_class);
        }

        if (err != NI710AE_SUCCESS) {
            return err;
        }

        node = allocate_node(memory_pool, memory_index, max_node_count);
        if (node == NULL) {
            return NI710AE_ERR_NO_MEM;
        }

        node->type = type;
        node->id = id;
        node->address = address;
        node->node_class = node_class;
        node->child = NULL;
        node->sibling = NULL;
        node->children = 0U;

        if (prev_sibling == NULL) {
            cfg_node->child = node;
        } else {
            prev_sibling->sibling = node;
        }

        prev_sibling = node;
        cfg_node->children++;

        err = ni710ae_discovery_walk(
            node,
            periphbase_addr,
            periph_size,
            memory_pool,
            memory_index,
            max_node_count,
            depth + 1U);
        if (err != NI710AE_SUCCESS) {
            return err;
        }
    }

    return NI710AE_SUCCESS;
}

uintptr_t ni710ae_fetch_offset_address(
    const struct ni710ae_discovery_tree_t *root,
    uint16_t component_type,
    uint16_t component_id,
    uint16_t sub_feature_type)
{
    const struct ni710ae_discovery_tree_t *node;
    uintptr_t ret_addr;

    if (root == NULL) {
        return INVALID_PTR;
    }

    if ((root->node_class == NI710AE_NODE_CLASS_COMPONENT) &&
        (root->id == component_id) &&
        (root->type == component_type)) {
        node = root->child;

        while (node != NULL) {
            if ((node->node_class == NI710AE_NODE_CLASS_SUBFEATURE) &&
                (node->type == sub_feature_type)) {
                return node->address;
            }

            node = node->sibling;
        }
    }

    ret_addr = ni710ae_fetch_offset_address(
        root->child,
        component_type,
        component_id,
        sub_feature_type);
    if (ret_addr != INVALID_PTR) {
        return ret_addr;
    }

    return ni710ae_fetch_offset_address(
        root->sibling,
        component_type,
        component_id,
        sub_feature_type);
}
