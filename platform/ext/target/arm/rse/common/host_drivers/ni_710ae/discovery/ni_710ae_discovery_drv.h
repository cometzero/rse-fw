/*
 * Arm SCP/MCP Software
 * Copyright (c) 2026, Arm Limited and Contributors. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef NI_710AE_DISCOVERY_DRV_H
#define NI_710AE_DISCOVERY_DRV_H

#include <stdint.h>
#include <stddef.h>

/* Domains */
#define NI710AE_NODE_TYPE_GCN   (0x00U)
#define NI710AE_NODE_TYPE_VD    (0x01U)
#define NI710AE_NODE_TYPE_PD    (0x02U)
#define NI710AE_NODE_TYPE_CD    (0x03U)

/* Components */
#define NI710AE_NODE_TYPE_ASNI  (0x04U)
#define NI710AE_NODE_TYPE_AMNI  (0x05U)
#define NI710AE_NODE_TYPE_PMU   (0x06U)
#define NI710AE_NODE_TYPE_HSNI  (0x07U)
#define NI710AE_NODE_TYPE_HMNI  (0x08U)
#define NI710AE_NODE_TYPE_PMNI  (0x09U)
#define NI710AE_NODE_TYPE_CC    (0x40U)
#define NI710AE_NODE_TYPE_PC    (0x41U)
#define NI710AE_NODE_TYPE_CFGNI (0x60U)
#define NI710AE_NODE_TYPE_FMU   (0x61U)

/* Subfeatures */
#define NI710AE_NODE_TYPE_SUBFEATURE_APU       (0x00U)
#define NI710AE_NODE_TYPE_SUBFEATURE_SAM       (0x01U)
#define NI710AE_NODE_TYPE_SUBFEATURE_FCU       (0x02U)
#define NI710AE_NODE_TYPE_SUBFEATURE_IDM       (0x03U)
#define NI710AE_NODE_TYPE_SUBFEATURE_RAS       (0x04U)
#define NI710AE_NODE_TYPE_SUBFEATURE_MAX_LIMIT (0x05U)

/**
 * \brief NI-710AE error codes.
 */
enum ni710ae_err_t {
    NI710AE_SUCCESS = 0,
    NI710AE_ERR_INVALID_ARG,
    NI710AE_ERR_NO_MEM,
    NI710AE_ERR,
};

/**
 * \brief NI-710AE node class types.
 */
enum ni710ae_node_class_t {
    NI710AE_NODE_CLASS_DOMAIN = 0,
    NI710AE_NODE_CLASS_COMPONENT,
    NI710AE_NODE_CLASS_SUBFEATURE,
};

/**
 * \brief NI-710AE discovery tree structure.
 */
struct ni710ae_discovery_tree_t {
    uint16_t type;
    uint16_t id;
    uintptr_t address;
    uint32_t children;
    enum ni710ae_node_class_t node_class;
    struct ni710ae_discovery_tree_t *child;
    struct ni710ae_discovery_tree_t *sibling;
};

/**
 * \brief Executes NI-710AE discovery flow.
 *
 * \param[in] cfg_node NI-710AE discovery root node.
 * \param[in] periphbase_addr NI-710AE base address, same as CFGNI0 address.
 * \param[in] periph_size NI-710AE peripheral region size.
 * \param[in] memory_pool Memory pool for dynamic node allocations.
 * \param[in] memory_index Memory index used to track memory_pool usage.
 * \param[in] max_node_count Maximum number of nodes in memory_pool.
 * \param[in] depth Depth of discovery tree.
 *
 * \return NI710AE_SUCCESS on success, otherwise an error code.
 */
enum ni710ae_err_t ni710ae_discovery_walk(
    struct ni710ae_discovery_tree_t *cfg_node,
    uintptr_t periphbase_addr,
    size_t periph_size,
    struct ni710ae_discovery_tree_t *memory_pool,
    uint16_t *memory_index,
    uint16_t max_node_count,
    uint8_t depth);

/**
 * \brief Fetches the discovered offset of a component sub-feature.
 *
 * \param[in] root NI-710AE discovery root node.
 * \param[in] component_type Parent component type.
 * \param[in] component_id Parent component ID.
 * \param[in] sub_feature_type Sub-feature type.
 *
 * \return Offset from PERIPHBASE, or INVALID_PTR if not found.
 */
uintptr_t ni710ae_fetch_offset_address(
    const struct ni710ae_discovery_tree_t *root,
    uint16_t component_type,
    uint16_t component_id,
    uint16_t sub_feature_type);

#endif /* NI_710AE_DISCOVERY_DRV_H */
