/*
* Copyright (c) 2026, Arm Limited. All rights reserved.
*
* SPDX-License-Identifier: BSD-3-Clause
*
*/

#ifndef NI_710AE_DISCOVERY_REG_H
#define NI_710AE_DISCOVERY_REG_H

#include <stdint.h>
typedef struct {
    const volatile uint32_t node_type;
    const volatile uint32_t child_node_info;
    const volatile uint32_t x_pointers[];
} ni710ae_domain_cfg_hdr;

/* NI-710AE Sub-feature register set. Found in component domain. */
typedef struct {
    const volatile uint32_t type;
    const volatile uint32_t pointer;
} ni710ae_sub_feature_cfg_attr;

/* NI-710AE Component top registers. These are common for all components. */
typedef struct {
    const volatile uint32_t node_type;
    const uint32_t reserved_0[8];
    const volatile uint32_t num_sub_features;
    ni710ae_sub_feature_cfg_attr sub_feature[];
} ni710ae_component_cfg_hdr;

#endif /* NI_710AE_DISCOVERY_REG_H */
