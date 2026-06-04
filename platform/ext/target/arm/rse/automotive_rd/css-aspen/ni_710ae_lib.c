/*
* Copyright (c) 2026, Arm Limited. All rights reserved.
*
* SPDX-License-Identifier: BSD-3-Clause
*
*/

#include "ni_710ae_lib.h"
#include "bootutil/bootutil_log.h"
#include <stddef.h>

#define INVALID_PTR ((uintptr_t)UINTPTR_MAX)

enum ni710ae_apu_err_t program_ni_710ae_apu(
    const struct ni_710ae_component_apu_config *config,
    uint16_t apu_config_count,
    uintptr_t dev_periphbase_addr,
    uint8_t   apu_supported_region_count,
    const struct ni710ae_discovery_tree_t *discovery_tree)
{
    enum ni710ae_apu_err_t status = NI710AE_APU_SUCCESS;

    if ((config == NULL) || (discovery_tree == NULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    for (uint16_t apu_idx = 0; apu_idx < apu_config_count; apu_idx++) {
        uintptr_t apu_offset;
        uint16_t apu_subregion_count;

        if (config[apu_idx].regions == NULL) {
            return NI710AE_APU_ERR_INVALID_ARG;
        }

        apu_offset = ni710ae_fetch_offset_address(
            discovery_tree,
            config[apu_idx].component_type,
            config[apu_idx].component_id,
            NI710AE_NODE_TYPE_SUBFEATURE_APU);

        if (apu_offset == INVALID_PTR) {
            BOOT_LOG_ERR(
                "[NI710AE] APU subfeature not found for component type 0x%x "
                "id 0x%x",
                config[apu_idx].component_type,
                config[apu_idx].component_id);
            return NI710AE_APU_ERR;
        }

        struct ni710ae_apu_dev_t apu_dev = {
            .base = dev_periphbase_addr + apu_offset,
            .region_count = apu_supported_region_count,
        };

        apu_subregion_count = config[apu_idx].apu_subregion_count;

        for (uint16_t subregion_idx = 0; subregion_idx < apu_subregion_count;
             subregion_idx++) {
            const struct ni_710ae_apu_subregion_configs *r_map =
                &config[apu_idx].regions[subregion_idx];

            status = ni710ae_apu_initialize_region(
                &apu_dev,
                r_map->region,
                r_map->base_addr,
                r_map->end_addr,
                r_map->br,
                r_map->entity_permissions,
                r_map->entity_ids,
                r_map->id_valid,
                NCI_REGION_ENABLE,
                NCI_LOCK);
            if (status != NI710AE_APU_SUCCESS) {
                return status;
            }
        }

        status = ni710ae_apu_sync_err_enable(&apu_dev);
        if (status != NI710AE_APU_SUCCESS) {
            return status;
        }

        status = ni710ae_apu_fmu_err_enable(&apu_dev);
        if (status != NI710AE_APU_SUCCESS) {
            return status;
        }

        status = ni710ae_apu_enable(&apu_dev);
        if (status != NI710AE_APU_SUCCESS) {
            return status;
        }
    }

    return NI710AE_APU_SUCCESS;
}
