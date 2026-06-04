/*
* Copyright (c) 2026, Arm Limited. All rights reserved.
*
* SPDX-License-Identifier: BSD-3-Clause
*
*/

#ifndef NI710AE_LIB_H
#define NI710AE_LIB_H

#include "ni_710ae_apu_drv.h"
#include "ni_710ae_discovery_drv.h"

#include <stdint.h>
#include <stddef.h>

/* Common status type for NCI discovery and APU programming wrappers. */
typedef uint32_t ni710ae_status_t;

#define NI710AE_STATUS_SUCCESS 0U

/* APU region config structure */
struct ni_710ae_apu_subregion_configs {
    uint64_t base_addr;
    uint64_t end_addr;
    enum ni710ae_apu_br_type_t br;
    uint8_t id_valid;
    uint8_t entity_ids[NCI_MAX_NUMBER_OF_IDS];
    uint8_t entity_permissions[NCI_MAX_NUMBER_OF_IDS];
    uint8_t region;
};

/* APU config structure */
struct ni_710ae_component_apu_config {
    uint16_t component_type;
    uint16_t component_id;
    const struct ni_710ae_apu_subregion_configs *regions;
    uint16_t apu_subregion_count;
};

/**
 * \brief Programs NI-710AE APUs with the given config
 *
 * \param[in] config                NI-710AE APU Configs Array
 * \param[in] apu_config_count      NI-710AE APU Config Count
 * \param[in] dev_periphbase_addr   NI-710AE Base Address for Configuration
 * \param[in] apu_supported_region_count
 *     Number of APU regions supported by each programmed APU instance.
 * \param[in] discovery_tree        NI-710AE Discovery tree
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise APU error code.
 */
enum ni710ae_apu_err_t program_ni_710ae_apu(
    const struct ni_710ae_component_apu_config *config,
    uint16_t apu_config_count,
    uintptr_t dev_periphbase_addr,
    uint8_t   apu_supported_region_count,
    const struct ni710ae_discovery_tree_t *discovery_tree);

ni710ae_status_t program_smd_nci(uintptr_t nci_addr, size_t periph_size);
ni710ae_status_t program_sysctrl_nci(uintptr_t nci_addr, size_t periph_size);
ni710ae_status_t program_peripheral_nci(uintptr_t nci_addr, size_t periph_size);
ni710ae_status_t program_dsu_nci(uintptr_t nci_addr, size_t periph_size);

#endif /* NI710AE_LIB_H */
