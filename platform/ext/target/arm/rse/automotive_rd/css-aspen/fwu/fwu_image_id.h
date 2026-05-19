/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __FWU_IMAGE_ID_H__
#define __FWU_IMAGE_ID_H__

#include <stdbool.h>
#include <stdint.h>

#include "bl2_image_id.h"
#include "psa/update.h"

static inline bool fwu_image_id_to_component(uint32_t image_id,
                                             psa_fwu_component_t *component)
{
    if (component == NULL) {
        return false;
    }

    switch (image_id) {
    case RSE_FIRMWARE_SECURE_ID:
        *component = FWU_COMPONENT_INDEX_RSE_RUNTIME;
        return true;
    case RSE_FIRMWARE_SI_CL0_ID:
        *component = FWU_COMPONENT_INDEX_SI_CL0;
        return true;
    case RSE_FIRMWARE_AP_BL2_ID:
        *component = FWU_COMPONENT_INDEX_AP_FIP_IMAGE;
        return true;
    case RSE_FIRMWARE_SI_CL1_ID:
        *component = FWU_COMPONENT_INDEX_SI_CL1;
        return true;
    default:
        return false;
    }
}

static inline bool fwu_component_to_image_id(psa_fwu_component_t component,
                                             uint32_t *image_id)
{
    if (image_id == NULL) {
        return false;
    }

    switch (component) {
    case FWU_COMPONENT_INDEX_RSE_RUNTIME:
        *image_id = RSE_FIRMWARE_SECURE_ID;
        return true;
    case FWU_COMPONENT_INDEX_SI_CL0:
        *image_id = RSE_FIRMWARE_SI_CL0_ID;
        return true;
    case FWU_COMPONENT_INDEX_SI_CL1:
        *image_id = RSE_FIRMWARE_SI_CL1_ID;
        return true;
    case FWU_COMPONENT_INDEX_AP_FIP_IMAGE:
        *image_id = RSE_FIRMWARE_AP_BL2_ID;
        return true;
    default:
        return false;
    }
}

#endif /* __FWU_IMAGE_ID_H__ */
