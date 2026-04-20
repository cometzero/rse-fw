/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "tfm_plat_otp.h"
#include "platform_otp_ids.h"
#include <bootutil/sign_key.h>
#include <bootutil/bootutil_log.h>
#include "rse_kmu_slot_ids.h"
#include "cc3xx_opaque_keys.h"
#include "bl2_image_id.h"
#include "psa/crypto.h"

uint32_t get_enc_key_id_for_image(uint32_t image_id)
{
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    psa_status_t status;

    switch (image_id) {
    case RSE_FIRMWARE_SECURE_ID:
    case RSE_FIRMWARE_AP_BL2_ID:
    case RSE_FIRMWARE_SI_CL0_ID:
    case RSE_FIRMWARE_SI_CL1_ID:
        status = cc3xx_get_opaque_key(RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY, &key_id);
        break;
    default:
        return PSA_KEY_ID_NULL;
    }

    if (status != PSA_SUCCESS) {
        return PSA_KEY_ID_NULL;
    }

    return key_id;
}
