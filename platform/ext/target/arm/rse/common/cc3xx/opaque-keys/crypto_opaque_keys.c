/*
 * Copyright (c) 2025, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */
#include <assert.h>
#include "cc3xx_opaque_keys.h"
#include "crypto_opaque_key_ids.h"
#include "fatal_error.h"
#include "rse_kmu_slot_ids.h"
#include "psa/crypto.h"

inline size_t cc3xx_get_opaque_key_buffer_size(psa_key_id_t key)
{
    (void)key;
    return OPAQUE_KEY_SIZE;
}

inline uint32_t cc3xx_get_builtin_key(psa_key_id_t key_id)
{
    switch (key_id) {
    case PSA_OPAQUE_KEY_ID_KRTL:
        return KMU_HW_SLOT_KRTL;
    case PSA_OPAQUE_KEY_ID_HUK:
        return KMU_HW_SLOT_HUK;
    case PSA_OPAQUE_KEY_ID_GUK:
        return KMU_HW_SLOT_GUK;
    case PSA_OPAQUE_KEY_ID_KP_CM:
        return KMU_HW_SLOT_KP_CM;
    case PSA_OPAQUE_KEY_ID_KCE_CM:
        return KMU_HW_SLOT_KCE_CM;
    case PSA_OPAQUE_KEY_ID_KP_DM:
        return KMU_HW_SLOT_KP_DM;
    case PSA_OPAQUE_KEY_ID_KCE_DM:
        return KMU_HW_SLOT_KCE_DM;
    case PSA_OPAQUE_KEY_ID_TRAM_KEY:
        return RSE_KMU_SLOT_TRAM_KEY;
    case PSA_OPAQUE_KEY_ID_VHUK:
        return RSE_KMU_SLOT_VHUK;
    case PSA_OPAQUE_KEY_ID_IAK_SEED:
        return RSE_KMU_SLOT_IAK_SEED;
#ifdef RSE_BOOT_KEYS_CCA
    case PSA_OPAQUE_KEY_ID_DAK_SEED:
        return RSE_KMU_SLOT_DAK_SEED;
#endif
#ifdef RSE_BOOT_KEYS_DPE
    case PSA_OPAQUE_KEY_ID_ROT_CDI:
        return RSE_KMU_SLOT_ROT_CDI;
#endif
    case PSA_OPAQUE_KEY_ID_MASTER_KEY:
        return RSE_KMU_SLOT_MASTER_KEY;
    case PSA_OPAQUE_KEY_ID_PROVISIONING_KEY:
        return RSE_KMU_SLOT_PROVISIONING_KEY;
    case PSA_OPAQUE_KEY_ID_EXPORT_KEY:
        return RSE_KMU_SLOT_EXPORT_KEY;
    case PSA_OPAQUE_KEY_ID_CM_IMAGE_ENCRYPTION_KEY:
        return RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY;
    case PSA_OPAQUE_KEY_ID_DM_IMAGE_ENCRYPTION_KEY:
        return RSE_KMU_SLOT_DM_IMAGE_ENCRYPTION_KEY;
    case PSA_OPAQUE_KEY_ID_CM_AUTHENTICATION_KEY:
        return RSE_KMU_SLOT_CM_AUTHENTICATION_KEY;
    case PSA_OPAQUE_KEY_ID_DM_AUTHENTICATION_KEY:
        return RSE_KMU_SLOT_DM_AUTHENTICATION_KEY;
#ifdef RSE_OTP_AREA_AUTHENTICATION
    case PSA_OPAQUE_KEY_ID_CM_OTP_AREA_AUTHENTICATION_KEY:
        return RSE_KMU_SLOT_CM_OTP_AREA_AUTHENTICATION_KEY;
    case PSA_OPAQUE_KEY_ID_DM_OTP_AREA_AUTHENTICATION_KEY:
        return RSE_KMU_SLOT_DM_OTP_AREA_AUTHENTICATION_KEY;
#endif /* RSE_OTP_AREA_AUTHENTICATION */
    case PSA_OPAQUE_KEY_ID_CC3XX_PKA_SRAM_ENCRYPTION_KEY:
        return RSE_KMU_SLOT_CC3XX_PKA_SRAM_ENCRYPTION_KEY;
    case PSA_OPAQUE_KEY_ID_SECURE_SIC_ENCRYPTION_KEY:
        return RSE_KMU_SLOT_SECURE_SIC_ENCRYPTION_KEY;
    case PSA_OPAQUE_KEY_ID_NON_SECURE_SIC_ENCRYPTION_KEY:
        return RSE_KMU_SLOT_NON_SECURE_SIC_ENCRYPTION_KEY;
#ifdef RSE_BOOT_KEYS_BINDING
    case PSA_OPAQUE_KEY_ID_SECURE_BINDING_KEY:
        return RSE_KMU_SLOT_SECURE_BINDING_KEY;
#endif
    default:
        /* Must never happen */
        assert(0);
        while (1) {
        }
        return 0;
    }
}

/**
 * @brief           translate they key id of a HW key to its corresponding
 *                  Opaque key ID.
 *
 * @param[in] hw_key_i              The HW key slot ID.
 * @return mbedtls_svc_key_id_t     The opaque key ID.
 */
inline psa_status_t cc3xx_get_opaque_key(uint32_t hw_key_id, psa_key_id_t *key_id)
{
    switch (hw_key_id) {
    case KMU_HW_SLOT_KRTL:
        *key_id = PSA_OPAQUE_KEY_ID_KRTL;
        break;
    case KMU_HW_SLOT_HUK:
        *key_id = PSA_OPAQUE_KEY_ID_HUK;
        break;
    case KMU_HW_SLOT_GUK:
        *key_id = PSA_OPAQUE_KEY_ID_GUK;
        break;
    case KMU_HW_SLOT_KP_CM:
        *key_id = PSA_OPAQUE_KEY_ID_KP_CM;
        break;
    case KMU_HW_SLOT_KCE_CM:
        *key_id = PSA_OPAQUE_KEY_ID_KCE_CM;
        break;
    case KMU_HW_SLOT_KP_DM:
        *key_id = PSA_OPAQUE_KEY_ID_KP_DM;
        break;
    case KMU_HW_SLOT_KCE_DM:
        *key_id = PSA_OPAQUE_KEY_ID_KCE_DM;
        break;
    case RSE_KMU_SLOT_TRAM_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_TRAM_KEY;
        break;
    case RSE_KMU_SLOT_VHUK:
        *key_id = PSA_OPAQUE_KEY_ID_VHUK;
        break;
    case RSE_KMU_SLOT_IAK_SEED:
        *key_id = PSA_OPAQUE_KEY_ID_IAK_SEED;
        break;
#ifdef RSE_BOOT_KEYS_CCA
    case RSE_KMU_SLOT_DAK_SEED:
        *key_id = PSA_OPAQUE_KEY_ID_DAK_SEED;
        break;
#endif
#ifdef RSE_BOOT_KEYS_DPE
    case RSE_KMU_SLOT_ROT_CDI:
        *key_id = PSA_OPAQUE_KEY_ID_ROT_CDI;
        break;
#endif
    case RSE_KMU_SLOT_MASTER_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_MASTER_KEY;
        break;
    case RSE_KMU_SLOT_PROVISIONING_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_PROVISIONING_KEY;
        break;
    case RSE_KMU_SLOT_EXPORT_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_EXPORT_KEY;
        break;
    case RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_CM_IMAGE_ENCRYPTION_KEY;
        break;
    case RSE_KMU_SLOT_DM_IMAGE_ENCRYPTION_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_DM_IMAGE_ENCRYPTION_KEY;
        break;
    case RSE_KMU_SLOT_CM_AUTHENTICATION_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_CM_AUTHENTICATION_KEY;
        break;
    case RSE_KMU_SLOT_DM_AUTHENTICATION_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_DM_AUTHENTICATION_KEY;
        break;
#ifdef RSE_OTP_AREA_AUTHENTICATION
    case RSE_KMU_SLOT_CM_OTP_AREA_AUTHENTICATION_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_CM_OTP_AREA_AUTHENTICATION_KEY;
        break;
    case RSE_KMU_SLOT_DM_OTP_AREA_AUTHENTICATION_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_DM_OTP_AREA_AUTHENTICATION_KEY;
        break;
#endif /* RSE_OTP_AREA_AUTHENTICATION */
    case RSE_KMU_SLOT_CC3XX_PKA_SRAM_ENCRYPTION_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_CC3XX_PKA_SRAM_ENCRYPTION_KEY;
        break;
    case RSE_KMU_SLOT_SECURE_SIC_ENCRYPTION_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_SECURE_SIC_ENCRYPTION_KEY;
        break;
    case RSE_KMU_SLOT_NON_SECURE_SIC_ENCRYPTION_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_NON_SECURE_SIC_ENCRYPTION_KEY;
        break;
#ifdef RSE_BOOT_KEYS_BINDING
    case RSE_KMU_SLOT_SECURE_BINDING_KEY:
        *key_id = PSA_OPAQUE_KEY_ID_SECURE_BINDING_KEY;
        break;
#endif
    default:
        FATAL_ERR(PSA_ERROR_INVALID_ARGUMENT);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    return PSA_SUCCESS;
}
