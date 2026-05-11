/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <string.h>

#include "otp.h"

#include "region_defs.h"
#include "tfm_plat_otp.h"
#include "tfm_plat_nv_counters.h"
#include "rse_otp_dev.h"
#include "rse_rotpk_mapping.h"
#include "fatal_error.h"
#include "bl1_crypto.h"

#include <stdbool.h>
#include <stdint.h>

#ifdef TEST_BL1_MAIN
extern uint8_t tfm_bl1_key_test_1_buf[];
extern uint8_t tfm_bl1_key_test_2_buf[];
#endif /* TEST_BL1_MAIN */

static bool bl1_key_id_to_rotpk(enum tfm_bl1_key_id_t key_id, bool *is_cm,
                                uint32_t *rotpk_idx)
{
    if (key_id == TFM_BL1_KEY_ROTPK_0) {
        *is_cm = true;
        *rotpk_idx = rse_cm_get_bl1_rotpk();
        return true;
#if TFM_BL1_MAIN_SIGNER_AMOUNT == 2
    } else if (key_id == (TFM_BL1_KEY_ROTPK_0 + 1)) {
        *is_cm = false;
        *rotpk_idx = rse_dm_get_bl1_rotpk();
        return true;
#endif /* TFM_BL1_MAIN_SIGNER_AMOUNT */
    } else {
        return false;
    }
}

int bl1_otp_read_key(enum tfm_bl1_key_id_t key_id, uint8_t *key_buf,
                     size_t key_buf_len, size_t *key_size)
{
    enum tfm_plat_err_t err;
    bool is_cm;
    uint32_t rotpk_idx;
    size_t rotpk_size;

    if (!bl1_key_id_to_rotpk(key_id, &is_cm, &rotpk_idx) ||
        rotpk_idx == (uint32_t)CM_ROTPK_INVALID) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_ROTPK_READ_INVALID_ROTPK_IDX);
        return TFM_PLAT_ERR_BL1_ROTPK_READ_INVALID_ROTPK_IDX;
    }

    if (key_size != NULL) {
        rotpk_size = is_cm ? RSE_OTP_CM_ROTPK_SIZE : RSE_OTP_DM_ROTPK_SIZE;
        *key_size = rotpk_size;
    }

    rotpk_size = is_cm ? RSE_OTP_CM_ROTPK_SIZE : RSE_OTP_DM_ROTPK_SIZE;
    if (key_buf_len < rotpk_size) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_ROTPK_READ_BUFFER_TOO_SMALL);
        return (int)TFM_PLAT_ERR_BL1_ROTPK_READ_BUFFER_TOO_SMALL;
    }
    memcpy(key_buf, is_cm ? (const uint8_t *)P_RSE_OTP_CM_ROTPK->rotpk[rotpk_idx]
                          : (const uint8_t *)P_RSE_OTP_DM_ROTPK->rotpk[rotpk_idx],
           rotpk_size);
    err = TFM_PLAT_ERR_SUCCESS;

    return (int)err;
}

static enum tfm_bl1_key_type_t rse_type_to_bl1_type(enum rse_rotpk_type type)
{
    switch(type) {
    case RSE_ROTPK_TYPE_ECDSA:
        return TFM_BL1_KEY_TYPE_ECDSA;
    case RSE_ROTPK_TYPE_LMS:
        return TFM_BL1_KEY_TYPE_LMS;
    case RSE_ROTPK_TYPE_MLDSA:
        return TFM_BL1_KEY_TYPE_MLDSA;
    default:
        return (enum tfm_bl1_key_type_t)type;
    }
}

int bl1_otp_get_key_type(enum tfm_bl1_key_id_t key_id,
                         enum tfm_bl1_key_type_t *key_type)
{
    enum tfm_plat_err_t err;
    bool is_cm;
    uint32_t rotpk_idx;
    enum rse_rotpk_type rse_type;

    if (!bl1_key_id_to_rotpk(key_id, &is_cm, &rotpk_idx) ||
        rotpk_idx == (uint32_t)CM_ROTPK_INVALID) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_ROTPK_GET_TYPE_INVALID_ID);
        return (int)TFM_PLAT_ERR_BL1_ROTPK_GET_TYPE_INVALID_ID;
    }

    err = rse_rotpk_get_type(is_cm, rotpk_idx, &rse_type);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return (int)err;
    }

    *key_type = rse_type_to_bl1_type(rse_type);

    return 0;
}

static enum tfm_bl1_key_policy_t rse_policy_to_bl1_policy(enum rse_rotpk_policy policy)
{
    switch(policy) {
    case RSE_ROTPK_POLICY_SIG_OPTIONAL:
        return TFM_BL1_KEY_MIGHT_SIGN;
    case RSE_ROTPK_POLICY_SIG_REQUIRED:
        return TFM_BL1_KEY_MUST_SIGN;
    default:
        return (enum tfm_bl1_key_policy_t)policy;
    }
}

int bl1_otp_get_key_policy(enum tfm_bl1_key_id_t key_id,
                           enum tfm_bl1_key_policy_t *key_policy)
{
    enum tfm_plat_err_t err;
    bool is_cm;
    uint32_t rotpk_idx;
    enum rse_rotpk_policy rse_policy;

    if (!bl1_key_id_to_rotpk(key_id, &is_cm, &rotpk_idx) ||
        rotpk_idx == (uint32_t)CM_ROTPK_INVALID) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_ROTPK_GET_POLICY_INVALID_ID);
        return (int)TFM_PLAT_ERR_BL1_ROTPK_GET_POLICY_INVALID_ID;
    }

    err = rse_rotpk_get_policy(is_cm, rotpk_idx, &rse_policy);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return (int)err;
    }

    *key_policy = rse_policy_to_bl1_policy(rse_policy);

    return 0;
}

static enum tfm_bl1_hash_alg_t rse_hash_alg_to_bl1_hash_alg(enum rse_rotpk_hash_alg hash_alg)
{
    switch(hash_alg) {
    case RSE_ROTPK_HASH_ALG_SHA256:
        return TFM_BL1_HASH_ALG_SHA256;
    case RSE_ROTPK_HASH_ALG_SHA384:
        return TFM_BL1_HASH_ALG_SHA384;
    default:
        return (enum tfm_bl1_hash_alg_t)hash_alg;
    }
}

int bl1_otp_get_key_hash_alg(enum tfm_bl1_key_id_t key_id,
                             enum tfm_bl1_hash_alg_t *key_hash_alg)
{
    enum tfm_plat_err_t err;
    bool is_cm;
    uint32_t rotpk_idx;
    enum rse_rotpk_hash_alg rse_hash_alg;

    if (!bl1_key_id_to_rotpk(key_id, &is_cm, &rotpk_idx) ||
        rotpk_idx == (uint32_t)CM_ROTPK_INVALID) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_ROTPK_GET_HASH_ALG_INVALID_ID);
        return (int)TFM_PLAT_ERR_BL1_ROTPK_GET_HASH_ALG_INVALID_ID;
    }

    err = rse_rotpk_get_hash_alg(is_cm, rotpk_idx, &rse_hash_alg);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return (int)err;
    }

    *key_hash_alg = rse_hash_alg_to_bl1_hash_alg(rse_hash_alg);

    return 0;
}
