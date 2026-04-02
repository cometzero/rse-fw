/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <assert.h>
#include "rse_rotpk_mapping.h"
#include "rse_otp_dev.h"
#include "fatal_error.h"

/* Possible errors when looking up policy_word and rotpk_index */
enum get_policy_and_rotpk_err_t {
    SUCCESSFUL_LOOKUP,
    INVALID_AREA_POINTER,
    OUT_OF_RANGE_ROTPK_IDX,
};

/* Possible properties to return per ROTPK index */
enum items_to_get_t {
    TYPE,
    POLICY,
    HASH_ALG,
    __ITEMS_TO_GET_MAX
};

static const enum tfm_plat_err_t err[__ITEMS_TO_GET_MAX][3] = {
    {TFM_PLAT_ERR_ROTPK_GET_TYPE_INVALID_ARGUMENT,
     TFM_PLAT_ERR_ROTPK_GET_TYPE_ROTPK_AREA_INVALID,
     TFM_PLAT_ERR_ROTPK_GET_TYPE_INVALID_ID},
    {TFM_PLAT_ERR_ROTPK_GET_POLICY_INVALID_ARGUMENT,
     TFM_PLAT_ERR_ROTPK_GET_POLICY_ROTPK_AREA_INVALID,
     TFM_PLAT_ERR_ROTPK_GET_POLICY_INVALID_ID},
    {TFM_PLAT_ERR_ROTPK_GET_HASH_ALG_INVALID_ARGUMENT,
     TFM_PLAT_ERR_ROTPK_GET_HASH_ALG_ROTPK_AREA_INVALID,
     TFM_PLAT_ERR_ROTPK_GET_HASH_ALG_INVALID_ID},
};

#define LOOKUP_ERROR_CODE(item, err_type) err[item][err_type]

static inline enum rse_rotpk_cm_mapping_t get_valid_cm_rotpk_idx(uint32_t rotpk_idx)
{
    return rotpk_idx < RSE_OTP_CM_ROTPK_AMOUNT ? rotpk_idx : CM_ROTPK_INVALID;
}

static inline enum rse_rotpk_dm_mapping_t get_valid_dm_rotpk_idx(uint32_t rotpk_idx)
{
    return rotpk_idx < RSE_OTP_DM_ROTPK_AMOUNT ? rotpk_idx : DM_ROTPK_INVALID;
}

static enum get_policy_and_rotpk_err_t get_policy_word_and_rotpk_index(
    bool is_cm, uint32_t rotpk_idx, uint32_t *policy_word)
{
    if (is_cm) {
        if (!IS_RSE_OTP_AREA_VALID(CM_ROTPK)) {
            return INVALID_AREA_POINTER;
        }
        if (rotpk_idx >= RSE_OTP_CM_ROTPK_AMOUNT) {
            return OUT_OF_RANGE_ROTPK_IDX;
        }
        *policy_word = P_RSE_OTP_CM_ROTPK->cm_rotpk_policies;
    } else {
        if (!IS_RSE_OTP_AREA_VALID(DM_ROTPK)) {
            return INVALID_AREA_POINTER;
        }
        if (rotpk_idx >= RSE_OTP_DM_ROTPK_AMOUNT) {
            return OUT_OF_RANGE_ROTPK_IDX;
        }
        *policy_word = P_RSE_OTP_DM_ROTPK->dm_rotpk_policies;
    }

    return SUCCESSFUL_LOOKUP;
}

static enum tfm_plat_err_t rse_rotpk_mapping_get(
    bool is_cm, uint32_t rotpk_idx, enum items_to_get_t item, void *out)
{
    if (out == NULL) {
        return LOOKUP_ERROR_CODE(item, 0);
    }

    uint32_t policy_word;
    const enum get_policy_and_rotpk_err_t ret =
        get_policy_word_and_rotpk_index(is_cm, rotpk_idx, &policy_word);

    if (ret == SUCCESSFUL_LOOKUP) {

        switch (item) {
        case TYPE:
            *((enum rse_rotpk_type *)out) = (policy_word >> (2 * rotpk_idx)) & 0b11;
            break;
        case POLICY:
            *((enum rse_rotpk_policy *)out) = (policy_word >> (18 + rotpk_idx)) & 0b1;
            break;
        case HASH_ALG:
            *((enum rse_rotpk_hash_alg *)out) = (policy_word >> (12 + rotpk_idx)) & 0b1;
            break;
        default:
            assert(0);
        }
        return TFM_PLAT_ERR_SUCCESS;

    } else if ((ret == INVALID_AREA_POINTER) || (ret == OUT_OF_RANGE_ROTPK_IDX)) {

        FATAL_ERR(LOOKUP_ERROR_CODE(item, ret));
        return LOOKUP_ERROR_CODE(item, ret);

    } else {
        assert(0);
        return LOOKUP_ERROR_CODE(item, 0);
    }
}

enum tfm_plat_err_t rse_rotpk_get_type(
    bool is_cm, uint32_t rotpk_idx, enum rse_rotpk_type *type)
{
    return rse_rotpk_mapping_get(is_cm, rotpk_idx, TYPE, type);
}

enum tfm_plat_err_t rse_rotpk_get_policy(
    bool is_cm, uint32_t rotpk_idx, enum rse_rotpk_policy *policy)
{
    return rse_rotpk_mapping_get(is_cm, rotpk_idx, POLICY, policy);
}

enum tfm_plat_err_t rse_rotpk_get_hash_alg(
    bool is_cm, uint32_t rotpk_idx, enum rse_rotpk_hash_alg *hash_alg)
{
    return rse_rotpk_mapping_get(is_cm, rotpk_idx, HASH_ALG, hash_alg);
}

enum rse_rotpk_cm_mapping_t rse_cm_get_bl1_rotpk(void)
{
    return get_valid_cm_rotpk_idx(RSE_CM_ROTPK_IDX_FOR_BL1_IMAGE());
}

enum rse_rotpk_cm_mapping_t rse_cm_get_bl2_rotpk(uint32_t image_id)
{
    return get_valid_cm_rotpk_idx(RSE_CM_ROTPK_IDX_FOR_BL2_IMAGE(image_id));
}

enum rse_rotpk_cm_mapping_t rse_cm_get_host_rotpk(uint32_t host_rotpk_id)
{
    return get_valid_cm_rotpk_idx(RSE_CM_ROTPK_IDX_FOR_HOST(host_rotpk_id));
}

enum rse_rotpk_cm_mapping_t rse_cm_get_secure_debug_rotpk(void)
{
    return get_valid_cm_rotpk_idx(RSE_CM_ROTPK_IDX_FOR_SECURE_DEBUG());
}

enum rse_rotpk_cm_mapping_t rse_cm_get_subplatform_rotpk(uint32_t subplatform_rotpk_id)
{
    return get_valid_cm_rotpk_idx(RSE_CM_ROTPK_IDX_FOR_SUBPLATFORM(subplatform_rotpk_id));
}

enum rse_rotpk_dm_mapping_t rse_dm_get_bl1_rotpk(void)
{
    return get_valid_dm_rotpk_idx(RSE_DM_ROTPK_IDX_FOR_BL1_IMAGE());
}

enum rse_rotpk_dm_mapping_t rse_dm_get_bl2_rotpk(uint32_t image_id)
{
    return get_valid_dm_rotpk_idx(RSE_DM_ROTPK_IDX_FOR_BL2_IMAGE(image_id));
}

enum rse_rotpk_dm_mapping_t rse_dm_get_host_rotpk(uint32_t host_rotpk_id)
{
    return get_valid_dm_rotpk_idx(RSE_DM_ROTPK_IDX_FOR_HOST(host_rotpk_id));
}

enum rse_rotpk_dm_mapping_t rse_dm_get_secure_debug_rotpk(void)
{
    return get_valid_dm_rotpk_idx(RSE_DM_ROTPK_IDX_FOR_SECURE_DEBUG());
}

enum rse_rotpk_dm_mapping_t rse_dm_get_subplatform_rotpk(uint32_t subplatform_rotpk_id)
{
    return get_valid_dm_rotpk_idx(RSE_DM_ROTPK_IDX_FOR_SUBPLATFORM(subplatform_rotpk_id));
}
