/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_ROTPK_MAPPING_H__
#define __RSE_ROTPK_MAPPING_H__

#include <stdbool.h>

#include "tfm_plat_otp.h"
#include "rse_rotpk_config.h"
#include "rse_rotpk_policy.h"

#ifdef __cplusplus
extern "C" {
#endif

enum tfm_plat_err_t rse_rotpk_get_type(bool is_cm, uint32_t rotpk_idx,
                                       enum rse_rotpk_type *type);

enum tfm_plat_err_t rse_rotpk_get_policy(bool is_cm, uint32_t rotpk_idx,
                                         enum rse_rotpk_policy *policy);

enum tfm_plat_err_t rse_rotpk_get_hash_alg(bool is_cm, uint32_t rotpk_idx,
                                           enum rse_rotpk_hash_alg *hash_alg);

enum rse_rotpk_cm_mapping_t rse_cm_get_bl1_rotpk(void);
enum rse_rotpk_cm_mapping_t rse_cm_get_bl2_rotpk(uint32_t image_id);
enum rse_rotpk_cm_mapping_t rse_cm_get_host_rotpk(uint32_t host_rotpk_id);
enum rse_rotpk_cm_mapping_t rse_cm_get_secure_debug_rotpk(void);
enum rse_rotpk_cm_mapping_t rse_cm_get_subplatform_rotpk(uint32_t subplatform_rotpk_id);

enum rse_rotpk_dm_mapping_t rse_dm_get_bl1_rotpk(void);
enum rse_rotpk_dm_mapping_t rse_dm_get_bl2_rotpk(uint32_t image_id);
enum rse_rotpk_dm_mapping_t rse_dm_get_host_rotpk(uint32_t host_rotpk_id);
enum rse_rotpk_dm_mapping_t rse_dm_get_secure_debug_rotpk(void);
enum rse_rotpk_dm_mapping_t rse_dm_get_subplatform_rotpk(uint32_t subplatform_rotpk_id);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_ROTPK_MAPPING_H__ */
