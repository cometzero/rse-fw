/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/* NOTE: This Apollo QVP RTL-only workaround keeps all NV counters in RAM so
 * runtime code avoids the failing OTP write/readback path on RTL.
 */

#include "tfm_plat_nv_counters.h"

#include "psa_manifest/pid.h"

#include <limits.h>
#include <stdbool.h>
#include <string.h>

#define NV_COUNTER_SIZE sizeof(uint32_t)

static uint32_t apollo_qvp_rtl_nv_counters[PLAT_NV_COUNTER_MAX];

static bool apollo_qvp_rtl_counter_is_valid(enum tfm_nv_counter_t counter_id)
{
    return (counter_id >= PLAT_NV_COUNTER_PS_0) &&
           (counter_id < PLAT_NV_COUNTER_MAX);
}

enum tfm_plat_err_t tfm_plat_init_nv_counter(void)
{
    memset(apollo_qvp_rtl_nv_counters, 0, sizeof(apollo_qvp_rtl_nv_counters));

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t tfm_plat_read_nv_counter(enum tfm_nv_counter_t counter_id,
                                             uint32_t size, uint8_t *val)
{
    uint32_t counter_value;

    if (size != NV_COUNTER_SIZE) {
        return TFM_PLAT_ERR_READ_NV_COUNTER_INVALID_COUNTER_SIZE;
    }

    if ((val == NULL) || !apollo_qvp_rtl_counter_is_valid(counter_id)) {
        return TFM_PLAT_ERR_READ_NV_COUNTER_UNSUPPORTED;
    }

    counter_value = apollo_qvp_rtl_nv_counters[counter_id];
    memcpy(val, &counter_value, sizeof(counter_value));

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t tfm_plat_set_nv_counter(enum tfm_nv_counter_t counter_id,
                                            uint32_t value)
{
    if (!apollo_qvp_rtl_counter_is_valid(counter_id)) {
        return TFM_PLAT_ERR_READ_NV_COUNTER_UNSUPPORTED;
    }

    if (value < apollo_qvp_rtl_nv_counters[counter_id]) {
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    apollo_qvp_rtl_nv_counters[counter_id] = value;

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t tfm_plat_increment_nv_counter(
                                           enum tfm_nv_counter_t counter_id)
{
    if (!apollo_qvp_rtl_counter_is_valid(counter_id)) {
        return TFM_PLAT_ERR_READ_NV_COUNTER_UNSUPPORTED;
    }

    if (apollo_qvp_rtl_nv_counters[counter_id] == UINT32_MAX) {
        return TFM_PLAT_ERR_MAX_VALUE;
    }

    apollo_qvp_rtl_nv_counters[counter_id]++;

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t tfm_plat_nv_counter_permissions_check(int32_t client_id,
                                                          enum tfm_nv_counter_t nv_counter_no,
                                                          bool is_read)
{
    (void)is_read;

#if defined(TFM_PARTITION_INTERNAL_TRUSTED_STORAGE) && !defined(INTERNAL_FLASH_AVAILABLE)
    if (nv_counter_no >= PLAT_NV_COUNTER_PS_0 && nv_counter_no <= PLAT_NV_COUNTER_PS_2) {
        if (client_id == TFM_SP_ITS) {
            return TFM_PLAT_ERR_SUCCESS;
        } else {
            return TFM_PLAT_ERR_UNSUPPORTED;
        }
    }
#elif defined(TFM_PARTITION_PROTECTED_STORAGE)
    if (nv_counter_no >= PLAT_NV_COUNTER_PS_0 && nv_counter_no <= PLAT_NV_COUNTER_PS_2) {
        if (client_id == TFM_SP_PS) {
            return TFM_PLAT_ERR_SUCCESS;
        } else {
            return TFM_PLAT_ERR_UNSUPPORTED;
        }
    }
#endif

    if (nv_counter_no >= PLAT_NV_COUNTER_HOST_0 &&
        nv_counter_no < PLAT_NV_COUNTER_HOST_MAX) {
        if (client_id < 0) {
            return TFM_PLAT_ERR_SUCCESS;
        } else {
            return TFM_PLAT_ERR_UNSUPPORTED;
        }
    }

    return TFM_PLAT_ERR_UNSUPPORTED;
}

enum tfm_plat_err_t tfm_plat_ns_counter_idx_to_nv_counter(uint32_t ns_counter_idx,
                                                          enum tfm_nv_counter_t *counter_id)
{
    if ((ns_counter_idx >= PLATFORM_NS_NV_COUNTERS) || (counter_id == NULL)) {
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    *counter_id = PLAT_NV_COUNTER_HOST_0 + ns_counter_idx;

    return TFM_PLAT_ERR_SUCCESS;
}
