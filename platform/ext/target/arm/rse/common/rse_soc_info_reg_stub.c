/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <endian.h>

#include "rse_get_soc_info_reg.h"

/* This is a stub implementation */
enum tfm_plat_err_t
rse_get_implementation_id_from_soc_info_reg(struct rse_implementation_id_t *impl_id)
{
    enum tfm_plat_err_t status;
    uint32_t reg_val;

    status = rse_get_soc_info_reg(&reg_val);
    if (status != TFM_PLAT_ERR_SUCCESS) {
        return status;
    }

    impl_id->version = (reg_val >> 0) & 0xF;
    impl_id->step = (reg_val >> 4) & 0xF;
    impl_id->soc_id = (reg_val >> 16) & 0xFFFF;

    return TFM_PLAT_ERR_SUCCESS;
}

/* This is a stub implementation */
enum tfm_plat_err_t rse_get_soc_info_reg(uint32_t *reg_val)
{
    if (reg_val == NULL) {
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    *reg_val = 0xDEADBEEF;

    return TFM_PLAT_ERR_SUCCESS;
}

