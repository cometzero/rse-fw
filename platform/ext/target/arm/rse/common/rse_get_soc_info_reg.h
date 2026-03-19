/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_GET_SOC_INFO_REG_H__
#define __RSE_GET_SOC_INFO_REG_H__

#include <stdint.h>
#include "platform_error_codes.h"

#ifdef __cplusplus
extern "C" {
#endif

struct rse_implementation_id_t {
    uint16_t soc_id;
    uint8_t version;
    uint8_t step;
};

/**
 * \brief Retrieves the current value of the SoC information register.
 *
 * This function must be implemented by the platform. It reads the
 * platform-specific SOC_INFO_REG value, which may be used for device
 * attestation or identification purposes.
 *
 * \param[out] reg_val Pointer to a variable where the SOC_INFO_REG value will be stored.
 *
 * \return  Returns a tfm_plat_err_t indicating success or failure.
 */
enum tfm_plat_err_t rse_get_soc_info_reg(uint32_t *reg_val);

/**
 * \brief Populates implementation_id_t structure with `soc_id` , `version` & `step` bitfields from
 * SoC information register
 *
 * This function must be implemented by the platform. It reads the platform-specific SOC_INFO_REG
 * value and returns populated implementation_id_t structure.
 *
 * \param[out] impl_id Pointer to implementation_id_t structure to populate
 *
 * \return  Returns a tfm_plat_err_t indicating success or failure.
 */
enum tfm_plat_err_t
rse_get_implementation_id_from_soc_info_reg(struct rse_implementation_id_t *impl_id);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_GET_SOC_INFO_REG_H__ */
