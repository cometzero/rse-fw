/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __RSE_SOC_UID_H__
#define __RSE_SOC_UID_H__

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "tfm_plat_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Checks if the SoC UID has already been generated.
 *
 * This function determines whether a unique identifier (UID) for the SoC
 * has been previously generated and stored in OTP.
 *
 * \param[out] generated  Set to true when a UID already exists in OTP.
 *
 * \retval TFM_PLAT_ERR_SUCCESS                         The check completed
 *                                                     successfully.
 * \retval TFM_PLAT_ERR_SOC_UID_IS_GENERATED_NOT_SUPPORTED
 *                                                     UID storage is not
 *                                                     supported on this SoC.
 * \retval Other platform-specific errors.
 */
enum tfm_plat_err_t rse_soc_uid_is_generated(bool *generated);

/**
 * \brief Generates a unique identifier (UID) for the SoC.
 *
 * This function generates and writes a unique identifier for
 * for the SoC to the OTP. It should only be called once.
 *
 * \retval TFM_PLAT_ERR_SUCCESS                       The UID was generated.
 * \retval TFM_PLAT_ERR_SOC_UID_GENERATE_ALREADY_GENERATED
 *                                                    A UID is already
 *                                                    present.
 * \retval TFM_PLAT_ERR_SOC_UID_GENERATE_NOT_SUPPORTED
 *                                                    UID generation is not
 *                                                    supported.
 * \retval Other values                               An error occurred.
 */
enum tfm_plat_err_t rse_generate_soc_uid(void);

/**
 * \brief Stage SoC UID generation so it is performed after a reset in secure
 *        provisioning mode.
 *
 * If the SoC UID is already generated or not supported, the corresponding
 * status is returned immediately and no reset is requested. Otherwise a
 * retained request flag is set and the platform is reset with secure
 * provisioning enabled.
 *
 * \retval TFM_PLAT_ERR_SUCCESS                   Not expected to be returned because a reset is
 *                                                triggered after staging the request.
 * \retval TFM_PLAT_ERR_SOC_UID_REQUEST_AFTER_RESET_ALREADY_GENERATED
 *                                                The UID is already present.
 * \retval TFM_PLAT_ERR_SOC_UID_REQUEST_AFTER_RESET_NOT_SUPPORTED
 *                                                UID generation is not
 *                                                supported.
 * \retval Other values                           An error occurred while
 *                                                preparing the reset.
 */
enum tfm_plat_err_t rse_request_soc_uid_generation_after_reset(void);

/**
 * \brief Consume any retained SoC UID generation request from before the
 *        current reset.
 *
 * If a request is pending, the retained request is cleared and SoC UID
 * generation is performed. A stale request with an already-generated SoC UID
 * is treated as success.
 *
 * \retval TFM_PLAT_ERR_SUCCESS No request was pending, or the pending request
 *                              was handled successfully.
 * \retval Other values         SoC UID generation failed.
 */
enum tfm_plat_err_t rse_handle_soc_uid_generation_after_reset(void);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_SOC_UID_H__ */
