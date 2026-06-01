/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __RSE_DEBUG_H__
#define __RSE_DEBUG_H__

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "tfm_plat_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Sentinel value marking a valid pending debug request in persistent
 *        data.
 */
#define RSE_DEBUG_REQUEST_COOKIE (0xD3B09C00)

/**
 * @brief Apply a pending runtime-originated debug request after reset.
 *
 * Reads the debug request from persistent data and applies the requested DCU
 * state when the request targets runtime-managed debug domains. High-value
 * debug requests are authenticated before they are applied. The stored request
 * is cleared after successful handling.
 *
 * @retval TFM_PLAT_ERR_SUCCESS No pending request was present, or the request
 *                              was handled successfully.
 * @retval Other values         An error was returned by the MAC verification or
 *                              DCU programming path.
 */
enum tfm_plat_err_t handle_debug_request_from_runtime(void);

/**
 * @brief Apply a pending early-boot RSE debug request after reset.
 *
 * Reads the debug request from persistent data and applies it during early
 * boot when the request targets RSE debug domains that must be enabled before
 * the normal runtime debug handling path. High-value debug requests are not
 * permitted through this path.
 *
 * @retval TFM_PLAT_ERR_SUCCESS No pending request was present, or the request
 *                              was handled successfully.
 * @retval Other values         An error was returned by the KMU or DCU
 *                              programming path, or the request was invalid
 *                              for early handling.
 */
enum tfm_plat_err_t handle_early_rse_debug_req(void);

/**
 * @brief Allow a sub-platform PAL to contribute default DCU enables.
 *
 * The hook receives an output vector that will be OR-ed into the current LCM
 * DCU baseline before a pending debug request is applied. Platforms that do
 * not need any override should leave the vector cleared and return success.
 *
 * @param[out] override Pointer to an LCM DCU vector with
 *                      `LCM_DCU_WIDTH_IN_BYTES` bytes.
 *
 * @retval TFM_PLAT_ERR_SUCCESS The override vector was produced successfully.
 * @retval Other values         The platform-specific hook failed.
 */
enum tfm_plat_err_t subplatform_override_debug_state(uint32_t *override);

/**
 * @brief Allow a sub-platform PAL to inspect the final DCU state.
 *
 * The hook receives the final DCU vector after the active request, LCM
 * baseline, and any platform override have been combined, immediately before
 * the final state is programmed into the LCM.
 *
 * @param[in] debug_vector Pointer to the final LCM DCU vector. The vector
 *                         contains `LCM_DCU_WIDTH_IN_BYTES` bytes.
 *
 * @retval TFM_PLAT_ERR_SUCCESS The hook completed successfully.
 * @retval Other values         The sub-platform-specific hook failed and the
 *                              LCM DCU state was not programmed.
 */
enum tfm_plat_err_t subplatform_pre_set_debug_state(const uint32_t *debug_vector);

/**
 * @brief Determine whether a debug request must be handled through the BL1
 *        reset flow.
 *
 * Requests which touch RSE debug domains, high-value debug domains, or any
 * other domains covered by the reset-required policy mask must be staged in
 * persistent data and applied by BL1 after reset instead of being applied
 * directly by runtime.
 *
 * @param[in] request Pointer to the requested DCU enable vector. The vector is
 *                    expected to contain LCM_DCU_WIDTH_IN_BYTES bytes
 *                    (LCM_DCU_WIDTH_IN_BYTES / sizeof(uint32_t) = 4 words).
 *
 * @retval true  The request must be handled through the reset path.
 * @retval false The request may be applied directly by runtime, subject to
 *               other runtime checks such as current DCU lock state.
 */
bool rse_debug_request_requires_reset(const uint32_t *request);

/**
 * @brief Stage a debug request in persistent data and reset the system.
 *
 * Stores the supplied debug vector for processing by the next boot stage. If
 * the request enables any high-value debug functionality, an authentication tag
 * is generated and stored alongside the request before reset is triggered.
 *
 * @param[in] request Pointer to the requested DCU enable vector. The vector is
 *                    expected to contain LCM_DCU_WIDTH_IN_BYTES bytes
 *                    (LCM_DCU_WIDTH_IN_BYTES / sizeof(uint32_t) = 4 words).
 *
 * @retval TFM_PLAT_ERR_SUCCESS Not expected to be returned because the platform
 *                              reset is triggered after staging the request.
 * @retval Other values         An error was returned while generating the MAC
 *                              tag for a high-value debug request.
 */
enum tfm_plat_err_t make_debug_request_and_reset(uint32_t *request);

/**
 * @brief Apply debug request in case reset is not needed
 *
 * Validate the request against the secure provisioning disable mask
 * and apply the debug signal.
 *
 * @param[in] request Pointer to the requested DCU enable vector. The vector is
 *                    expected to contain LCM_DCU_WIDTH_IN_BYTES bytes
 *                    (LCM_DCU_WIDTH_IN_BYTES / sizeof(uint32_t) = 4 words).
 *
 * @retval TFM_PLAT_ERR_SUCCESS on success, tfm_plat err_t otherwise.
 */
enum tfm_plat_err_t handle_debug_request_no_reset(uint32_t *request);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_DEBUG_H__ */
