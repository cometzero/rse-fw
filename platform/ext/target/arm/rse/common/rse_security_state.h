/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_SECURITY_STATE_H__
#define __RSE_SECURITY_STATE_H__

#include <stdbool.h>
#include "tfm_plat_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

#define RSE_SECURE_BOOT_PROPERTIES_SBE_ENABLE_MASK (1U << 0)

/**
 * \brief Checks whether the RSE is in a secure state.
 *
 * The RSE is considered secure when it is in PCI TP mode, is in SE or has
 * secure provisioning enabled, RSE debug is not enabled, and software has not
 * explicitly transitioned it into insecure state.
 *
 * \param[out] secure_state  Set to true if the RSE is in a secure state, false
 *                           otherwise.
 *
 * \return TFM_PLAT_ERR_SUCCESS on success, otherwise an error from the
 *         underlying LCM accessors.
 */
enum tfm_plat_err_t rse_is_in_secure_state(bool *secure_state);

/**
 * \brief Checks whether image verification should use zero-security ROTPKs.
 *
 * This is driven by the secure boot policy rather than by the broader secure
 * state. Secure provisioning always forces trusted/production ROTPK use.
 *
 * \param[out] use_test_rotpks  Set to true when zero-security/test ROTPKs
 *                              should be used, false for production ROTPKs.
 *
 * \return TFM_PLAT_ERR_SUCCESS on success, otherwise an error from the
 *         underlying LCM accessors.
 */
enum tfm_plat_err_t rse_should_use_test_rotpks(bool *use_test_rotpks);

/**
 * \brief Enter insecure state in software.
 *
 * Invalidates hardware-backed keys if needed and records the transition for
 * the current boot.
 *
 * \return TFM_PLAT_ERR_SUCCESS on success, otherwise an error from the
 *         underlying LCM/KMU accessors.
 */
enum tfm_plat_err_t rse_enter_insecure_state(void);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_SECURITY_STATE_H__ */
