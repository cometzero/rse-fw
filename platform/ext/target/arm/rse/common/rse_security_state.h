/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_SECURITY_STATE_H__
#define __RSE_SECURITY_STATE_H__

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Checks whether the RSE is in a secure state.
 *
 * The RSE is considered secure when it is not in TCI TP mode and either the
 * lifecycle state is SE or secure provisioning is enabled.
 *
 * If the required LCM state cannot be read, this function conservatively
 * returns true.
 *
 * \return true if the RSE is in a secure state, false otherwise.
 */
bool rse_is_in_secure_state(void);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_SECURITY_STATE_H__ */
