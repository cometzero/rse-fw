/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef TEST_ROTPK_STUBS_H
#define TEST_ROTPK_STUBS_H

#include "rse_otp_layout.h"

#ifdef __cplusplus
extern "C" {
#endif

extern const struct rse_otp_cm_rotpk_area_t test_rotpk_cm_area;
extern const struct rse_otp_dm_rotpk_area_t test_rotpk_dm_area;

#ifdef __cplusplus
}
#endif

#endif /* TEST_ROTPK_STUBS_H */
