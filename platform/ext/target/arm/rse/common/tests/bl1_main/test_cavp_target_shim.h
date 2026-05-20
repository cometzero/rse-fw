/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __TEST_CAVP_TARGET_SHIM_H__
#define __TEST_CAVP_TARGET_SHIM_H__

#include <stdint.h>

#include "test_framework.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Register the CAVP target shim BL1 main test suite.
 *
 * \param[out] p_test_suite  Test suite to register.
 */
void register_testsuite_bl1_main_cavp(struct test_suite_t *p_test_suite);

#ifdef __cplusplus
}
#endif

#endif /* __TEST_CAVP_TARGET_SHIM_H__ */
