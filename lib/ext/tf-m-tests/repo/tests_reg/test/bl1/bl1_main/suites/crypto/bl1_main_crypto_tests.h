/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef BL1_MAIN_CRYPTO_TESTS_H
#define BL1_MAIN_CRYPTO_TESTS_H

#include "test_framework.h"

#ifdef __cplusplus
extern "C" {
#endif

void register_testsuite_bl1_crypto_interface(struct test_suite_t *p_test_suite);

#ifdef __cplusplus
}
#endif

#endif /* BL1_MAIN_CRYPTO_TESTS_H */
