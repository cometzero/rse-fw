/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */
#include <stdbool.h>
#include <stdint.h>

#include "test_framework.h"

#ifdef TEST_BL1_MAIN_CRYPTO
#include "bl1_main_crypto_tests.h"
#endif /* TEST_BL1_MAIN_CRYPTO */

#ifdef TEST_BL1_MAIN_RANDOM
#include "bl1_main_random_generation_tests.h"
#endif /* TEST_BL1_MAIN_RANDOM */

#ifdef TEST_BL1_MAIN_INTEGRATION
#include "bl1_main_integration_tests.h"
#endif /* TEST_BL1_MAIN_INTEGRATION */

#ifdef TFM_CODE_COVERAGE
#include "device_definition.h"
#include "lcm_drv.h"
#endif /* TFM_CODE_COVERAGE */

#if defined(EXTRA_BL1_MAIN_TEST_SUITE) && defined(TEST_BL1_MAIN_EXTRA)
#include "extra_bl1_main_tests.h"
#endif /* EXTRA_BL1_MAIN_TEST_SUITE && TEST_BL1_MAIN_EXTRA */

#if defined(EXTRA_BL1_MAIN_TEST_SUITE) && defined(TEST_BL1_MAIN_CAVP)
#include "test_cavp_target_shim.h"
#endif /* EXTRA_BL1_MAIN_TEST_SUITE && TEST_BL1_MAIN_CAVP */

static struct test_suite_t test_suites[] = {
#ifdef TEST_BL1_MAIN_CRYPTO
    {&register_testsuite_bl1_crypto_interface, 0, 0, 0},
#endif /* TEST_BL1_MAIN_CRYPTO */

#ifdef TEST_BL1_MAIN_RANDOM
    {&register_testsuite_bl1_random_generation_interface, 0, 0, 0},
#endif /* TEST_BL1_MAIN_RANDOM */

#ifdef TEST_BL1_MAIN_INTEGRATION
    {&register_testsuite_bl1_main_integration, 0, 0, 0},
#endif /* TEST_BL1_MAIN_INTEGRATION */

#if defined(EXTRA_BL1_MAIN_TEST_SUITE) && defined(TEST_BL1_MAIN_EXTRA)
    /* BL1 main extra test cases */
    {&register_testsuite_extra_bl1_main, 0, 0, 0},
#endif /* EXTRA_BL1_MAIN_TEST_SUITE && TEST_BL1_MAIN_EXTRA */

#if defined(EXTRA_BL1_MAIN_TEST_SUITE) && defined(TEST_BL1_MAIN_CAVP)
    {&register_testsuite_bl1_main_cavp, 0, 0, 0},
#endif /* EXTRA_BL1_MAIN_TEST_SUITE && TEST_BL1_MAIN_CAVP */

    /* End of test suites */
    {0, 0, 0, 0}
};

#if defined(EXTRA_BL1_MAIN_TEST_SUITE) && defined(TEST_BL1_MAIN_EXTRA)
/**
 * Get the extra BL1 main test suite entry.
 *
 * \return Extra BL1 main test suite entry, or the first suite entry if the
 *         extra suite is not present.
 */
static struct test_suite_t *get_extra_bl1_main_testsuite(void)
{
    uint32_t idx;

    for (idx = 0; test_suites[idx].freg != 0; idx++) {
        if (test_suites[idx].freg == register_testsuite_extra_bl1_main) {
            return &test_suites[idx];
        }
    }

    return test_suites;
}
#endif /* EXTRA_BL1_MAIN_TEST_SUITE && TEST_BL1_MAIN_EXTRA */

static bool should_run_generic_bl1_main_tests(void)
{
#ifdef TFM_CODE_COVERAGE
    enum lcm_tp_mode_t tp_mode;
    enum lcm_bool_t sp_enabled;
    enum lcm_lcs_t lcs;
    enum lcm_error_t lcm_err;

    lcm_err = lcm_get_tp_mode(&LCM_DEV_S, &tp_mode);
    if (lcm_err != LCM_ERROR_NONE) {
        return TEST_SUITE_ERR_TEST_FAILED;
    }

    lcm_err = lcm_get_sp_enabled(&LCM_DEV_S, &sp_enabled);
    if (lcm_err != LCM_ERROR_NONE) {
        return TEST_SUITE_ERR_TEST_FAILED;
    }

    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE) {
        return TEST_SUITE_ERR_TEST_FAILED;
    }

    /* If we are running with code coverage, we only need to execute each test once
     * for the coverage report to register it. Only run the generic TF-M BL1 tests
     * when in CM. Otherwise only run the extra RSE BL1_MAIN test suite which also
     * checks which LCS it is in before running specific tests
     */
    return (lcs == LCM_LCS_CM) && (tp_mode == RSE_TESTS_TP_MODE) && (sp_enabled == false);
#else /* !TFM_CODE_COVERAGE */
    return true;
#endif /* TFM_CODE_COVERAGE */
}

enum test_suite_err_t run_bl1_main_testsuite(void)
{
    if (should_run_generic_bl1_main_tests()) {
        return run_test("BL1_MAIN", test_suites);
    } else {
#if defined(EXTRA_BL1_MAIN_TEST_SUITE) && defined(TEST_BL1_MAIN_EXTRA)
        /* Start from extra BL1_MAIN suite */
        return run_test("BL1_MAIN", get_extra_bl1_main_testsuite());
#else
        return TEST_SUITE_ERR_NO_ERROR;
#endif /* EXTRA_BL1_MAIN_TEST_SUITE && TEST_BL1_MAIN_EXTRA */
    }
}
