/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "test_framework.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#define TEST_LOG_COLOR(COLOR, ...)   \
    do {                             \
        TEST_LOG("\33[%dm", COLOR);  \
        TEST_LOG(__VA_ARGS__);       \
        TEST_LOG("\33[%dm", DEFAULT);\
    } while (0)

static void test_failed(const struct test_result_t *ret, const char *name)
{
    if (ret->info_msg != 0) {
        TEST_LOG("  %s", ret->info_msg);
        if (ret->filename != 0) {
            TEST_LOG_COLOR(RED, " (Failed at %s:%d)", ret->filename, ret->line);
            TEST_LOG("\n");
        }
    } else {
        if (ret->filename != 0) {
            TEST_LOG_COLOR(RED, "  Failed at %s:%d", ret->filename, ret->line);
            TEST_LOG("\n");
        }
    }

    TEST_LOG_COLOR(RED, "  TEST: %s - FAILED!", name);
    TEST_LOG("\n");
}

static void print_error(const char *err_msg)
{
    TEST_LOG_COLOR(RED, "Error ( %s )", err_msg);
    TEST_LOG("\n");
}

const char *test_err_to_str(enum test_suite_err_t err)
{
    switch (err) {
    case TEST_SUITE_ERR_NO_ERROR:
        return "TEST_SUITE_ERR_NO_ERROR";
    case TEST_SUITE_ERR_INVALID_DATA:
        return "TEST_SUITE_ERR_INVALID_DATA";
    case TEST_SUITE_ERR_INVALID_TEST_DATA:
        return "TEST_SUITE_ERR_INVALID_TEST_DATA";
    case TEST_SUITE_ERR_TEST_FAILED:
        return "TEST_SUITE_ERR_TEST_FAILED";
    /* default:  The default is not defined intentionally to force the
     *           compiler to check that all the enumeration values are
     *           covered in the switch.
     */
    }

    return NULL;
}

enum test_suite_err_t run_test(const char *suite_type, struct test_suite_t test_suites[])
{
    uint32_t i;
    enum test_suite_err_t retval = TEST_SUITE_ERR_NO_ERROR;

    TEST_LOG("\n");
    TEST_LOG_COLOR(YELLOW, "#### Execute test suites for the %s area ####",
                   suite_type);
    TEST_LOG("\n");

    /* Executes test suites */
    for (i = 0; test_suites[i].freg != NULL; i++) {
        retval = run_testsuite(&test_suites[i]);
        if (retval != TEST_SUITE_ERR_NO_ERROR) {
            /* End function execution */
            return retval;
        }
    }

    /* Prints test suites summary */
    TEST_LOG("\n");
    TEST_LOG_COLOR(YELLOW, "*** %s test suites summary ***", suite_type);
    TEST_LOG("\n");
    for (i = 0; test_suites[i].freg != NULL; i++) {
        TEST_LOG("Test suite '%s' has", test_suites[i].name);
        if (test_suites[i].val == TEST_PASSED) {
            TEST_LOG_COLOR(GREEN, " PASSED");
        } else {
            TEST_LOG_COLOR(RED, " FAILED");
            retval = TEST_SUITE_ERR_TEST_FAILED;
        }
        TEST_LOG("\n");
    }

    TEST_LOG("\n");
    TEST_LOG_COLOR(YELLOW, "*** End of %s test suites ***", suite_type);
    TEST_LOG("\n");

    return retval;
}

enum test_suite_err_t set_testsuite(const char *name,
                                    struct test_t *test_list, uint32_t size,
                                    struct test_suite_t *p_ts)
{
    if (p_ts == 0) {
        print_error("TEST_SUITE_ERR_INVALID_DATA!");
        return TEST_SUITE_ERR_INVALID_DATA;
    }

    p_ts->name = name;
    p_ts->test_list = test_list;
    p_ts->list_size = size;

    return TEST_SUITE_ERR_NO_ERROR;
}

void set_test_failed(const char *info_msg, const char *filename, uint32_t line,
                     struct test_result_t *ret)
{
    if (ret == 0) {
        print_error("TEST_SUITE_ERR_INVALID_TEST_DATA!");
        return;
    }

    ret->val = TEST_FAILED;
    ret->info_msg = info_msg;
    ret->filename = filename;
    ret->line = line;
}

enum test_suite_err_t run_testsuite(struct test_suite_t *test_suite)
{
    uint32_t failed_tests = 0;
    uint32_t skipped_tests = 0;
    uint32_t i;
    struct test_t *p_test;
    /* Suppress false positive IAR warning Pe188 (enumerated type mixed with another type) */
#if defined(__ICCARM__)
#pragma diag_suppress = Pe188
#endif
    struct test_result_t ret = {0};
#if defined(__ICCARM__)
#pragma diag_default = Pe188
#endif

    if (test_suite == 0 || test_suite->freg == 0) {
        print_error("TEST_SUITE_ERR_INVALID_DATA!");
        return TEST_SUITE_ERR_INVALID_DATA;
    }

    /* Sets test suite parameters */
    test_suite->freg(test_suite);
    if (test_suite->name == 0 || test_suite->list_size == 0) {
        print_error("TEST_SUITE_ERR_INVALID_DATA!");
        return TEST_SUITE_ERR_INVALID_DATA;
    }

    TEST_LOG_COLOR(YELLOW, "Running Test Suite %s...", test_suite->name);
    TEST_LOG("\n");

    /* Sets pointer to the first test */
    p_test = test_suite->test_list;

    for (i = 0; i < test_suite->list_size; i++) {

        if (p_test->test == 0 || p_test->name == 0) {
            print_error("TEST_SUITE_ERR_INVALID_TEST_DATA!");
            return TEST_SUITE_ERR_INVALID_TEST_DATA;
        }

        TEST_LOG("> Executing '%s' \n  Description: '%s'\n",
                 p_test->name, p_test->desc);

        /* Sets the default value before the test */
        ret.val = TEST_PASSED;

        /* Executes the test */
        p_test->test(&ret);
        if (ret.val == TEST_FAILED) {
            test_failed(&ret, p_test->name);
            failed_tests++;
        } else if (ret.val == TEST_SKIPPED) {
            TEST_LOG("  TEST: %s - SKIPPED!\n", p_test->name);
            skipped_tests++;
        } else {
            TEST_LOG_COLOR(GREEN, "  TEST: %s - PASSED!", p_test->name);
            TEST_LOG("\n");
        }

        /* Sets pointer to the next test */
        p_test++;
    }

    if (failed_tests != 0) {
        TEST_LOG("Number of failed tests: %d of %d\n",
                 failed_tests, test_suite->list_size);
    }
    if (skipped_tests != 0) {
        TEST_LOG("Number of skipped tests: %d of %d\n",
                 skipped_tests, test_suite->list_size);
    }

    if (failed_tests == 0) {
        TEST_LOG_COLOR(GREEN, "TESTSUITE PASSED!");
        TEST_LOG("\n");
        test_suite->val = TEST_PASSED;
    } else {
        TEST_LOG_COLOR(RED, "TESTSUITE FAILED!");
        TEST_LOG("\n");
        test_suite->val = TEST_FAILED;
    }

    return TEST_SUITE_ERR_NO_ERROR;
}
