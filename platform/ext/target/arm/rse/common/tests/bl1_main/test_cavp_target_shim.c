/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "cavp_target_shim.h"
#include "rse_test_common.h"
#include "test_cavp_target_shim.h"

/**
 * \file
 *
 * Run the persistent CAVP target shim loop.
 *
 * This intentionally does not return during a CAVP session. The debugger-side
 * bridge drives requests through the shared-memory control block.
 */
static void test_bl1_main_cavp_target_shim(struct test_result_t *ret)
{
    cavp_target_shim_entrypoint();

    ret->val = TEST_FAILED;
}

static struct test_t tests[] = {
    {
        &test_bl1_main_cavp_target_shim,
        "RSE_BL1_MAIN_CAVP_TARGET_SHIM",
        "CAVP target shim shared-memory request loop",
    },
};

void register_testsuite_bl1_main_cavp(struct test_suite_t *p_test_suite)
{
    set_testsuite("RSE CAVP Target Shim", tests, ARRAY_SIZE(tests),
                  p_test_suite);
}
