/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stdbool.h>

#include "boot_hal.h"
#include "region_defs.h"
#include "uart_stdout.h"
#include "rse_bl1_main_helpers.h"

#ifdef TEST_BL1_LOADER
#include "bl1_loader_suites.h"
#endif /* TEST_BL1_LOADER */

#ifdef TEST_BL1_MAIN
#include "bl1_main_regression_suites.h"
#endif /* TEST_BL1_MAIN */

#if defined(TEST_BL1_1) && !defined(TEST_BL1_MAIN)
#include "bl1_1_suites.h"
#endif /* defined(TEST_BL1_1) && !defined(TEST_BL1_MAIN) */

#ifdef TEST_BL1_2
#include "bl1_2_suites.h"
#endif /* TEST_BL1_2 */

int main(void)
{
#ifdef TEST_BL1_MAIN
    int32_t rc;

    rc = rse_bl1_main_platform_init();
    if (rc != 0) {
        while (1) {
            __asm volatile("wfi");
        }
    }
#endif

    stdio_init();

#ifdef TEST_BL1_LOADER
    run_bl1_loader_testsuite();
#endif /* TEST_BL1_LOADER */
#ifdef TEST_BL1_MAIN
    run_bl1_main_testsuite();
#endif /* TEST_BL1_MAIN */
#if defined(TEST_BL1_1) && !defined(TEST_BL1_MAIN)
    run_bl1_1_testsuite();
#endif /* defined(TEST_BL1_1) && !defined(TEST_BL1_MAIN) */
#ifdef TEST_BL1_2
    run_bl1_2_testsuite();
#endif /* TEST_BL1_2 */

    while(1){
        __asm volatile("wfi");
    }
}
