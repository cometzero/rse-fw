/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stddef.h>
#include <assert.h>
#include "tfm_log.h"
#include "uart_stdout.h"

#if !defined(BL1_LOADER) && !defined(BL1_MAIN)
#include "fih.h"
#define TFM_ASSERT_PANIC() FIH_PANIC
#else
#define TFM_ASSERT_PANIC() do { while (1) {} } while (0)
#endif

#ifndef __ARMCC_VERSION
void __assert_func(const char *file, int line, const char *func, const char *reason)
{
    if (stdio_is_initialized()) {
        ERROR("Assertion failed: (%s), file %s, line %d\n", reason, file, line);
    }

    TFM_ASSERT_PANIC();
    __builtin_unreachable();
}
#else /* __ARMCC_VERSION */
void __assert_puts(const char *msg)
{
    if (stdio_is_initialized()) {
        ERROR("%s\n", msg);
    }

    TFM_ASSERT_PANIC();
    __builtin_unreachable();
}
#endif /* __ARMCC_VERSION */
