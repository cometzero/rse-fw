/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

/*
 * This file provides a placeholder (dummy) implementation of the
 * Safety Island MBIST trigger hook. It is intended for reference
 * or simulation use only, and does not perform actual fault detection.
 */

#include "bootutil/bootutil_log.h"
#include "cmsis_compiler.h"

#include <stdint.h>

__WEAK
int trigger_mbist_si(uintptr_t mapped_cub_base)
{
    (void)mapped_cub_base;

    BOOT_LOG_INF("BL2: SI MBIST trigger");

    return 0;
}
