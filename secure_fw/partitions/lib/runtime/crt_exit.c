/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#include "psa/service.h"

__attribute__((noreturn)) void _exit(int code)
{
    (void)code;

    psa_panic();
}

__attribute__((noreturn)) void exit(int code)
{
    _exit(code);
}
