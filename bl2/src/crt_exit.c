/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

__attribute__((noreturn)) void _exit(int code)
{
    (void)code;

    while (1)
        ;
}
