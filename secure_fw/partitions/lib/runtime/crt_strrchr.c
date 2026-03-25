/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 */

#include <stddef.h>

char *strrchr(const char *s, int c)
{
    const char *last = NULL;
    char ch = (char)c;

    do {
        if (*s == ch) {
            last = s;
        }
    } while (*s++);

    return (char *)last;
}
