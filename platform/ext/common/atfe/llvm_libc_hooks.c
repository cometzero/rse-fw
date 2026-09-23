/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <errno.h>
#include <stddef.h>
#include <stdint.h>

#include "uart_stdout.h"

#if !defined(__LLVM_LIBC__)
#error These platform hooks require LLVM libc.
#endif

#ifndef ENOSYS
#define ENOSYS 9942
#endif

typedef __PTRDIFF_TYPE__ tfm_llvmlibc_ssize_t;

struct __llvm_libc_stdio_cookie {
    int unused;
};

struct __llvm_libc_stdio_cookie __llvm_libc_stdin_cookie;
struct __llvm_libc_stdio_cookie __llvm_libc_stdout_cookie;
struct __llvm_libc_stdio_cookie __llvm_libc_stderr_cookie;

tfm_llvmlibc_ssize_t __llvm_libc_stdio_read(void *cookie,
                                             char *buf,
                                             size_t size)
{
    (void)cookie;
    (void)buf;
    (void)size;

    *__llvm_libc_errno() = ENOSYS;
    return -1;
}

tfm_llvmlibc_ssize_t __llvm_libc_stdio_write(void *cookie,
                                              const char *buf,
                                              size_t size)
{
    uint32_t write_size;

    (void)cookie;

    write_size = size > UINT32_MAX ? UINT32_MAX : (uint32_t)size;
    return (tfm_llvmlibc_ssize_t)stdio_output_string(buf, write_size);
}
