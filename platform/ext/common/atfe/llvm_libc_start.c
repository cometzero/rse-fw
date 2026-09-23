/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <stddef.h>
#include <stdint.h>

extern const uint8_t __data_source[];
extern uint8_t __data_start[];
extern uint8_t __data_size[];
extern uint8_t __bss_start[];
extern uint8_t __bss_size[];

extern void __libc_init_array(void);
extern int main(void);

__attribute__((noreturn)) void _start(void)
{
    const uintptr_t data_size = (uintptr_t)__data_size;
    const uintptr_t bss_size = (uintptr_t)__bss_size;

    for (uintptr_t idx = 0; idx < data_size; ++idx) {
        __data_start[idx] = __data_source[idx];
    }

    for (uintptr_t idx = 0; idx < bss_size; ++idx) {
        __bss_start[idx] = 0;
    }

    __libc_init_array();
    (void)main();

    while (1) {
        __asm volatile("wfe");
    }
}
