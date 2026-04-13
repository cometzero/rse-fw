/*
 * Copyright (c) 2023-2024, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "rse_bringup_helpers.h"

#include "rse_bringup_helpers_hal.h"
#include "boot_hal.h"
#include "gpio_pl061_drv.h"
#include <stddef.h>
#include <stdint.h>

static uint8_t get_gpio_mode(void)
{
    return (pl061_get_gpio(rse_bringup_helpers_hal_get_gpio_device(), UINT8_MAX) >>
            rse_bringup_helpers_hal_get_pins_offset()) &
           0b11;
}

static void boot_address(struct boot_arm_vector_table *vt)
{
    /* Clang at O0, stores variables on the stack with SP relative addressing.
     * When manually set the SP th)en the place of reset vector is lost.
     * Static variables are stored in 'data' or 'bss' section, change of SP has
     * no effect on them.
     */
    static struct boot_arm_vector_table *vt_cpy;

    vt_cpy = vt;

    /* Restore the Main Stack Pointer Limit register's reset value
     * before passing execution to runtime firmware to make the
     * bootloader transparent to it.
     */
    __set_MSPLIM(0);

    __set_MSP(vt_cpy->msp);
    __DSB();
    __ISB();

    boot_jump_to_next_image(vt_cpy->reset);
}

__NO_RETURN static void bringup_helpers_halt(void)
{
    while (1) {
    }
}

void rse_run_bringup_helpers_if_requested(void)
{
    uint8_t gpio_mode = get_gpio_mode();
    void *exec_address;
    size_t exec_size;

    switch (gpio_mode) {
    case 1:
        exec_address = rse_bringup_helpers_hal_get_vm0_exec_address();
        boot_address(exec_address);
        return;
    case 2:
    case 3:
        exec_address = rse_bringup_helpers_hal_get_vm0_exec_address();
        exec_size = rse_bringup_helpers_hal_get_qspi_exec_size();

        if (!rse_bringup_helpers_hal_flash_read(gpio_mode == 3, 0, exec_address, exec_size)) {
            bringup_helpers_halt();
        }

        boot_address(exec_address);
        return;
    default:
        return;
    }
}
