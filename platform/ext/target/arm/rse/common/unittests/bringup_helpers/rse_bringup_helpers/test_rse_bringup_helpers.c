/*
 * Copyright (c) 2024, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stdlib.h>
#include <string.h>

#include "rse_bringup_helpers.h"

#include "mock_rse_bringup_helpers_hal.h"
#include "mock_gpio_pl061_drv.h"
#include "mock_boot_hal.h"

#include "unity.h"

static pl061_regblk_t pl061_regblk;
pl061_regblk_t *const GPIO0_DEV_S = (pl061_regblk_t *)&pl061_regblk;

struct boot_arm_vector_table vector_tables[2] = {
    {0x00000000, VM0_VECTOR_TABLE_RESET }, /* VM0 Vector Table */
    {0x00000000, QSPI_VECTOR_TABLE_RESET}, /* QSPI Vector Table */
};

TEST_CASE(0, DEFAULT_VECTOR_TABLE_RESET)
TEST_CASE(1, VM0_VECTOR_TABLE_RESET)
TEST_CASE(2, QSPI_VECTOR_TABLE_RESET)
TEST_CASE(3, QSPI_VECTOR_TABLE_RESET)
void test_rse_run_bringup_helpers_if_requested(uint8_t gpio_pins_value, uintptr_t vector_table_gpio)
{
    struct boot_arm_vector_table *vm0_exec_address;
    uint32_t pins_offset = 0;
    size_t qspi_exec_size = sizeof(vector_tables[1]);

    vm0_exec_address = (gpio_pins_value >= 2) ? &vector_tables[1] : &vector_tables[0];

    /* Prepare */
    rse_bringup_helpers_hal_get_gpio_device_IgnoreAndReturn(GPIO0_DEV_S);
    rse_bringup_helpers_hal_get_pins_offset_IgnoreAndReturn(pins_offset);
    GPIO0_DEV_S->gpiodata[UINT8_MAX] = gpio_pins_value;

    if (gpio_pins_value == 1) {
        rse_bringup_helpers_hal_get_vm0_exec_address_ExpectAndReturn(vm0_exec_address);
        boot_jump_to_next_image_Expect(vector_table_gpio);
    } else if (gpio_pins_value == 2 || gpio_pins_value == 3) {
        rse_bringup_helpers_hal_get_vm0_exec_address_ExpectAndReturn(vm0_exec_address);
        rse_bringup_helpers_hal_get_qspi_exec_size_ExpectAndReturn(qspi_exec_size);
        rse_bringup_helpers_hal_flash_read_ExpectAndReturn(
            gpio_pins_value == 3, 0, (uint8_t *)vm0_exec_address, qspi_exec_size, true);
        boot_jump_to_next_image_Expect(vector_table_gpio);
    }

    /* Act */
    rse_run_bringup_helpers_if_requested();
}
