/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "boot_hal.h"
#include "image.h"

/*
 * Default BL1_main image selection implementation.
 * Platforms that need custom policy should provide their own implementation
 * and disable this file in CMake via PLATFORM_DEFAULT_BL1_MAIN_IMAGE_SELECT.
 */
uint32_t bl1_main_select_image(void)
{
    return 0;
}

uint32_t bl1_main_rollback_image(void)
{
    return 1;
}
