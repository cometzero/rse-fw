/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "boot_hal.h"
#include "fih.h"

/*
 * Default BL1_main image selection implementation.
 * Platforms that need custom policy should provide their own implementation
 * and disable this file in CMake via PLATFORM_DEFAULT_BL1_MAIN_IMAGE_SELECT.
 */
fih_int bl1_main_select_image(void)
{
    FIH_RET(0);
}

fih_int bl1_main_rollback_image(void)
{
    FIH_RET(0);
}
