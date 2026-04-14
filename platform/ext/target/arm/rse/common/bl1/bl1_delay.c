/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "bl1_delay.h"
#include <stdint.h>
#ifdef RSE_ENABLE_FIH_SW_DELAY
#include "rse_bl1_random.h"
#else
#include "kmu_drv.h"
#include "device_definition.h"
#endif /* RSE_ENABLE_FIH_SW_DELAY */

int bl1_random_delay_init(void)
{
    return 0;
}

static void lfsr_delay(void)
{
    /* TODO: To be implemented */
}

int bl1_random_delay(void)
{
#ifdef RSE_ENABLE_FIH_SW_DELAY
    uint64_t random;
    volatile uint32_t counter = 0;

    if (rse_bl1_random_generate_fast((uint8_t *)&random, sizeof(random))) {
        while (1) {
        }
    }

    /* Delays between 0 and 31 cycles to mimic the
     * same delays allowed by the KMU configured above
     */
    while (counter < ((uint32_t)random) & 0x1F) {
        counter++;
    }
#else
    if (kmu_random_delay(&KMU_DEV_S, KMU_DELAY_LIMIT_32_CYCLES) != KMU_ERROR_NONE) {
        lfsr_delay();
    }
#endif /* RSE_ENABLE_FIH_SW_DELAY */
    return 1;
}
