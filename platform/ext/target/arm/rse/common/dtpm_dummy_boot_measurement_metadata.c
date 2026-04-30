/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#include "tfm_boot_measurement.h"

int init_pcr_index_for_boot_measurement(void)
{
    return 0;
}

int8_t get_pcr_index_for_boot_measurement(uint8_t slot)
{
    if (slot > 2) {
        return -1;
    }

    return 0;
}

int get_event_log_metadata_for_measurement_slot(uint8_t slot, event_log_metadata_t *event_log_metadata)
{
    return 0;
}
