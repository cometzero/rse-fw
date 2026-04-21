/*
 * Copyright (c) 2022, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __MEASURED_BOOT_UTILS_H__
#define __MEASURED_BOOT_UTILS_H__

#include <stddef.h>
#include <stdint.h>

#include "rse_boot_measurement.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Logs all the measurement parameters used to extend the requested slot.
 *
 * \param[in] index                      Slot number in which measurement is
 *                                       to be stored.
 * \param[in] metadata                   Pointer to \p metadata buffer.
 * \param[in] measurement                Pointer to \p measurement value buffer.
 * \param[in] lock_measurement           Flag requesting whether the
 *                                       measurement is to be locked.
 */
void log_extend_measurement(uint8_t index,
                            const struct rse_boot_measurement_metadata_t *metadata,
                            const struct rse_boot_measurement_value_t *measurement,
                            uint8_t lock_measurement);

#ifdef __cplusplus
}
#endif

#endif /* __MEASURED_BOOT_UTILS_H__ */
