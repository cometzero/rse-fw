/*
 * Copyright (c) 2022, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __MEASURED_BOOT_H__
#define __MEASURED_BOOT_H__

#include "psa/error.h"
#include <stddef.h>
#include <stdint.h>
#include "rse_boot_measurement.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Retrieves a measurement from the requested slot.
 *
 * \param[in]  index                     Slot number from which measurement is
 *                                       to be retrieved.
 * \param[out] measurement               Pointer to \p measurement buffer.
 * \param[out] is_locked                 Pointer to lock status of requested
 *                                       measurement slot.
 *
 * \retval #PSA_SUCCESS
 *         Success.
 * \retval #PSA_ERROR_INVALID_ARGUMENT
 *         The size of at least one of the output buffers is incorrect.
 * \retval #PSA_ERROR_NOT_PERMITTED
 *         When the requested slot is not accessible to the caller.
 * \retval #PSA_ERROR_DOES_NOT_EXIST
 *         The requested slot is empty, does not contain a measurement.
 */
psa_status_t measured_boot_read_measurement(uint8_t index,
                                            struct rse_boot_measurement_t *measurement,
                                            uint8_t *is_locked);

/**
 * \brief Extends and stores a measurement to the requested slot.
 *
 * \param[in] index                      Slot number in which measurement is
 *                                       to be stored.
 * \param[in] metadata                   Pointer to \p metadata buffer.
 * \param[in] measurement                Pointer to \p measurement value buffer.
 * \param[in] lock_measurement           Flag requesting whether the
 *                                       measurement is to be locked.
 *
 * \retval #PSA_SUCCESS
 *         Success.
 * \retval #PSA_ERROR_BAD_STATE
 *         Request to lock, when slot is already locked.
 * \retval #PSA_ERROR_NOT_PERMITTED
 *         When the requested slot is not accessible to the caller.
 */
psa_status_t measured_boot_extend_measurement(uint8_t index,
                                              const struct rse_boot_measurement_metadata_t *metadata,
                                              const struct rse_boot_measurement_value_t *measurement,
                                              uint8_t lock_measurement);

/**
 * \brief Initialise all measurements & related metadata
 *
 */
void initialise_all_measurements(void);

/**
 * \brief Collect and store every measurement from the shared memory.
 *
 * \return Returns values as specified by the \ref psa_status_t
 */
psa_status_t collect_shared_measurements(void);

#ifdef __cplusplus
}
#endif

#endif /* __MEASURED_BOOT_H__ */
