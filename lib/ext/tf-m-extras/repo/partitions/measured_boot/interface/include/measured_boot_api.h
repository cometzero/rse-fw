/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/* This file describes the TFM Measured Boot API */

#ifndef __MEASURED_BOOT_API__
#define __MEASURED_BOOT_API__

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include "psa/error.h"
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
 * \retval #PSA_ERROR_PROGRAMMER_ERROR
 *         Fails to get caller id.
 * \retval #PSA_ERROR_INVALID_ARGUMENT
 *         When requested slot index is invalid.
 * \retval #PSA_ERROR_NOT_PERMITTED
 *         When Measurement is requested by unauthorised client.
 *         i.e. if client is not the owner of measurement OR
 *         measurement is not accessible to all.
 * \retval #PSA_ERROR_DOES_NOT_EXIST
 *         The requested slot is empty, does not contain a measurement.
 */
psa_status_t tfm_measured_boot_read_measurement(uint8_t index,
                                                struct rse_boot_measurement_t *measurement,
                                                bool *is_locked);

/**
 * \brief Extends and stores a measurement to the requested slot.
 *
 * \param[in] index                      Slot number in which measurement is
 *                                       to be stored.
 * \param[in] measurement                Pointer to \p measurement buffer.
 * \param[in] lock_measurement           Boolean flag requesting whether the
 *                                       measurement is to be locked.
 *
 * \retval #PSA_SUCCESS
 *         Success.
 * \retval #PSA_ERROR_INVALID_ARGUMENT
 *         The size of any argument is invalid OR
 *         Input Measurement value is NULL OR
 *         Input Signer ID is NULL OR
 *         Requested slot index is invalid.
 * \retval #PSA_ERROR_BAD_STATE
 *         Request to lock, when slot is already locked.
 * \retval #PSA_ERROR_NOT_PERMITTED
 *         When the requested slot is not accessible to the caller.
 *
 * \note   \p measurement_algo value must be a valid PSA hash algorithm
 *         identifier.
*/
psa_status_t tfm_measured_boot_extend_measurement(uint8_t index,
                                                  const struct rse_boot_measurement_t *measurement,
                                                  bool lock_measurement);

#ifdef __cplusplus
}
#endif

#endif /* __MEASURED_BOOT_API__ */
