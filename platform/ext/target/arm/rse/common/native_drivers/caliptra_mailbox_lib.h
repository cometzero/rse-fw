/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __CALIPTRA_MAILBOX_LIB_H__
#define __CALIPTRA_MAILBOX_LIB_H__

#include <stddef.h>
#include <stdint.h>

#include "caliptra_drv.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Caliptra measurement size is fixed at SHA-384 */
#define CALIPTRA_HASH_SIZE (48)

/**
 * \brief Caliptra error extension
 */
enum caliptra_mailbox_error_t {
    /* enum caliptra_error_t resides here */

    /* Free-to-use range of errors for above layers */
    CALIPTRA_ERROR_MAILBOX_FIPS_ERROR = CALIPTRA_ERROR_EXTENSION_RANGE_START,
    CALIPTRA_ERROR_MAILBOX_DPE_ERROR,

    CALIPTRA_ERROR_MAILBOX_MAX = UINT32_MAX
};

/*
 * \brief Provides interface to the STASH_MEASUREMENT command of Caliptra
 *
 * \param[in] dev                Pointer to Caliptra device structure
 * \param[in] metadata           Metadata associated with the measurement
 * \param[in] measurement        Measurement hash to be stashed
 * \param[in] measurement_size   Size of the measurement buffer
 * \param[in] context            Context hash associated with the measurement
 * \param[in] context_size       Size of the context buffer
 * \param[in] svn                Security Version Number associated with the measurement
 *
 * \return CALIPTRA_ERROR_NONE on success,
 *         otherwise an appropriate caliptra_mailbox_error_t error code.
 */
enum caliptra_mailbox_error_t caliptra_stash_measurement(struct caliptra_dev_t *dev,
                                                         uint32_t metadata,
                                                         const uint8_t *measurement,
                                                         size_t measurement_size,
                                                         const uint8_t *context,
                                                         size_t context_size,
                                                         uint32_t svn);

#ifdef __cplusplus
}
#endif

#endif /* __CALIPTRA_MAILBOX_LIB_H__ */
