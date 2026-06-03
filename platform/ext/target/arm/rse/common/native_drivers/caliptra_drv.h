/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __CALIPTRA_DRV_H__
#define __CALIPTRA_DRV_H__

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if TFM_UNIQUE_ERROR_CODES == 1
#include "error_codes_mapping.h"
#else
#define CALIPTRA_ERROR_BASE 0x1u
#endif /* TFM_UNIQUE_ERROR_CODES */

/**
 * \brief Caliptra error enumeration types
 */
enum caliptra_error_t {
    CALIPTRA_ERROR_NONE = 0x0u,
    CALIPTRA_ERROR_SEND_CMD_NOT_INITIALIZED = CALIPTRA_ERROR_BASE,
    CALIPTRA_ERROR_SEND_CMD_INVALID_ARGUMENT,
    CALIPTRA_ERROR_INIT_TIMEOUT,
    CALIPTRA_ERROR_INIT_INVALID_ARGUMENT,
    CALIPTRA_ERROR_ISAVAILABLE_INVALID_ARGUMENT,

    /* Mailbox errors */
    CALIPTRA_ERROR_MAILBOX_LOCKED,
    CALIPTRA_ERROR_MAILBOX_BUSY,
    CALIPTRA_ERROR_MAILBOX_INSUFFICIENT_BUFFER,
    CALIPTRA_ERROR_MAILBOX_SEND_CMD_MALFORMED_RESPONSE,
    CALIPTRA_ERROR_MAILBOX_SEND_CMD_WRONG_CHECKSUM,
    CALIPTRA_ERROR_MAILBOX_SEND_CMD_WRITE_COMMAND_TIMEOUT,
    CALIPTRA_ERROR_MAILBOX_SEND_CMD_WRITE_DLEN_TIMEOUT,
    CALIPTRA_ERROR_MAILBOX_SEND_CMD_WRITE_EXECUTE_TIMEOUT,
    CALIPTRA_ERROR_MAILBOX_SEND_CMD_FORCED_UNLOCK_TIMEOUT,
    CALIPTRA_ERROR_MAILBOX_UNEXPECTED,
    CALIPTRA_ERROR_MAILBOX_FAILED_COMMAND,
    CALIPTRA_ERROR_STASH_MEASUREMENT_INVALID_ARGUMENT,

    /* Range to extend errors in above layers */
    CALIPTRA_ERROR_EXTENSION_RANGE_START,

    CALIPTRA_ERROR_FORCE_UINT_SIZE = UINT_MAX,
};

/**
 * \brief Caliptra device configuration structure
 */
struct caliptra_dev_cfg_t {
    const uintptr_t                 core_base;       /*!< Caliptra Core base address */
    const uintptr_t                 ss_base;         /*!< Caliptra Subsystem base address */
};

/**
 * \brief Caliptra device structure
 */
struct caliptra_dev_t {
    const struct caliptra_dev_cfg_t *const cfg;      /*!< Caliptra configuration */
    bool is_initialized;                             /*!< Caliptra initialized flag */
};

/*
 * \brief Returns whether Caliptra is available and SKU is enabled
 *
 * \param[in] caliptra_dev     Pointer to Caliptra device structure
 * \param[out] is_enabled      Whether SKUs are enabled or not
 *
 * \return CALIPTRA_ERROR_NONE on successful request,
 *         otherwise an appropriate error code.
 */
enum caliptra_error_t caliptra_is_available(struct caliptra_dev_t *caliptra_dev, bool *is_enabled);

/*
 * \brief Returns whether Caliptra is initialized or not
 *
 * \param[in] caliptra_dev     Pointer to Caliptra device structure
 *
 * \return True if Caliptra is initialized false in other cases.
 */
bool caliptra_is_initialized(struct caliptra_dev_t *caliptra_dev);

/*
 * \brief Initialize and kickstart the Caliptra subsystem.
 *
 * \param[in] caliptra_dev     Pointer to Caliptra device structure
 *
 * \return CALIPTRA_ERROR_NONE on successful initialization,
 *         otherwise an appropriate error code.
 *
 * \note On success, dev->is_initialized is set to true.
 */
enum caliptra_error_t caliptra_init(struct caliptra_dev_t *caliptra_dev);

/*
 * \brief Send mailbox command to Caliptra and read/validate the response
 *
 * \param[in]    dev          Caliptra device handle
 * \param[in]    cmd          Mailbox command identifier to send
 * \param[in]    datain       Pointer to request payload bytes
 * \param[in]    datain_len   Number of request payload bytes (excluding the checksum word)
 * \param[out]   dataout      Pointer to response payload buffer
 * \param[inout] dataout_len  On input: size of dataout in bytes.
 *                            On output (DATA_READY): number of response payload bytes read
 *                            excluding checksum.
 *
 * \return CALIPTRA_ERROR_NONE on successful initialization,
 *         otherwise an appropriate error code.
 */
enum caliptra_error_t caliptra_mailbox_send_cmd(struct caliptra_dev_t *dev,
                                                uint32_t cmd, uint8_t *datain, size_t datain_len,
                                                uint8_t *dataout, size_t *dataout_len);

#ifdef __cplusplus
}
#endif

#endif /* __CALIPTRA_DRV_H__ */
