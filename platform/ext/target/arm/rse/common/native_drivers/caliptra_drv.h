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
    CALIPTRA_ERROR_SS_NOT_POPULATED = CALIPTRA_ERROR_BASE,
    CALIPTRA_ERROR_FATAL_ERROR,
    CALIPTRA_ERROR_INVALID_ARGUMENT,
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

#ifdef __cplusplus
}
#endif

#endif /* __CALIPTRA_DRV_H__ */
