/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

/**
 * \file rse_bootloader_service_api.h
 * \brief Client API for the RSE bootloader service.
 */
#ifndef __RSE_BOOTLOADER_SERVICE_API_H__
#define __RSE_BOOTLOADER_SERVICE_API_H__

#include <stdbool.h>
#include <stdint.h>
#include "psa/client.h"
#include "uuid.h"
#include "rse_boot_measurement.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Client-visible error codes for bootloader service calls.
 */
enum rse_bootloader_error_t {
    RSE_BOOTLOADER_ERROR_SUCCESS = 0,
    RSE_BOOTLOADER_ERROR_INTERNAL_ERROR,
    RSE_BOOTLOADER_ERROR_INVALID_INPUT,
    RSE_BOOTLOADER_ERROR_IMAGE_LIST_LOAD_FAILED,
    RSE_BOOTLOADER_ERROR_PRE_LOAD_HOOK_FAILED,
    RSE_BOOTLOADER_ERROR_GET_FLASH_PARAMS_FAILED,
    RSE_BOOTLOADER_ERROR_IMAGE_LOAD_FAILED,
    RSE_BOOTLOADER_ERROR_POST_LOAD_HOOK_FAILED,

    _RSE_BOOTLOADER_ERROR_PAD = UINT32_MAX
};

/* docs_anchor:rse_bootloader_load_image_decl_docs:start */
/**
 * \brief Load an image identified by UUID.
 *
 * \details The caller provides a buffer for any boot measurements produced
 *          while the image is loaded and verified.
 *
 * \param[in] uuid Image UUID.
 * \param[out] boot_measurement Buffer for boot measurement records.
 * \param[in] boot_measurement_len Size of the boot measurement buffer.
 * \param[out] boot_measurement_size Actual size written into the measurement buffer.
 *
 * \return A \ref rse_bootloader_error_t status code.
 */
enum rse_bootloader_error_t
rse_bootloader_load_image(uuid_t uuid, struct rse_boot_measurement_t *boot_measurement,
                          uint32_t boot_measurement_len, uint32_t *boot_measurement_size);
/* docs_anchor:rse_bootloader_load_image_decl_docs:end */

/* docs_anchor:rse_bootloader_load_image_from_buffer_decl_docs:start */
/**
 * \brief Load an image from a buffer and return boot measurements.
 *
 * \details This variant lets the caller provide the image bytes directly while
 *          still identifying the image by UUID for any platform-specific
 *          pre-load and post-load handling.
 *
 * \param[in] image Pointer to the image buffer.
 * \param[in] image_len Size of the image buffer.
 * \param[in] uuid Image UUID.
 * \param[out] boot_measurement Buffer for boot measurement records.
 * \param[in] boot_measurement_len Size of the boot measurement buffer.
 * \param[out] boot_measurement_size Actual size written into the measurement buffer.
 *
 * \return A \ref rse_bootloader_error_t status code.
 */
enum rse_bootloader_error_t
rse_bootloader_load_image_from_buffer(const uint8_t *image, uint32_t image_len, uuid_t uuid,
                                      struct rse_boot_measurement_t *boot_measurement,
                                      uint32_t boot_measurement_len,
                                      uint32_t *boot_measurement_size);
/* docs_anchor:rse_bootloader_load_image_from_buffer_decl_docs:end */

#ifdef __cplusplus
}
#endif

#endif /* __RSE_BOOTLOADER_SERVICE_API_H__ */
