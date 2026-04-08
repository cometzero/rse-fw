/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

/**
 * \file rse_bootloader_service_backend.h
 * \brief Backend interface for the RSE bootloader service.
 */
#ifndef __RSE_BOOTLOADER_SERVICE_BACKEND_H__
#define __RSE_BOOTLOADER_SERVICE_BACKEND_H__

#include <stdint.h>
#include <stddef.h>

#include "rse_boot_measurement.h"
#include "uuid.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Backend error codes for bootloader service operations.
 */
enum rse_bootloader_backend_error_t {
    RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS = 0,
    RSE_BOOTLOADER_BACKEND_ERROR_INVALID_ARG,
    RSE_BOOTLOADER_BACKEND_ERROR_UNSUPPORTED,
    RSE_BOOTLOADER_BACKEND_ERROR_UNKNOWN_UUID,
    RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID,
    RSE_BOOTLOADER_BACKEND_ERROR_ENCRYPTION_KEY_INVALID,
    RSE_BOOTLOADER_BACKEND_ERROR_UNWRAP_ENCRYPTION_KEY_FAILED,
    RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_BINDING_FAILED,
    RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_MEASUREMENT_FAILED,
    RSE_BOOTLOADER_BACKEND_ERROR_DECRYPT_IMAGE_FAILED,
    RSE_BOOTLOADER_BACKEND_ERROR_SIG_SIZE_INAVLID,
    RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_TOO_SMALL,
    RSE_BOOTLOADER_BACKEND_ERROR_FLASH_LOAD_FAILED,
    RSE_BOOTLOADER_BACKEND_ERROR_VERIFICATION_FAILED,
    RSE_BOOTLOADER_BACKEND_ERROR_INVALID_KEY,
    RSE_BOOTLOADER_BACKEND_ERROR_INSUFFICIENT_SPACE,

    _RSE_BOOTLOADER_BACKEND_ERROR_PAD = UINT32_MAX,
};

/* docs_anchor:rse_bootloader_backend_load_image_decl_docs:start */
/**
 * \brief Load an image from flash into memory using the backend.
 *
 * \param[in] uuid Image UUID.
 * \param[in] flash_offset Flash offset of the image.
 * \param[in] flash_size Size of the image in flash.
 * \param[out] boot_measurement Buffer for boot measurement records.
 * \param[in] boot_measurement_len Size of the boot measurement buffer.
 * \param[out] boot_measurement_size Actual size written into the measurement buffer.
 *
 * \return A \ref rse_bootloader_backend_error_t status code.
 */
enum rse_bootloader_backend_error_t
rse_bootloader_backend_load_image(uuid_t uuid,
                                  uint32_t flash_offset,
                                  size_t flash_size,
                                  struct rse_boot_measurement_t *boot_measurement,
                                  uint32_t boot_measurement_len,
                                  uint32_t *boot_measurement_size);
/* docs_anchor:rse_bootloader_backend_load_image_decl_docs:end */

/* docs_anchor:rse_bootloader_backend_load_image_from_buffer_decl_docs:start */
/**
 * \brief Load an image from a buffer into memory using the backend.
 *
 * \param[in] image Pointer to the image buffer.
 * \param[in] image_len Size of the image buffer.
 * \param[in] uuid Image UUID.
 * \param[out] boot_measurement Buffer for boot measurement records.
 * \param[in] boot_measurement_len Size of the boot measurement buffer.
 * \param[out] boot_measurement_size Actual size written into the measurement buffer.
 *
 * \return A \ref rse_bootloader_backend_error_t status code.
 */
enum rse_bootloader_backend_error_t
rse_bootloader_backend_load_image_from_buffer(const uint8_t *image,
                                              uint32_t image_len,
                                              uuid_t uuid,
                                              struct rse_boot_measurement_t *boot_measurement,
                                              uint32_t boot_measurement_len,
                                              uint32_t *boot_measurement_size);
/* docs_anchor:rse_bootloader_backend_load_image_from_buffer_decl_docs:end */

#ifdef __cplusplus
}
#endif

#endif /* __RSE_BOOTLOADER_SERVICE_BACKEND_H__ */
