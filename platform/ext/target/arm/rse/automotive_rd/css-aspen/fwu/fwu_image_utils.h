/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __FWU_IMAGE_UTILS_H__
#define __FWU_IMAGE_UTILS_H__

#include "Driver_Flash.h"
#include "psa/update.h"
#include "psa/error.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Read the security counter from a specific image location.
 *
 * \param[in]  flash         Flash driver that hosts the image.
 * \param[in]  image_offset  Offset of the image header in flash.
 * \param[out] security_cnt  Security counter parsed from the image TLV.
 *
 * \return PSA_SUCCESS on success, or a PSA error code on failure.
 */
psa_status_t fwu_get_security_cnt_from_image(ARM_DRIVER_FLASH *flash,
                                             uint32_t image_offset,
                                             uint32_t *security_cnt);

/**
 * \brief Read the security counter for a component image in a bank.
 *
 * \param[in]  component     FWU component selector.
 * \param[in]  bank_index    Bank index containing the image.
 * \param[out] security_cnt  Security counter parsed from the image TLV.
 *
 * \return PSA_SUCCESS on success, or a PSA error code on failure.
 */
psa_status_t fwu_get_image_security_cnt(psa_fwu_component_t component,
                                        uint8_t bank_index,
                                        uint32_t *security_cnt);

/**
 * \brief Read the currently enforced security counter for a component.
 *
 * This reads the rollback-protection counter currently enforced in OTP.
 *
 * \param[in]  component     FWU component selector.
 * \param[out] security_cnt  Current enforced security counter.
 *
 * \return PSA_SUCCESS on success, or a PSA error code on failure.
 */
psa_status_t fwu_get_otp_security_cnt(psa_fwu_component_t component,
                                      uint32_t *security_cnt);

/**
 * \brief Update the rollback-protection counter in OTP for a component.
 *
 * \param[in] component      FWU component selector.
 * \param[in] security_cnt   New security counter value.
 *
 * \return PSA_SUCCESS on success, or a PSA error code on failure.
 */
psa_status_t fwu_set_otp_security_cnt(psa_fwu_component_t component,
                                      uint32_t security_cnt);

#ifdef __cplusplus
}
#endif

#endif /* __FWU_IMAGE_UTILS_H__ */
