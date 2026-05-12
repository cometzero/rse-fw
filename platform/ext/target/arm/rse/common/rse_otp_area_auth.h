/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_OTP_AREA_AUTH_H__
#define __RSE_OTP_AREA_AUTH_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "psa/crypto.h"
#include "tfm_plat_defs.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Number of bits used for the authentication tag in a packed
 *        zero-count word.
 */
#define RSE_OTP_AREA_AUTH_TAG_BITS             (21U)

/**
 * \brief Number of bits used for the zero-count value in a packed zero-count
 *        word.
 */
#define RSE_OTP_AREA_ZERO_COUNT_BITS           (32U - RSE_OTP_AREA_AUTH_TAG_BITS)

/**
 * \brief Bit mask for the authentication tag field in a packed zero-count word.
 */
#define RSE_OTP_AREA_AUTH_TAG_MASK             ((1UL << RSE_OTP_AREA_AUTH_TAG_BITS) - 1UL)

/**
 * \brief Bit mask for the zero-count field after it has been shifted down.
 */
#define RSE_OTP_AREA_ZERO_COUNT_MASK           ((1UL << RSE_OTP_AREA_ZERO_COUNT_BITS) - 1UL)

/**
 * \brief Bit offset of the zero-count field in a packed zero-count word.
 */
#define RSE_OTP_AREA_ZERO_COUNT_SHIFT          RSE_OTP_AREA_AUTH_TAG_BITS

/**
 * \brief Extract the zero-count value from a packed zero-count word.
 *
 * \param[in] zc_word Packed zero-count word containing an authentication tag
 *                    and a zero-count value.
 *
 * \return The unpacked zero-count value.
 */
#define RSE_OTP_AREA_PACKED_ZERO_COUNT(zc_word) \
    (((zc_word) >> RSE_OTP_AREA_ZERO_COUNT_SHIFT) & RSE_OTP_AREA_ZERO_COUNT_MASK)

/**
 * \brief Compute and pack an OTP area authentication tag with a zero-count
 *        value.
 *
 * The authentication tag is computed as a CMAC over \p area_data using
 * \p key_id. The returned word stores the truncated tag in the low bits and
 * the zero-count value in the high bits.
 *
 * \param[in]  key_id            PSA key identifier for the CMAC key.
 * \param[in]  area_data         OTP area data to authenticate.
 * \param[in]  area_data_len     Size in bytes of \p area_data.
 * \param[in]  zero_count        Zero-count value to pack with the tag.
 * \param[out] packed_zero_count Packed zero-count word.
 *
 * \return TFM_PLAT_ERR_SUCCESS on success.
 * \return TFM_PLAT_ERR_OTP_AREA_AUTH_INVALID_INPUT if input parameters are invalid.
 * \return TFM_PLAT_ERR_OTP_AREA_AUTH_ZERO_COUNT_OVERFLOW if \p zero_count does
 *         not fit in the packed zero-count field.
 * \return TFM_PLAT_ERR_OTP_AREA_AUTH_CMAC_COMPUTE_FAILED if CMAC computation
 *         fails.
 */
enum tfm_plat_err_t rse_otp_area_auth_pack_zero_count(psa_key_id_t key_id,
                                                      const uint8_t *area_data,
                                                      size_t area_data_len,
                                                      uint32_t zero_count,
                                                      uint32_t *packed_zero_count);

/**
 * \brief Verify the authentication tags in the current OTP CM and DM ROTPK
 *        areas, and the Security Characterization Parameters area when
 *        provisioned.
 *
 * If the platform is using test ROTPKs, CM and DM ROTPK authentication is
 * skipped. Security Characterization Parameters authentication is still
 * performed when provisioned.
 *
 * \return TFM_PLAT_ERR_SUCCESS on success.
 * \return TFM_PLAT_ERR_OTP_INIT_CM_ROTPK_AUTH_TAG_ERR if the CM ROTPK tag
 *         verification fails.
 * \return TFM_PLAT_ERR_OTP_INIT_DM_ROTPK_AUTH_TAG_ERR if the DM ROTPK tag
 *         verification fails.
 * \return TFM_PLAT_ERR_OTP_INIT_CM_SECURITY_CHARACTERIZATION_AUTH_TAG_ERR if
 *         the Security Characterization Parameters tag verification fails.
 * \return Any error returned while determining whether test ROTPKs are used.
 */
enum tfm_plat_err_t rse_otp_area_auth_verify_current_areas(void);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_OTP_AREA_AUTH_H__ */
