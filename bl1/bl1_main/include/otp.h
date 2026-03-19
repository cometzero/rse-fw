/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef BL1_MAIN_OTP_H
#define BL1_MAIN_OTP_H

#include <stdint.h>
#include <stddef.h>

#include "fih.h"
#include "bl1_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \def TFM_OTP_NV_COUNTER_NUMBER
 * \brief Number of NV counters.
 */
#ifndef TFM_OTP_NV_COUNTER_NUMBER
#define TFM_OTP_NV_COUNTER_NUMBER 4u
#endif /* !TFM_OTP_NV_COUNTER_NUMBER */

/**
 * \def TFM_OTP_NV_COUNTER_SIZE_IN_BITS
 * \brief Size in bits of each NV counter.
 */
#ifndef TFM_OTP_NV_COUNTER_SIZE_IN_BITS
#define TFM_OTP_NV_COUNTER_SIZE_IN_BITS 32u
#endif /* !TFM_OTP_NV_COUNTER_SIZE_IN_BITS */

/**
 * \def TFM_OTP_NV_COUNTER_BYTES
 * \brief Number of bytes required to store one NV counter.
 *
 * Uses ceiling division to ensure enough storage for the configured bit width.
 */
#define TFM_OTP_NV_COUNTER_BYTES ((TFM_OTP_NV_COUNTER_SIZE_IN_BITS + 7) / 8)

/**
 * \brief Identifiers for BL1 NV counters stored in OTP.
 */
enum tfm_bl1_nv_counter_id_t {
    /** NV counter for BL2 image rollback protection. */
    BL1_NV_COUNTER_ID_BL2_IMAGE,
};

/**
 * \brief Read a key from OTP.
 *
 * \param[in] key_id      Key identifier.
 * \param[out] key_buf    Output buffer for key material.
 * \param[in] key_buf_len Size of \p key_buf in bytes.
 * \param[out] key_size   Size of the key read from OTP in bytes.
 *
 * \return FIH return code.
 */
fih_ret bl1_otp_read_key(enum tfm_bl1_key_id_t key_id, uint8_t *key_buf, size_t key_buf_len, size_t *key_size);

/**
 * \brief Get the type of a key stored in OTP.
 *
 * \param[in] key_id        Key identifier.
 * \param[out] key_type     Key type for \p key_id.
 *
 * \return FIH return code.
 */
fih_ret bl1_otp_get_key_type(enum tfm_bl1_key_id_t key_id, enum tfm_bl1_key_type_t *key_type);

/**
 * \brief Get the policy associated with a key stored in OTP.
 *
 * \param[in] key_id        Key identifier.
 * \param[out] key_policy   Policy for \p key_id.
 *
 * \return FIH return code.
 */
fih_ret bl1_otp_get_key_policy(enum tfm_bl1_key_id_t key_id, enum tfm_bl1_key_policy_t *key_policy);

/**
 * \brief Get the ROTPK hash algorithm associated with a key stored in OTP.
 *
 * \param[in] key_id          Key identifier.
 * \param[out] key_hash_alg   Hash algorithm for \p key_id.
 *
 * \return FIH return code.
 */
fih_ret bl1_otp_get_key_hash_alg(enum tfm_bl1_key_id_t key_id, enum tfm_bl1_hash_alg_t *key_hash_alg);


#ifdef __cplusplus
}
#endif

#endif /* BL1_MAIN_OTP_H */
