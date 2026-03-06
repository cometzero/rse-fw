/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef BL1_2_PQ_CRYPTO_H
#define BL1_2_PQ_CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include "crypto_key_defs.h"
#include "fih.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Verify signature using the LMS stateful-hash post-quantum crypto algorithm as
 *        per IETF RFC8554 and NIST SP800-208.
 *
 * \param[in] key               Public key buffer.
 * \param[in] key_size          Size of \p key in bytes.
 * \param[in] data              Message buffer to verify.
 * \param[in] data_length       Size of \p data in bytes.
 * \param[in] signature         Signature buffer.
 * \param[in] signature_length  Size of \p signature in bytes.
 *
 * \return FIH return code.
 */
fih_ret pq_crypto_verify(const uint8_t *key, size_t key_size,
                         const uint8_t *data,
                         size_t data_length,
                         const uint8_t *signature,
                         size_t signature_length);

/**
 * \brief Get the hash of a stored public key.
 *
 * \param[in] key           Key identifier.
 * \param[out] hash         Output buffer for hash bytes.
 * \param[in] hash_size     Size of \p hash in bytes.
 * \param[out] hash_length  Number of bytes written to \p hash.
 *
 * \return 0 on success, non-zero on error.
 */
int pq_crypto_get_pub_key_hash(enum tfm_bl1_key_id_t key,
                               uint8_t *hash,
                               size_t hash_size,
                               size_t *hash_length);

#ifdef __cplusplus
}
#endif

#endif /* BL1_2_PQ_CRYPTO_H */
