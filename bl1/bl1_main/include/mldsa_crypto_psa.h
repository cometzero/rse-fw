/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __MLDSA_CRYPTO_PSA_H__
#define __MLDSA_CRYPTO_PSA_H__

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Verify an ML-DSA signature with fault injection hardening.
 *
 * \param[in] public_key   Public key for verification.
 * \param[in] signature    Signature to verify.
 * \param[in] sig_len      Signature length in bytes.
 * \param[in] msg          Message or external digest If \p external_mu is set.
 * \param[in] msg_len      Message length in bytes.
 * \param[in] external_mu  Flag indicating whether the message digest (mu)
 *                         is provided externally.
 *                         - 0: The digest is computed internally from \p msg.
 *                         - 1: \p msg contains an externally computed digest.
 *
 * \retval FIH_SUCCESS       Valid signature
 * \retval FIH_FAILURE       Invalid signature or any other failure.
 *
 */
fih_ret mldsa_crypto_verify(uint8_t *public_key, uint8_t *signature, size_t sig_len,
                            uint8_t *msg, size_t msg_len, uint8_t external_mu);

#ifdef __cplusplus
}
#endif

#endif /* __MLDSA_CRYPTO_PSA_H__ */
