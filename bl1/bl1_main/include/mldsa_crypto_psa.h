/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __MLDSA_CRYPTO_PSA_H__
#define __MLDSA_CRYPTO_PSA_H__

#include <stddef.h>
#include <stdint.h>
#include "psa/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MLDSA_PUBLIC_KEY_SIZE 2592
#define MLDSA_SIGNATURE_SIZE 4627
#define MLDSA_PRIVATE_KEY_SIZE 4896
#define MLDSA_SEED_SIZE 32

/**
 * \brief Derives an ML-DSA key pair from a caller-supplied seed.
 *
 * This function deterministically expands \p seed into an ML-DSA private key
 * and its corresponding public key.
 *
 * \param[in]  seed         Input seed used to derive the key pair. The buffer
 *                          must contain the seed size required by the selected
 *                          ML-DSA parameter set.
 * \param[out] private_key  Buffer that receives the derived ML-DSA private key.
 *                          It must be large enough to hold the full private key
 *                          encoding for the selected parameter set.
 * \param[out] public_key   Buffer that receives the derived ML-DSA public key.
 *                          It must be large enough to hold the full public key
 *                          encoding for the selected parameter set.
 *
 * \retval FIH_SUCCESS on success, non-zero on error.
 */
psa_status_t mldsa_derive_key(uint8_t *seed, uint8_t *private_key, uint8_t *public_key);

/**
 * \brief Generate a signature for a message using ML-DSA.
 *
 *
 * \param[in]  private_key     Pointer to the ML-DSA private key used for signing.
 * \param[in]  msg             Pointer to the message to be signed.
 * \param[in]  msg_len         Length of the message in bytes.
 * \param[out] signature       Buffer where the generated signature will be written.
 * \param[out] signature_len   Pointer to a variable that will receive the length
 *                             of the generated signature in bytes.
 *
 * \retval PSA_SUCCESS                  Signature generated successfully.
 * \retval PSA_ERROR_GENERIC_ERROR           An error occurred during signing.
 *
 */
psa_status_t mldsa_crypto_sign(const uint8_t *private_key, const uint8_t *msg, size_t msg_len,
                      uint8_t *signature, size_t *signature_len);


/**
 * \brief Generate an ML-DSA public/private key pair.
 *
 *
 * \param[out] public_key   Buffer where the generated ML-DSA public key will be written.
 * \param[out] private_key  Buffer where the generated ML-DSA private key will be written.
 *
 * \retval PSA_SUCCESS            Key pair generated successfully.
 * \retval PSA_ERROR_GENERIC_ERROR     Key pair generation failed.
 */
psa_status_t mldsa_generate_keypair(uint8_t *public_key, uint8_t *private_key);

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
 * \retval PSA_SUCCESS                Valid signature
 * \retval PSA_ERROR_GENERIC_ERROR         Invalid signature or any other failure.
 *
 */
psa_status_t mldsa_crypto_verify(uint8_t *public_key, uint8_t *signature, size_t sig_len,
                        uint8_t *msg, size_t msg_len, uint8_t external_mu);

#ifdef __cplusplus
}
#endif

#endif /* __MLDSA_CRYPTO_PSA_H__ */
