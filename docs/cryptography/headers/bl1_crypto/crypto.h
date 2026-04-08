/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef BL1_1_CRYPTO_H
#define BL1_1_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define CTR_IV_LEN 16

#include "psa/crypto.h"
#include "crypto_key_defs.h"
#include "fih.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Algorithm for which the given key can be used
 *
 * @enum tfm_bl1_key_type_t
 */
enum tfm_bl1_key_type_t {
    TFM_BL1_KEY_TYPE_ECDSA = 0b00,
    TFM_BL1_KEY_TYPE_LMS   = 0b01,
};

/**
 * @brief Policy associated to the given key
 *
 * @enum tfm_bl1_key_policy_t
 */
enum tfm_bl1_key_policy_t {
    TFM_BL1_KEY_MIGHT_SIGN = 0b00,
    TFM_BL1_KEY_MUST_SIGN  = 0b01,
};

/**
 * @brief Describes the EC curves that can be used for
 *        signature verification in BL1
 *
 * @enum tfm_bl1_ecdsa_curve_t
 *
 */
enum tfm_bl1_ecdsa_curve_t {
    TFM_BL1_CURVE_P256,
    TFM_BL1_CURVE_P384,
};

/**
 * @brief Describes the allowed hashing algorithms in BL1
 *
 * @enum tfm_bl1_hash_alg_t
 *
 */
enum tfm_bl1_hash_alg_t {
    TFM_BL1_HASH_ALG_SHA256 = PSA_ALG_SHA_256,
    TFM_BL1_HASH_ALG_SHA384 = PSA_ALG_SHA_384,
};

/* docs_anchor:bl1_hash_compute_decl_docs:start */
/**
 * @brief Computes a hash of data as a single integrated operation
 *
 * @details The input buffer must contain the full message in contiguous memory.
 *          Supported algorithms are \ref TFM_BL1_HASH_ALG_SHA256 and
 *          \ref TFM_BL1_HASH_ALG_SHA384. Implementations must write the
 *          resulting digest to \p hash, fail if the digest would not fit in
 *          \p hash_length bytes, and set \p hash_size to the digest length when
 *          \p hash_size is not NULL. The implementation must pass the NIST
 *          CAVP byte-oriented SHA test vectors and should also pass the
 *          bit-oriented vectors.
 *
 * @note Implementations may omit side-channel protections. In that case callers
 *       must not pass secret data and must not use this operation to implement
 *       HKDF.
 *
 * @param[in]  alg         Algorithm of type \ref tfm_bl1_hash_alg_t
 * @param[in]  data        Buffer containing the input bytes
 * @param[in]  data_length Size in bytes of the input \p data buffer
 * @param[out] hash        Buffer containing the produced output
 * @param[in]  hash_length Size in bytes of the \p hash buffer
 * @param[out] hash_size   Size in bytes of the produced hash
 *
 * @return fih_int 0 on success, non-zero on error
 */
fih_int bl1_hash_compute(enum tfm_bl1_hash_alg_t alg,
                         const uint8_t *data,
                         size_t data_length,
                         uint8_t *hash,
                         size_t hash_length,
                         size_t *hash_size);
/* docs_anchor:bl1_hash_compute_decl_docs:end */
/* docs_anchor:bl1_hash_init_decl_docs:start */
/**
 * @brief Initialises a multipart hashing operation
 *
 * @details Supported algorithms are \ref TFM_BL1_HASH_ALG_SHA256 and
 *          \ref TFM_BL1_HASH_ALG_SHA384. The BL1 hashing API does not expose a
 *          separate state object, so multipart hash operations cannot be
 *          interleaved. Callers must not call this again until the previous
 *          multipart operation has been finished.
 *
 * @param[in] alg  Algorithm of type \ref tfm_bl1_hash_alg_t
 *
 * @return fih_int 0 on success, non-zero on error
 */
fih_int bl1_hash_init(enum tfm_bl1_hash_alg_t alg);
/* docs_anchor:bl1_hash_init_decl_docs:end */

/* docs_anchor:bl1_hash_update_decl_docs:start */
/**
 * @brief Updates an ongoing multipart hashing operation with some input data
 *
 * @details The input data is appended to the multipart operation previously
 *          started by \ref bl1_hash_init.
 *
 * @param[in] data        Buffer containing the input bytes
 * @param[in] data_length Size in bytes of the input \p data buffer
 *
 * @return fih_int 0 on success, non-zero on error
 */
fih_int bl1_hash_update(const uint8_t *data,
                        size_t data_length);
/* docs_anchor:bl1_hash_update_decl_docs:end */
/* docs_anchor:bl1_hash_finish_decl_docs:start */
/**
 * @brief Finalises an ongoing multipart hashing operation
 *
 * @details Implementations must write the resulting digest to \p hash, fail if
 *          the digest would not fit in \p hash_length bytes, and set
 *          \p hash_size to the digest length when \p hash_size is not NULL.
 *          Callers must only use this after a successful \ref bl1_hash_init.
 *
 * @param[out] hash        Buffer containing the produced output
 * @param[in]  hash_length Size in bytes of the \p hash buffer
 * @param[out] hash_size   Size in bytes of the produced hash
 *
 * @return fih_int 0 on success, non-zero on error
 */
fih_int bl1_hash_finish(uint8_t *hash,
                        size_t hash_length,
                        size_t *hash_size);
/* docs_anchor:bl1_hash_finish_decl_docs:end */
/* docs_anchor:bl1_aes_256_ctr_decrypt_decl_docs:start */
/**
 * @brief Performs AES-256 decryption in Counter mode
 *
 * @note  In Counter (CTR) mode encryption and decryption
 *        are implemented in the same way
 *
 * @details The ciphertext input must be contiguous and available for the full
 *          operation. The plaintext output is exactly \p ciphertext_length
 *          bytes. When \p key_id selects a hardware-backed BL1 key, any
 *          \p key_material buffer is ignored and the key must be exported from
 *          the corresponding KMU slot directly into the accelerator. When
 *          \p key_id is \ref TFM_BL1_KEY_USER, \p key_material must point to a
 *          32-byte key and secret handling must apply the required
 *          side-channel protections. Supported hardware-backed key mappings are
 *          HUK to KMU_HW_SLOT_HUK, GUK to KMU_HW_SLOT_GUK, and BL2 encryption
 *          to RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY. The implementation must
 *          pass the NIST CAVP AES KAT vectors for AES-256 CTR.
 *
 * @param[in]     key_id             Key ID of type \ref tfm_bl1_key_id_t
 * @param[in]     key_material       If TFM_BL1_KEY_USER, this contains key material
 * @param[in,out] counter            Value of the counter to be used for CTR mode
 * @param[in]     ciphertext         Buffer containing the bytes to decrypt
 * @param[in]     ciphertext_length  Size in bytes of the \p ciphertext buffer
 * @param[out]    plaintext          Buffer containing the decrypted bytes
 *
 * @return int32_t 0 on success, non-zero on error
 */
fih_int bl1_aes_256_ctr_decrypt(enum tfm_bl1_key_id_t key_id,
                                const uint8_t *key_material,
                                uint8_t *counter,
                                const uint8_t *ciphertext,
                                size_t ciphertext_length,
                                uint8_t *plaintext);
/* docs_anchor:bl1_aes_256_ctr_decrypt_decl_docs:end */
/* docs_anchor:bl1_derive_key_decl_docs:start */
/**
 * @brief Derives a key using a cryptographic method which depends on the underlying
 *        platform capabilities
 *
 * @note  An example is the usage of AES-CMAC as PRF in a KDF in Counter mode as per
 *        NIST SP800-108r1-upd1
 *
 * @details The derivation uses \p label and \p context exactly as supplied and
 *          writes \p output_length bytes to \p output_key. Implementations must
 *          support 32-byte and 48-byte outputs, should support 16-byte outputs,
 *          and should produce results identical to the corresponding offline
 *          derivation flow used by the platform. Hardware-backed BL1 key IDs
 *          must be sourced directly from the corresponding KMU slots. The
 *          implementation must provide either HKDF per RFC5869 or counter-mode
 *          KDF with AES-CMAC per NIST SP800-108r1-upd1.
 *
 * @param[in]  key_id         ID of the input key from which to derive material
 * @param[in]  label          Label to associated to the derivation. NULL terminated string
 * @param[in]  label_length   Size in bytes of the string comprising of the terminator
 * @param[in]  context        Context bytes to associate to the derivation
 * @param[in]  context_length Size in bytes of the \p context parameter
 * @param[out] output_key     Derived key material
 * @param[in]  output_length  Size in bytes of the key to be derived
 *
 * @return FIH_SUCCESS on success, non-zero on error
 */
fih_int bl1_derive_key(enum tfm_bl1_key_id_t key_id, const uint8_t *label,
                       size_t label_length, const uint8_t *context,
                       size_t context_length, uint32_t *output_key,
                       size_t output_length);
/* docs_anchor:bl1_derive_key_decl_docs:end */
/* docs_anchor:bl1_ecc_derive_key_decl_docs:start */
/**
 * @brief Derives an ECC (private) key for the specified curve. The key derivation
 *        procedure must follow a recommended procedure to generate a uniform number
 *        over the interval [1, n-1] where n is the order of the specified curve
 *
 * @note  An example is the recommendation for ECC private key generation as described in
 *        FIPS 186-5 A.2.1
 *
 * @details The derivation uses \p label and \p context exactly as supplied and
 *          writes the private key to \p output_key in big-endian form. The
 *          result must be a valid private key for the selected curve and should
 *          match any corresponding offline derivation flow used by the
 *          platform. Implementations must provide either HKDF-based derivation,
 *          SP800-108 CTR AES-CMAC-based derivation, or hardware-accelerated
 *          ECC key derivation compliant with FIPS 186-5 Appendix A.2.1.
 *
 * @param[in]  curve          Curve for which we want to derive a private key, of type
 *                            \ref tfm_bl1_ecdsa_curve_t
 * @param[in]  key_id         ID of the input key from which to derive material
 * @param[in]  label          Label to associated to the derivation. NULL terminated string
 * @param[in]  label_length   Size in bytes of the string comprising of the terminator
 * @param[in]  context        Context bytes to associate to the derivation
 * @param[in]  context_length Size in bytes of the \p context parameter
 * @param[out] output_key     Derived key material, naturally encoded as a Big Endian number
 * @param[in]  output_size    Size in bytes of the \p output_key parameter. It must enough to
 *                            accommodate a private key for the desired \p curve, e.g. 32
 *                            bytes for P-256 or 48 bytes for P-384
 *
 * @return FIH_SUCCESS on success, non-zero on error
 */
fih_int bl1_ecc_derive_key(enum tfm_bl1_ecdsa_curve_t curve, enum tfm_bl1_key_id_t key_id,
                           const uint8_t *label, size_t label_length,
                           const uint8_t *context, size_t context_length,
                           uint32_t *output_key, size_t output_size);
/* docs_anchor:bl1_ecc_derive_key_decl_docs:end */
/* docs_anchor:bl1_ecdsa_verify_decl_docs:start */
/**
 * @brief Verifies that the provided signature is a valid signature of the input
 *        hash using ECDSA and the selected curve
 *
 * @details The public key is supplied in raw uncompressed form and may include
 *          an optional leading 0x04 byte. The signature is supplied in raw
 *          ``r || s`` form. The implementation must return success only when
 *          signature verification succeeds and must apply the required
 *          side-channel protections for ECDSA.
 *
 * @param[in] curve          Desired curve over which to verify, of type \ref tfm_bl1_ecdsa_curve_t
 * @param[in] key            Public key in raw uncompressed format, might contain the 0x04 byte at start
 * @param[in] key_size       Size in bytes of the \p key buffer
 * @param[in] hash           Hash of which to verify the signature
 * @param[in] hash_length    Size in bytes of \p hash
 * @param[in] signature      Signature to verify in raw format (r,s)
 * @param[in] signature_size Size in bytes of the \p signature to verify
 *
 * @return FIH_SUCCESS on success, non-zero on error
 */
fih_int bl1_ecdsa_verify(enum tfm_bl1_ecdsa_curve_t curve,
                         uint8_t *key, size_t key_size,
                         const uint8_t *hash,
                         size_t hash_length,
                         const uint8_t *signature,
                         size_t signature_size);
/* docs_anchor:bl1_ecdsa_verify_decl_docs:end */

#ifdef __cplusplus
}
#endif

#endif /* BL1_1_CRYPTO_H */
