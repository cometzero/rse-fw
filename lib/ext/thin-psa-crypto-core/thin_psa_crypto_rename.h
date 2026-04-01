/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/**
 * \file thin_psa_crypto_rename.h
 *
 * \brief Option to rename thin PSA Crypto core functions to avoid
 *        symbol name clashes between the Crypto partition and thin
 *        PSA Crypto, for example when using ITS aliasing.
 */

#ifndef __THIN_PSA_CRYPTO_RENAME_H__
#define __THIN_PSA_CRYPTO_RENAME_H__

#define THIN_CRYPTO_FUNCTION_NAME(x) thin__ ## x

#define psa_crypto_init \
        THIN_CRYPTO_FUNCTION_NAME(psa_crypto_init)
#define psa_import_key \
        THIN_CRYPTO_FUNCTION_NAME(psa_import_key)
#define psa_destroy_key \
        THIN_CRYPTO_FUNCTION_NAME(psa_destroy_key)
#define psa_get_key_attributes \
        THIN_CRYPTO_FUNCTION_NAME(psa_get_key_attributes)
#define psa_export_key \
        THIN_CRYPTO_FUNCTION_NAME(psa_export_key)
#define psa_unwrap_key \
        THIN_CRYPTO_FUNCTION_NAME(psa_unwrap_key)
#define psa_hash_setup \
        THIN_CRYPTO_FUNCTION_NAME(psa_hash_setup)
#define psa_hash_update \
        THIN_CRYPTO_FUNCTION_NAME(psa_hash_update)
#define psa_hash_finish \
        THIN_CRYPTO_FUNCTION_NAME(psa_hash_finish)
#define psa_hash_verify \
        THIN_CRYPTO_FUNCTION_NAME(psa_hash_verify)
#define psa_hash_abort \
        THIN_CRYPTO_FUNCTION_NAME(psa_hash_abort)
#define psa_hash_compute \
        THIN_CRYPTO_FUNCTION_NAME(psa_hash_compute)
#define psa_mac_sign_setup \
        THIN_CRYPTO_FUNCTION_NAME(psa_mac_sign_setup)
#define psa_mac_verify_setup \
        THIN_CRYPTO_FUNCTION_NAME(psa_mac_verify_setup)
#define psa_mac_update \
        THIN_CRYPTO_FUNCTION_NAME(psa_mac_update)
#define psa_mac_sign_finish \
        THIN_CRYPTO_FUNCTION_NAME(psa_mac_sign_finish)
#define psa_mac_verify_finish \
        THIN_CRYPTO_FUNCTION_NAME(psa_mac_verify_finish)
#define psa_mac_abort \
        THIN_CRYPTO_FUNCTION_NAME(psa_mac_abort)
#define psa_mac_compute \
        THIN_CRYPTO_FUNCTION_NAME(psa_mac_compute)
#define psa_aead_encrypt \
        THIN_CRYPTO_FUNCTION_NAME(psa_aead_encrypt)
#define psa_aead_decrypt \
        THIN_CRYPTO_FUNCTION_NAME(psa_aead_decrypt)
#define psa_aead_encrypt_setup \
        THIN_CRYPTO_FUNCTION_NAME(psa_aead_encrypt_setup)
#define psa_aead_decrypt_setup \
        THIN_CRYPTO_FUNCTION_NAME(psa_aead_decrypt_setup)
#define psa_aead_set_nonce \
        THIN_CRYPTO_FUNCTION_NAME(psa_aead_set_nonce)
#define psa_aead_set_lengths \
        THIN_CRYPTO_FUNCTION_NAME(psa_aead_set_lengths)
#define psa_aead_update_ad \
        THIN_CRYPTO_FUNCTION_NAME(psa_aead_update_ad)
#define psa_aead_update \
        THIN_CRYPTO_FUNCTION_NAME(psa_aead_update)
#define psa_aead_finish \
        THIN_CRYPTO_FUNCTION_NAME(psa_aead_finish)
#define psa_aead_verify \
        THIN_CRYPTO_FUNCTION_NAME(psa_aead_verify)
#define psa_aead_abort \
        THIN_CRYPTO_FUNCTION_NAME(psa_aead_abort)
#define psa_cipher_abort \
        THIN_CRYPTO_FUNCTION_NAME(psa_cipher_abort)
#define psa_cipher_update \
        THIN_CRYPTO_FUNCTION_NAME(psa_cipher_update)
#define psa_cipher_encrypt_setup \
        THIN_CRYPTO_FUNCTION_NAME(psa_cipher_encrypt_setup)
#define psa_cipher_decrypt_setup \
        THIN_CRYPTO_FUNCTION_NAME(psa_cipher_decrypt_setup)
#define psa_cipher_decrypt \
        THIN_CRYPTO_FUNCTION_NAME(psa_cipher_decrypt)
#define psa_cipher_set_iv \
        THIN_CRYPTO_FUNCTION_NAME(psa_cipher_set_iv)
#define psa_cipher_finish \
        THIN_CRYPTO_FUNCTION_NAME(psa_cipher_finish)
#define psa_verify_message \
        THIN_CRYPTO_FUNCTION_NAME(psa_verify_message)
#define psa_verify_hash \
        THIN_CRYPTO_FUNCTION_NAME(psa_verify_hash)
#define psa_key_derivation_setup \
        THIN_CRYPTO_FUNCTION_NAME(psa_key_derivation_setup)
#define psa_key_derivation_set_capacity \
        THIN_CRYPTO_FUNCTION_NAME(psa_key_derivation_set_capacity)
#define psa_key_derivation_input_bytes \
        THIN_CRYPTO_FUNCTION_NAME(psa_key_derivation_input_bytes)
#define psa_key_derivation_input_key \
        THIN_CRYPTO_FUNCTION_NAME(psa_key_derivation_input_key)
#define psa_key_derivation_output_bytes \
        THIN_CRYPTO_FUNCTION_NAME(psa_key_derivation_output_bytes)
#define psa_key_derivation_output_key \
        THIN_CRYPTO_FUNCTION_NAME(psa_key_derivation_output_key)
#define psa_key_derivation_abort \
        THIN_CRYPTO_FUNCTION_NAME(psa_key_derivation_abort)
#define psa_generate_random \
        THIN_CRYPTO_FUNCTION_NAME(psa_generate_random)
#define mbedtls_to_psa_error \
        THIN_CRYPTO_FUNCTION_NAME(mbedtls_to_psa_error)
#define mbedtls_psa_crypto_free \
        THIN_CRYPTO_FUNCTION_NAME(mbedtls_psa_crypto_free)
#define psa_verify_hash_builtin \
        THIN_CRYPTO_FUNCTION_NAME(psa_verify_hash_builtin)
#define psa_driver_wrapper_export_public_key \
        THIN_CRYPTO_FUNCTION_NAME(psa_driver_wrapper_export_public_key)

#endif /* __THIN_PSA_CRYPTO_RENAME_H__ */
