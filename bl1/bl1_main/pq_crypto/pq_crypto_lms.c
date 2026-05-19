/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "pq_crypto.h"
#include "bl1_crypto.h"
#include "fatal_error.h"
#include "mbedtls/lms.h"
#include "otp.h"
#include "platform_error_codes.h"
#include "psa/crypto.h"
#include "psa/crypto_values_lms.h"

int pq_crypto_verify(const uint8_t *key, size_t key_size,
                     const uint8_t *data,
                     size_t data_length,
                     const uint8_t *signature,
                     size_t signature_length)
{
    psa_key_attributes_t key_attr = psa_key_attributes_init();
    psa_key_id_t key_id;
    psa_status_t destroy_status;
    const psa_algorithm_t alg = PSA_ALG_LMS((psa_algorithm_t)TFM_BL1_HASH_ALG_SHA256);
    psa_status_t status;

    psa_set_key_type(&key_attr, PSA_KEY_TYPE_RAW_DATA);
    psa_set_key_algorithm(&key_attr, alg);
    psa_set_key_usage_flags(&key_attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_lifetime(&key_attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_bits(&key_attr, PSA_BYTES_TO_BITS(key_size));

    status = psa_import_key(&key_attr, key, key_size, &key_id);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_PQ_CRYPTO_VERIFY_IMPORT_KEY_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_PQ_CRYPTO_VERIFY_IMPORT_KEY_FAILED;
    }

    status = psa_verify_message(key_id, alg, data, data_length,
                                signature, signature_length);
    destroy_status = psa_destroy_key(key_id);

    if (status != PSA_SUCCESS) {
        return (int)status;
    }

    if (destroy_status != PSA_SUCCESS) {
        return (int)destroy_status;
    }

    return 0;
}

int pq_crypto_get_pub_key_hash(enum tfm_bl1_key_id_t key,
                               uint8_t *hash,
                               size_t hash_size,
                               size_t *hash_length)
{
    uint8_t key_buf[MBEDTLS_LMS_PUBLIC_KEY_LEN(MBEDTLS_LMS_SHA256_M32_H10)];
    size_t key_size;
    int rc;
    psa_status_t status;

    if (hash_size < 32) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_PQ_PUB_KEY_HASH_BUFFER_TOO_SMALL);
        return TFM_PLAT_ERR_BL1_MAIN_PQ_PUB_KEY_HASH_BUFFER_TOO_SMALL;
    }

    rc = bl1_otp_read_key(key, key_buf, sizeof(key_buf), &key_size);
    if (rc != 0) {
        return rc;
    }

    status = psa_hash_compute((psa_algorithm_t)TFM_BL1_HASH_ALG_SHA256,
                              key_buf, sizeof(key_buf),
                              hash, sizeof(hash), hash_length);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_PQ_PUB_KEY_HASH_COMPUTE_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_PQ_PUB_KEY_HASH_COMPUTE_FAILED;
    }

    return 0;
}
