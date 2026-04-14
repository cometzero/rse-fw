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

int pq_crypto_verify(const uint8_t *key, size_t key_size,
                     const uint8_t *data,
                     size_t data_length,
                     const uint8_t *signature,
                     size_t signature_length)
{
    int rc;
    mbedtls_lms_public_t ctx;

    mbedtls_lms_public_init(&ctx);

    rc = mbedtls_lms_import_public_key(&ctx, key, key_size);
    if (rc != 0) {
        goto out;
    }

    rc = mbedtls_lms_verify(&ctx, data, data_length, signature, signature_length);

out:
    mbedtls_lms_public_free(&ctx);
    return rc;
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
        return -1;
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
