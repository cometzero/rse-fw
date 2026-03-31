/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <string.h>
#include <psa/crypto.h>

#define KW_SEMIBLOCK_LENGTH (8)
#define KW_MIN_SEMIBLOCKS_COUNT (3)

static const uint8_t nist_kw_icv1[KW_SEMIBLOCK_LENGTH] = {
    0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6
};

static void calc_a_xor_t(uint8_t a[KW_SEMIBLOCK_LENGTH], uint64_t t)
{
    size_t i;

    for (i = 0; i < sizeof(t); i++) {
        a[i] ^= (uint8_t)((t >> ((sizeof(t) - 1 - i) * 8)) & 0xff);
    }
}

static psa_status_t unwrap_nist_kw(psa_key_id_t wrapping_key,
                                   const uint8_t *input,
                                   size_t input_length,
                                   uint8_t *output,
                                   size_t output_size,
                                   size_t *output_length)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_cipher_operation_t operation = PSA_CIPHER_OPERATION_INIT;
    uint8_t a[KW_SEMIBLOCK_LENGTH];
    uint8_t inbuf[2 * KW_SEMIBLOCK_LENGTH];
    uint8_t outbuf[2 * KW_SEMIBLOCK_LENGTH];
    uint8_t *r;
    psa_status_t status;
    size_t semiblocks;
    size_t part_length = 0;
    size_t finish_length = 0;
    size_t i;
    uint8_t diff = 0;
    uint64_t t;

    *output_length = 0;

    if (input == NULL || output == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (input_length < (KW_MIN_SEMIBLOCKS_COUNT * KW_SEMIBLOCK_LENGTH) ||
        (input_length % KW_SEMIBLOCK_LENGTH) != 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (output_size < (input_length - KW_SEMIBLOCK_LENGTH)) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    status = psa_get_key_attributes(wrapping_key, &attributes);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    if (psa_get_key_type(&attributes) != PSA_KEY_TYPE_AES) {
        status = PSA_ERROR_INVALID_ARGUMENT;
        goto exit;
    }

    semiblocks = input_length / KW_SEMIBLOCK_LENGTH;

    status = psa_cipher_decrypt_setup(&operation, wrapping_key, PSA_ALG_ECB_NO_PADDING);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    memcpy(a, input, sizeof(a));
    memcpy(output, input + KW_SEMIBLOCK_LENGTH, input_length - KW_SEMIBLOCK_LENGTH);
    r = output + ((semiblocks - 2) * KW_SEMIBLOCK_LENGTH);

    for (t = 6 * (semiblocks - 1); t > 0; t--) {
        calc_a_xor_t(a, t);

        memcpy(inbuf, a, KW_SEMIBLOCK_LENGTH);
        memcpy(inbuf + KW_SEMIBLOCK_LENGTH, r, KW_SEMIBLOCK_LENGTH);

        status = psa_cipher_update(&operation, inbuf, sizeof(inbuf), outbuf, sizeof(outbuf),
                                   &part_length);
        if (status != PSA_SUCCESS) {
            goto exit;
        }

        if (part_length != sizeof(outbuf)) {
            status = PSA_ERROR_CORRUPTION_DETECTED;
            goto exit;
        }

        memcpy(a, outbuf, KW_SEMIBLOCK_LENGTH);
        memcpy(r, outbuf + KW_SEMIBLOCK_LENGTH, KW_SEMIBLOCK_LENGTH);

        if (r == output) {
            r = output + ((semiblocks - 2) * KW_SEMIBLOCK_LENGTH);
        } else {
            r -= KW_SEMIBLOCK_LENGTH;
        }
    }

    status = psa_cipher_finish(&operation, outbuf, sizeof(outbuf), &finish_length);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    if (finish_length != 0) {
        status = PSA_ERROR_CORRUPTION_DETECTED;
        goto exit;
    }

    for (i = 0; i < sizeof(nist_kw_icv1); i++) {
        diff |= (uint8_t)(a[i] ^ nist_kw_icv1[i]);
    }

    if (diff != 0) {
        status = PSA_ERROR_INVALID_SIGNATURE;
        goto exit;
    }

    *output_length = input_length - KW_SEMIBLOCK_LENGTH;
    status = PSA_SUCCESS;

exit:
    if (status != PSA_SUCCESS && output != NULL) {
        memset(output, 0, output_size);
    }

    psa_reset_key_attributes(&attributes);
    (void)psa_cipher_abort(&operation);
    memset(a, 0, sizeof(a));
    memset(inbuf, 0, sizeof(inbuf));
    memset(outbuf, 0, sizeof(outbuf));

    return status;
}

psa_status_t psa_unwrap_key(const psa_key_attributes_t *attributes,
                            psa_key_id_t wrapping_key,
                            psa_algorithm_t alg,
                            const uint8_t *data,
                            size_t data_length,
                            psa_key_id_t *key)
{
    uint8_t unwrapped_key[PSA_CIPHER_MAX_KEY_LENGTH];
    psa_status_t status;
    size_t output_length = 0;

    (void)alg;

    if (attributes == NULL || data == NULL || key == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (alg != PSA_ALG_ECB_NO_PADDING) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    status = unwrap_nist_kw(wrapping_key, data, data_length, unwrapped_key, sizeof(unwrapped_key),
                            &output_length);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    status = psa_import_key(attributes, unwrapped_key, output_length, key);

exit:
    memset(unwrapped_key, 0, sizeof(unwrapped_key));

    return status;
}
