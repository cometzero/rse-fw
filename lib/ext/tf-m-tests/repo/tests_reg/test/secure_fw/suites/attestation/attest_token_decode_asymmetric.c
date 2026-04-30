/*
 * attest_token_decode.c
 *
 * Copyright (c) 2019, Laurence Lundblade.
 * Copyright (c) 2020-2025, Arm Limited.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * See BSD-3-Clause license in README.md
 */

#include <string.h>
#include "tfm_utils.h"
#include "attest_token_decode.h"
#include "t_cose/t_cose_sign1_verify.h"
#include "t_cose/t_cose_parameters.h"
#include "t_cose/q_useful_buf.h"
#include "t_cose/t_cose_standard_constants.h"
#include "qcbor_util.h"
#include "attest.h"
#include "tfm_crypto_defs.h"
#include "test_log.h"
#include "psa/crypto.h"
#include "asn1_der_parser.h"
#if !defined(RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING)
#include "test_endorsement_cert/test_endorsement_cert.h"
#endif

/**
 * \file attest_token_decode.c
 *
 * \brief Attestation token decoder for COSE_Sign1.
 */
static enum attest_token_err_t
attest_token_get_x509_leaf_cert(const struct t_cose_parameter *decoded_params,
                                const struct q_useful_buf_c **leaf_certificate)
{
    const struct t_cose_parameter *decoded_params_x5chain;
    const struct t_cose_x5chain_data *x5chain_data;

    if (decoded_params == NULL || leaf_certificate == NULL) {
        return ATTEST_TOKEN_ERR_GENERAL;
    }

    *leaf_certificate = NULL;

    decoded_params_x5chain = t_cose_param_find(decoded_params, T_COSE_HEADER_PARAM_X5CHAIN);
    if (decoded_params_x5chain == NULL) {
        return ATTEST_TOKEN_ERR_NOT_FOUND;
    }

    if (decoded_params_x5chain->in_protected) {
        return ATTEST_TOKEN_ERR_COSE_VALIDATION;
    }

    if (decoded_params_x5chain->value_type == T_COSE_PARAMETER_TYPE_BYTE_STRING) {
        *leaf_certificate = &decoded_params_x5chain->value.string;
    } else if (decoded_params_x5chain->value_type == T_COSE_PARAMETER_TYPE_SPECIAL) {
        x5chain_data = (const struct t_cose_x5chain_data *)
                           decoded_params_x5chain->value.special_decode.value.context;
        if (x5chain_data == NULL || x5chain_data->cert_chain == NULL ||
            x5chain_data->cert_chain_out_len == 0) {
            return ATTEST_TOKEN_ERR_GENERAL;
        }
        *leaf_certificate = &x5chain_data->cert_chain[0];
    } else {
        return ATTEST_TOKEN_ERR_GENERAL;
    }

    if ((*leaf_certificate)->ptr == NULL || (*leaf_certificate)->len == 0) {
        return ATTEST_TOKEN_ERR_GENERAL;
    }

    return ATTEST_TOKEN_ERR_SUCCESS;
}

enum attest_token_err_t
attest_token_integrity_check_x509_leaf(const struct t_cose_parameter *decoded_params)
{
    int hash_cmp_result;
    const struct q_useful_buf_c *x5chain_buf, *x5t_hash;
    const struct t_cose_parameter *decoded_params_x5chain, *decoded_params_x5t;
    const struct t_cose_x5chain_data *x5chain_data;
    const struct t_cose_x5t_data *x5t_data;
    psa_status_t status;
    uint8_t computed_leaf_cert_hash[PSA_HASH_LENGTH(MEASURED_BOOT_HASH_ALG)];
    size_t computed_leaf_cert_hash_len;

    /* Parse X.509 IAK endorsement cert(s) */
    if (decoded_params == NULL) {
        return ATTEST_TOKEN_ERR_GENERAL;
    }

    decoded_params_x5chain = t_cose_param_find(decoded_params, T_COSE_HEADER_PARAM_X5CHAIN);
    if (decoded_params_x5chain == NULL) {
        return ATTEST_TOKEN_ERR_NOT_FOUND;
    }

    if (decoded_params_x5chain->in_protected) {
        return ATTEST_TOKEN_ERR_COSE_VALIDATION;
    }

    if (decoded_params_x5chain->value_type == T_COSE_PARAMETER_TYPE_BYTE_STRING) {
        x5chain_buf = &decoded_params_x5chain->value.string;
    } else if (decoded_params_x5chain->value_type == T_COSE_PARAMETER_TYPE_SPECIAL) {
        x5chain_data = (const struct t_cose_x5chain_data *)
                           decoded_params_x5chain->value.special_decode.value.context;
        if (x5chain_data == NULL || x5chain_data->cert_chain == NULL ||
            x5chain_data->cert_chain_out_len == 0) {
            return ATTEST_TOKEN_ERR_GENERAL;
        }
        x5chain_buf = x5chain_data->cert_chain;
    } else {
        return ATTEST_TOKEN_ERR_GENERAL;
    }

    if (x5chain_buf[0].ptr == NULL || x5chain_buf[0].len == 0) {
        return ATTEST_TOKEN_ERR_GENERAL;
    }

    /* Validate the leaf certificate digest carried in protected x5t. */
    decoded_params_x5t = t_cose_param_find(decoded_params, T_COSE_HEADER_PARAM_X5T);
    if (decoded_params_x5t == NULL) {
        return ATTEST_TOKEN_ERR_NOT_FOUND;
    }

    if (!decoded_params_x5t->in_protected) {
        return ATTEST_TOKEN_ERR_COSE_VALIDATION;
    }

    if (decoded_params_x5t->value_type != T_COSE_PARAMETER_TYPE_SPECIAL) {
        return ATTEST_TOKEN_ERR_GENERAL;
    }

    x5t_data = (const struct t_cose_x5t_data *)
                   decoded_params_x5t->value.special_decode.value.context;
    if (x5t_data == NULL) {
        return ATTEST_TOKEN_ERR_GENERAL;
    }
    x5t_hash = &x5t_data->hash;

    status = psa_hash_compute(MEASURED_BOOT_HASH_ALG, x5chain_buf[0].ptr, x5chain_buf[0].len,
                              computed_leaf_cert_hash, sizeof(computed_leaf_cert_hash),
                              &computed_leaf_cert_hash_len);
    if (status != PSA_SUCCESS) {
        return ATTEST_TOKEN_ERR_GENERAL;
    }

    if (x5t_hash->ptr == NULL || x5t_hash->len != computed_leaf_cert_hash_len) {
        return ATTEST_TOKEN_ERR_COSE_VALIDATION;
    }

    hash_cmp_result = memcmp(x5t_hash->ptr, computed_leaf_cert_hash, x5t_hash->len);
    if (hash_cmp_result) {
        return ATTEST_TOKEN_ERR_COSE_VALIDATION;
    }

    return ATTEST_TOKEN_ERR_SUCCESS;
}

/*
 * Public function. See attest_token_decode.h
 */
enum attest_token_err_t attest_token_decode_validate_token(struct attest_token_decode_context *me,
                                                           struct q_useful_buf_c token)
{
    enum t_cose_err_t t_cose_error;
    enum attest_token_err_t return_value;
    struct t_cose_sign1_verify_ctx verify_ctx;
    struct t_cose_key attest_key;
    /* Expected cert chain len with Caliptra integation */
    struct q_useful_buf_c cert_chain_storage[6];
    const uint8_t *leaf_public_key_buf;
    size_t leaf_public_key_len;
    const struct q_useful_buf_c *leaf_certificate;
#ifdef RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING
    psa_status_t psa_res;
    uint8_t rak_pub[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
    size_t rak_pub_len;
#endif /* RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING */

    struct t_cose_x5chain_ctx x5chain_ctx = {0};
    struct t_cose_parameter *decoded_params = NULL;

    /* Run the signature verification */

    t_cose_sign1_verify_init(&verify_ctx, 0);

    attest_key.key.handle = TFM_BUILTIN_KEY_ID_IAK;

    t_cose_sign1_set_verification_key(&verify_ctx, attest_key);

    x5chain_ctx.x5chain_data.cert_chain = cert_chain_storage;
    x5chain_ctx.x5chain_data.cert_chain_in_len = ARRAY_SIZE(cert_chain_storage);

    t_cose_sign_set_special_param_decoder(&(verify_ctx.me2), t_cose_sign1_x5chain_cb_dispatcher,
                                          (void *)&x5chain_ctx);

    t_cose_error = t_cose_sign_verify(&(verify_ctx.me2), token,          /* COSE to verify */
                                      NULL_Q_USEFUL_BUF_C, &me->payload, /* Payload from token */
                                      &decoded_params);                  /* Decoded params */

    return_value = map_t_cose_errors(t_cose_error);
    if (return_value != ATTEST_TOKEN_ERR_SUCCESS) {
        goto end;
    }

    if (decoded_params == NULL) {
        return_value = ATTEST_TOKEN_ERR_GENERAL;
        goto end;
    }

    return_value = attest_token_integrity_check_x509_leaf(decoded_params);
    if (return_value != ATTEST_TOKEN_ERR_SUCCESS) {
        goto end;
    }

    return_value = attest_token_get_x509_leaf_cert(decoded_params, &leaf_certificate);
    if (return_value != ATTEST_TOKEN_ERR_SUCCESS) {
        goto end;
    }

    return_value = iak_endorsement_cert_get_public_key(leaf_certificate->ptr, leaf_certificate->len,
                                                       &leaf_public_key_buf, &leaf_public_key_len);
    if (return_value != ATTEST_TOKEN_ERR_SUCCESS) {
        goto end;
    }

#ifdef RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING
    psa_res = psa_export_public_key(TFM_BUILTIN_KEY_ID_IAK, rak_pub, sizeof(rak_pub), &rak_pub_len);
    if (psa_res != PSA_SUCCESS) {
        return_value = ATTEST_TOKEN_ERR_GENERAL;
        goto end;
    }
    /*
     * The generated endorsement certificate is expected to contain the public
     * half of the runtime IAK. The decoder extracts the raw uncompressed EC
     * point from SubjectPublicKeyInfo, so compare it with the raw key export.
     */
    if (leaf_public_key_len != rak_pub_len ||
        memcmp(leaf_public_key_buf, rak_pub, leaf_public_key_len) != 0) {
        return_value = ATTEST_TOKEN_ERR_COSE_VALIDATION;
        goto end;
    }
#else
    if (leaf_public_key_len != sizeof(test_p384_public_key_raw) ||
        memcmp(leaf_public_key_buf, test_p384_public_key_raw, leaf_public_key_len) != 0) {
        return_value = ATTEST_TOKEN_ERR_COSE_VALIDATION;
        goto end;
    }
#endif /* RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING */
end:
    me->last_error = return_value;

    return return_value;
}
