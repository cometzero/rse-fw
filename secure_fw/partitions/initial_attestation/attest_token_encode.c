/*
 * attest_token_encode.c
 *
 * Copyright (c) 2018-2019, Laurence Lundblade. All rights reserved.
 *
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * See BSD-3-Clause license in README.md
 */

#include "attest_token.h"
#include "config_tfm.h"
#include "platform_error_codes.h"
#include "qcbor/qcbor.h"
#include "tfm_attest_hal.h"
#include "tfm_utils.h"
#ifdef SYMMETRIC_INITIAL_ATTESTATION
#include "t_cose/t_cose_mac_compute.h"
#else
#include "t_cose/t_cose_sign1_sign.h"
#endif
#include "t_cose/t_cose_common.h"
#include "t_cose/q_useful_buf.h"
#include "psa/crypto.h"
#include "attest_key.h"
#include "tfm_crypto_defs.h"
#include "tfm_log.h"
#include "rse_asn1_encoding.h"

/**
 * \file attest_token_encode.c
 *
 * \brief Attestation token creation implementation
 */

/**
 * \brief Map t_cose error to attestation token error.
 *
 * \param[in] err   The t_cose error to map.
 *
 * \return the attestation token error.
 */
static enum attest_token_err_t t_cose_err_to_attest_err(enum t_cose_err_t err)
{
    switch(err) {

    case T_COSE_SUCCESS:
        return ATTEST_TOKEN_ERR_SUCCESS;

    case T_COSE_ERR_UNSUPPORTED_HASH:
        return ATTEST_TOKEN_ERR_HASH_UNAVAILABLE;

    case T_COSE_ERR_TOO_SMALL:
        return ATTEST_TOKEN_ERR_TOO_SMALL;

    default:
        /* A lot of the errors are not mapped because they are
         * primarily internal errors that should never happen. They
         * end up here.
         */
        return ATTEST_TOKEN_ERR_GENERAL;
    }
}

#ifdef SYMMETRIC_INITIAL_ATTESTATION
/*
 * Outline of token creation. Much of this occurs inside
 * t_cose_mac_encode_parameters() and t_cose_mac_encode_tag().
 *
 * - Create encoder context
 * - Open the CBOR array that hold the \c COSE_Mac0
 * - Write COSE Headers
 *   - Protected Header
 *      - Algorithm ID
 *   - Unprotected Headers
 *     - Key ID
 * - Open payload bstr
 *   - Write payload data, maybe lots of it
 *   - Get bstr that is the encoded payload
 * - Compute tag
 *   - Create a separate encoder context for \c MAC_structure
 *     - Encode CBOR context identifier
 *     - Encode protected headers
 *     - Encode an empty bstr for external_aad
 *     - Add one more empty bstr that is a "fake payload"
 *     - Close off \c MAC_structure
 *   - Call MAC API to compute the tag of all but "fake payload" of
 *     \c MAC_structure
 *   - Get payload bstr ptr and length
 *   - Update the real encoded payload into MAC operation
 *   - Complete MAC operation
 * - Write tag into the CBOR output
 * - Close CBOR array holding the \c COSE_Mac0
 */

/*
 * Public function. See attest_token.h
 */
enum attest_token_err_t
attest_token_encode_start(struct attest_token_encode_ctx *me,
                          int32_t key_select,
                          int32_t cose_alg_id,
                          const struct q_useful_buf *out_buf)
{
    psa_key_id_t key_id = TFM_BUILTIN_KEY_ID_IAK;
    struct t_cose_key attest_key;
    enum psa_attest_err_t attest_ret;
    enum t_cose_err_t cose_ret;
    enum attest_token_err_t return_value = ATTEST_TOKEN_ERR_SUCCESS;
    struct q_useful_buf_c attest_key_id;

    /* Remember some of the configuration values */
    me->key_select = key_select;

    t_cose_mac_compute_init(&(me->mac_ctx), 0, cose_alg_id);

    attest_key.key.handle = (uint64_t)key_id;

    attest_ret = attest_get_initial_attestation_key_id(&attest_key_id);
    if (attest_ret != PSA_ATTEST_ERR_SUCCESS) {
        return ATTEST_TOKEN_ERR_GENERAL;
    } else if (!attest_key_id.ptr || !attest_key_id.len) {
        /* In case kid value is invalid, set it to NULL */
        attest_key_id = NULL_Q_USEFUL_BUF_C;
    }

    t_cose_mac_set_computing_key(&(me->mac_ctx),
                                 attest_key,
                                 attest_key_id);

    /* Spin up the CBOR encoder */
    QCBOREncode_Init(&(me->cbor_enc_ctx), *out_buf);

    /* This will cause the cose headers to be encoded and written into
     *  out_buf using me->cbor_enc_ctx
     */
    cose_ret = t_cose_mac_encode_parameters(&(me->mac_ctx),
                                            &(me->cbor_enc_ctx));
    if (cose_ret != T_COSE_SUCCESS) {
        return_value = t_cose_err_to_attest_err(cose_ret);
    }

    /* Wrapping the content of the token (payload) into a byte string
     * which then can be handed over as input to a hashing function
     * as part of signing it.
     */
    QCBOREncode_BstrWrap(&(me->cbor_enc_ctx));
    QCBOREncode_OpenMap(&(me->cbor_enc_ctx));

    return return_value;
}

/*
 * Public function. See attest_token.h
 */
enum attest_token_err_t
attest_token_encode_finish(struct attest_token_encode_ctx *me,
                           struct q_useful_buf_c *completed_token)
{
    enum attest_token_err_t return_value = ATTEST_TOKEN_ERR_SUCCESS;
    struct q_useful_buf_c   payload;
    /* The completed and tagged encoded COSE_Mac0 */
    struct q_useful_buf_c   completed_token_ub;
    QCBORError              qcbor_result;
    enum t_cose_err_t       cose_return_value;

    QCBOREncode_CloseMap(&(me->cbor_enc_ctx));
    QCBOREncode_CloseBstrWrap2(&(me->cbor_enc_ctx), false, &payload);

    /* -- Finish up the COSE_Mac0. This is where the MAC happens -- */
    cose_return_value = t_cose_mac_encode_tag(&(me->mac_ctx),
                                              payload,
                                              &(me->cbor_enc_ctx));
    if (cose_return_value) {
        /* Main errors are invoking the tagging */
        return_value = t_cose_err_to_attest_err(cose_return_value);
        goto Done;
    }

    /* Finally close off the CBOR formatting and get the pointer and length
     * of the resulting COSE_Mac0
     */
    qcbor_result = QCBOREncode_Finish(&(me->cbor_enc_ctx), &completed_token_ub);
    if (qcbor_result == QCBOR_ERR_BUFFER_TOO_SMALL) {
           return_value = ATTEST_TOKEN_ERR_TOO_SMALL;
    } else if (qcbor_result != QCBOR_SUCCESS) {
        /* likely from array not closed, too many closes, ... */
        return_value = ATTEST_TOKEN_ERR_CBOR_FORMATTING;
    } else {
        *completed_token = completed_token_ub;
    }

Done:
    return return_value;
}
#else /* SYMMETRIC_INITIAL_ATTESTATION */
/*
 * Outline of token creation. Much of this occurs inside
 * t_cose_sign1_encode_parameters() and t_cose_sign1_encode_signature().
 *
 * - Create encoder context
 * - Open the CBOR array that hold the \c COSE_Sign1
 * - Write COSE Headers
 *   - Protected Header
 *      - Algorithm ID
 *   - Unprotected Headers
 *     - Key ID
 * - Open payload bstr
 *   - Write payload data, maybe lots of it
 *   - Get bstr that is the encoded payload
 * - Compute signature
 *   - Create a separate encoder context for \c Sig_structure
 *     - Encode CBOR context identifier
 *     - Encode protected headers
 *     - Encode two empty bstr
 *     - Add one more empty bstr that is a "fake payload"
 *     - Close off \c Sig_structure
 *   - Hash all but "fake payload" of \c Sig_structure
 *   - Get payload bstr ptr and length
 *   - Continue hash of the real encoded payload
 *   - Run ECDSA
 * - Write signature into the CBOR output
 * - Close CBOR array holding the \c COSE_Sign1
 */

static enum psa_attest_err_t attest_map_hash_alg_to_cose_id(psa_algorithm_t hash_alg,
                                                            int32_t *cose_alg_id)
{
    if (cose_alg_id == NULL) {
        return PSA_ATTEST_ERR_INVALID_INPUT;
    }

    switch (hash_alg) {
    case PSA_ALG_SHA_256:
        *cose_alg_id = T_COSE_ALGORITHM_SHA_256;
        return PSA_ATTEST_ERR_SUCCESS;
    case PSA_ALG_SHA_384:
        *cose_alg_id = T_COSE_ALGORITHM_SHA_384;
        return PSA_ATTEST_ERR_SUCCESS;
    case PSA_ALG_SHA_512:
        *cose_alg_id = T_COSE_ALGORITHM_SHA_512;
        return PSA_ATTEST_ERR_SUCCESS;
    default:
        return PSA_ATTEST_ERR_INVALID_INPUT;
    }
}

static enum attest_token_err_t
encode_x509_cert(struct attest_token_encode_ctx *me,
                 uint32_t *endorsement_cert_size, const uint8_t **endorsement_cert_buf,
                 struct q_useful_buf_c *x509_cert_chain, size_t x509_cert_chain_len,
                 struct q_useful_buf_c *x5t, uint8_t *endorsement_cert_hash_buf,
                 size_t endorsement_cert_hash_buf_size, struct t_cose_x5chain_ctx *x5chain_ctx,
                 struct t_cose_parameter *x5chain_param, struct t_cose_parameter *x5t_param)
{
    enum psa_attest_err_t attest_ret;
    enum tfm_plat_err_t plat_ret;
    psa_status_t status;
    size_t cert_hash_size;
    int32_t cose_hash_alg_id;
    uint32_t endorsement_cert_len;

    attest_ret = attest_map_hash_alg_to_cose_id(MEASURED_BOOT_HASH_ALG, &cose_hash_alg_id);
    if (attest_ret) {
        return attest_ret;
    }

    plat_ret = tfm_attest_hal_get_endorsement_certificate(&endorsement_cert_len,
                                                          endorsement_cert_buf);
    if (plat_ret != TFM_PLAT_ERR_SUCCESS) {
        return ATTEST_TOKEN_ERR_GENERAL;
    }

    status = psa_hash_compute(MEASURED_BOOT_HASH_ALG, *endorsement_cert_buf,
                              endorsement_cert_len,
                              endorsement_cert_hash_buf,
                              endorsement_cert_hash_buf_size,
                              &cert_hash_size);
    if (status != PSA_SUCCESS) {
        return ATTEST_TOKEN_ERR_GENERAL;
    }

    *endorsement_cert_size = endorsement_cert_len;

    x509_cert_chain->ptr = *endorsement_cert_buf;
    x509_cert_chain->len = endorsement_cert_len;

    x5t->ptr = endorsement_cert_hash_buf;
    x5t->len = cert_hash_size;

    x5chain_ctx->x5chain_data.cert_chain = x509_cert_chain;
    x5chain_ctx->x5chain_data.cert_chain_in_len = x509_cert_chain_len;

    x5chain_ctx->x5t_data.hash.ptr = x5t->ptr;
    x5chain_ctx->x5t_data.hash.len = x5t->len;
    x5chain_ctx->x5t_data.hash_alg_id = cose_hash_alg_id;

    t_cose_param_make_x5chain_x5t(x5chain_ctx, x5chain_param, x5t_param);

    /* x5t_param an element in x5chain_param linked list  */
    t_cose_sign_add_body_header_params(&(me->signer_ctx.me2), x5chain_param);

    return ATTEST_TOKEN_ERR_SUCCESS;
}

/*
 * Public function. See attest_token.h
 */
enum attest_token_err_t attest_token_encode_start(struct attest_token_encode_ctx *me,
                                                  int32_t key_select, int32_t cose_alg_id,
                                                  const struct q_useful_buf *out_buf)
{
    enum attest_token_err_t token_ret;
    enum psa_attest_err_t attest_ret;
    enum t_cose_err_t cose_ret;
    struct t_cose_key attest_key;
    uint32_t endorsement_cert_len;
    struct q_useful_buf_c x509_cert_chain[1];
    struct q_useful_buf_c x5t;
    uint8_t endorsement_cert_hash_buf[PSA_HASH_LENGTH(MEASURED_BOOT_HASH_ALG)];

    const uint8_t *endorsement_cert_buf = NULL;
    psa_key_id_t private_key = TFM_BUILTIN_KEY_ID_IAK;
    struct q_useful_buf_c attest_key_id = NULL_Q_USEFUL_BUF_C;

    /* Remember some of the configuration values */
    me->key_select = key_select;

    attest_ret = attest_get_initial_attestation_key_id(&attest_key_id);
    /* cppcheck-suppress knownConditionTrueFalse */
    if (attest_ret != PSA_ATTEST_ERR_SUCCESS) {
        return ATTEST_TOKEN_ERR_GENERAL;
    }

    t_cose_sign1_sign_init(&(me->signer_ctx), 0, cose_alg_id);

    token_ret = encode_x509_cert(me, &endorsement_cert_len, &endorsement_cert_buf, x509_cert_chain,
                                 ARRAY_SIZE(x509_cert_chain), &x5t, endorsement_cert_hash_buf,
                                 sizeof(endorsement_cert_hash_buf), &me->x5chain_ctx,
                                 &me->x5chain_param, &me->x5t_param);
    if (token_ret != ATTEST_TOKEN_ERR_SUCCESS) {
        return token_ret;
    }

    attest_key.key.handle = (uint64_t)private_key;

    t_cose_sign1_set_signing_key(&(me->signer_ctx), attest_key, attest_key_id);

    /* Spin up the CBOR encoder */
    QCBOREncode_Init(&(me->cbor_enc_ctx), *out_buf);

    /* This will cause the cose headers to be encoded and written into
     *  out_buf using me->cbor_enc_ctx
     */
    cose_ret = t_cose_sign1_encode_parameters(&(me->signer_ctx), &(me->cbor_enc_ctx));
    if (cose_ret) {
        return t_cose_err_to_attest_err(cose_ret);
    }

    QCBOREncode_OpenMap(&(me->cbor_enc_ctx));

    return ATTEST_TOKEN_ERR_SUCCESS;
}

/*
 * Public function. See attest_token.h
 */
enum attest_token_err_t
attest_token_encode_finish(struct attest_token_encode_ctx *me,
                           struct q_useful_buf_c *completed_token)
{
    enum attest_token_err_t return_value = ATTEST_TOKEN_ERR_SUCCESS;
    /* The completed and signed encoded cose_sign1 */
    struct q_useful_buf_c   completed_token_ub;
    QCBORError              qcbor_result;
    enum t_cose_err_t       cose_return_value;

    QCBOREncode_CloseMap(&(me->cbor_enc_ctx));

    /* -- Finish up the COSE_Sign1. This is where the signing happens -- */
    cose_return_value = t_cose_sign1_encode_signature(&(me->signer_ctx),
                                                      &(me->cbor_enc_ctx));
    if (cose_return_value) {
        /* Main errors are invoking the hash or signature */
        return_value = t_cose_err_to_attest_err(cose_return_value);
        goto Done;
    }

    /* Finally close off the CBOR formatting and get the pointer and length
     * of the resulting COSE_Sign1
     */
    qcbor_result = QCBOREncode_Finish(&(me->cbor_enc_ctx), &completed_token_ub);
    if (qcbor_result == QCBOR_ERR_BUFFER_TOO_SMALL) {
           return_value = ATTEST_TOKEN_ERR_TOO_SMALL;
       } else if (qcbor_result != QCBOR_SUCCESS) {
           /* likely from array not closed, too many closes, ... */
           return_value = ATTEST_TOKEN_ERR_CBOR_FORMATTING;
       } else {
           *completed_token = completed_token_ub;
       }

Done:
        return return_value;
}
#endif /* SYMMETRIC_INITIAL_ATTESTATION */

/*
 * Public function. See attest_token.h
 */
QCBOREncodeContext *
attest_token_encode_borrow_cbor_cntxt(struct attest_token_encode_ctx *me)
{
    return &(me->cbor_enc_ctx);
}


/*
 * Public function. See attest_token.h
 */
void attest_token_encode_add_integer(struct attest_token_encode_ctx *me,
                                     int32_t label,
                                     int64_t value)
{
    QCBOREncode_AddInt64ToMapN(&(me->cbor_enc_ctx), label, value);
}


/*
 * Public function. See attest_token.h
 */
void attest_token_encode_add_bstr(struct attest_token_encode_ctx *me,
                                  int32_t label,
                                  const struct q_useful_buf_c *bstr)
{
    QCBOREncode_AddBytesToMapN(&(me->cbor_enc_ctx),
                               label,
                               *bstr);
}


/*
 * Public function. See attest_token.h
 */
void attest_token_encode_add_tstr(struct attest_token_encode_ctx *me,
                                  int32_t label,
                                  const struct q_useful_buf_c *tstr)
{
    QCBOREncode_AddTextToMapN(&(me->cbor_enc_ctx), label, *tstr);
}


/*
 * Public function. See attest_token.h
 */
void attest_token_encode_add_cbor(struct attest_token_encode_ctx *me,
                                  int32_t label,
                                  const struct q_useful_buf_c *encoded)
{
    QCBOREncode_AddEncodedToMapN(&(me->cbor_enc_ctx), label, *encoded);
}
