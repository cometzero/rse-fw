/*
 * Copyright (c) 2026, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * See BSD-3-Clause license in README.md
 */

#ifndef __ASN1_DER_PARSER_H__
#define __ASN1_DER_PARSER_H__

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum asn1_der_parser_err_t {
    ASN1_DER_PARSER_SUCCESS = 0,
    ASN1_DER_PARSER_ERR_INVALID_ARG = 1,
    ASN1_DER_PARSER_ERR_EMPTY_INPUT = 2,
    ASN1_DER_PARSER_ERR_TRUNCATED = 3,
    ASN1_DER_PARSER_ERR_UNEXPECTED_TAG = 4,
    ASN1_DER_PARSER_ERR_INVALID_LENGTH = 5,
    ASN1_DER_PARSER_ERR_TRAILING_DATA = 6,
    ASN1_DER_PARSER_ERR_INVALID_BITSTR = 7,
};

/**
 * \brief Parse a DER-encoded IAK endorsement certificate and return the raw
 *        public key from SubjectPublicKeyInfo.
 *
 * \param[in]  cert_ptr        DER-encoded X.509 certificate.
 * \param[in]  cert_size       Size of \p cert_ptr in bytes.
 * \param[out] public_key      Raw public key pointer inside \p cert_ptr.
 * \param[out] public_key_size Size of \p public_key in bytes.
 *
 * \return ASN1_DER_PARSER_SUCCESS on success, or an ASN1_DER_PARSER_ERR_*
 *         value on failure.
 */
int iak_endorsement_cert_get_public_key(const uint8_t *cert_ptr,
                                        size_t cert_size,
                                        const uint8_t **public_key,
                                        size_t *public_key_size);

#ifdef __cplusplus
}
#endif

#endif /* __ASN1_DER_PARSER_H__ */
