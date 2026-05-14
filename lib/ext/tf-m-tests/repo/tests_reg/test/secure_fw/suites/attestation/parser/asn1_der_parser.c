/*
 * Copyright (c) 2026, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * See BSD-3-Clause license in README.md
 */

#include <assert.h>

#include "asn1_der_parser.h"

#define ASN1_INTEGER     (0x02)
#define ASN1_BIT_STRING  (0x03)
#define ASN1_SEQUENCE    (0x30)
#define ASN1_CONTEXT_0   (0xA0)

static int asn1_get_der_tlv(const uint8_t **ptr, const uint8_t *end,
                            uint8_t expected_tag, const uint8_t **value,
                            size_t *value_len)
{
    const uint8_t *cursor;
    size_t len = 0;
    uint8_t length_byte;
    uint8_t length_bytes;

    assert(ptr != NULL);
    assert(*ptr != NULL);
    assert(end != NULL);
    assert(value != NULL);
    assert(value_len != NULL);

    if (*ptr >= end) {
        return ASN1_DER_PARSER_ERR_TRUNCATED;
    }

    /* DER uses tag-length-value encoding. Validate the tag first, then leave
     * cursor pointing at the first length byte.
     */
    cursor = *ptr;
    if (*cursor++ != expected_tag) {
        return ASN1_DER_PARSER_ERR_UNEXPECTED_TAG;
    }

    if (cursor >= end) {
        return ASN1_DER_PARSER_ERR_TRUNCATED;
    }

    length_byte = *cursor++;
    if ((length_byte & 0x80) == 0) {
        /* Short form length: the low seven bits are the content length. */
        len = length_byte;
    } else {
        /* Long form length: the low seven bits say how many subsequent bytes
         * make up the big-endian content length.
         */
        length_bytes = length_byte & 0x7F;
        if (length_bytes == 0 || length_bytes > sizeof(len)) {
            return ASN1_DER_PARSER_ERR_INVALID_LENGTH;
        }

        if ((size_t)(end - cursor) < length_bytes) {
            return ASN1_DER_PARSER_ERR_TRUNCATED;
        }

        /* DER requires the shortest possible length encoding. */
        if (cursor[0] == 0) {
            return ASN1_DER_PARSER_ERR_INVALID_LENGTH;
        }

        for (uint8_t i = 0; i < length_bytes; i++) {
            len = (len << 8) | cursor[i];
        }

        if (len < 0x80) {
            return ASN1_DER_PARSER_ERR_INVALID_LENGTH;
        }

        cursor += length_bytes;
    }

    /* The parsed TLV must fit inside the caller-provided DER container. */
    if ((size_t)(end - cursor) < len) {
        return ASN1_DER_PARSER_ERR_TRUNCATED;
    }

    *value = cursor;
    *value_len = len;

    /* Beginning of the next ASN.1 object or end payload */
    *ptr = cursor + len;

    return ASN1_DER_PARSER_SUCCESS;
}

static int asn1_skip_der_tlv(const uint8_t **ptr, const uint8_t *end,
                             uint8_t expected_tag)
{
    const uint8_t *value;
    size_t value_len;

    return asn1_get_der_tlv(ptr, end, expected_tag, &value, &value_len);
}

/*
 * X.509 Certificate ASN.1 structure:
 *
 * Certificate ::= SEQUENCE {
 *     tbsCertificate        TBSCertificate,
 *     signatureAlgorithm    AlgorithmIdentifier,
 *     signatureValue        BIT STRING
 * }
 *
 * TBSCertificate ::= SEQUENCE {
 *     version               [0] EXPLICIT Version DEFAULT v1
 *     serialNumber          CertificateSerialNumber,
 *     signature             AlgorithmIdentifier,
 *     issuer                Name,
 *     validity              Validity,
 *     subject               Name,
 *     subjectPublicKeyInfo  SubjectPublicKeyInfo,
 *     issuerUniqueID        [1] IMPLICIT UniqueIdentifier OPTIONAL,
 *     subjectUniqueID       [2] IMPLICIT UniqueIdentifier OPTIONAL,
 *     extensions            [3] EXPLICIT Extensions OPTIONAL
 * }
 *
 * Validity ::= SEQUENCE {
 *     notBefore             Time,
 *     notAfter              Time
 * }
 *
 * Time ::= CHOICE {
 *     utcTime               UTCTime,
 *     generalTime           GeneralizedTime
 * }
 *
 * SubjectPublicKeyInfo ::= SEQUENCE {
 *     algorithm             AlgorithmIdentifier,
 *     subjectPublicKey      BIT STRING
 * }
 *
 * AlgorithmIdentifier ::= SEQUENCE {
 *     algorithm             OBJECT IDENTIFIER,
 *     parameters            ANY DEFINED BY algorithm OPTIONAL
 * }
 *
 * https://datatracker.ietf.org/doc/html/rfc5280#section-4.1
 */
int iak_endorsement_cert_get_public_key(const uint8_t *cert_ptr,
                                        size_t cert_size,
                                        const uint8_t **public_key,
                                        size_t *public_key_size)
{
    const uint8_t *cert_end;
    const uint8_t *cert_seq;
    const uint8_t *cert_seq_end;
    const uint8_t *cert_seq_ptr;
    const uint8_t *tbs_cert;
    const uint8_t *tbs_cert_end;
    const uint8_t *tbs_cert_ptr;
    const uint8_t *subject_public_key_info;
    const uint8_t *subject_public_key_info_end;
    const uint8_t *subject_public_key_info_ptr;
    const uint8_t *subject_public_key;
    size_t len;
    int ret;

    assert(cert_ptr != NULL);
    assert(public_key != NULL);
    assert(public_key_size != NULL);

    if (cert_size == 0) {
        return ASN1_DER_PARSER_ERR_EMPTY_INPUT;
    }

    *public_key = NULL;
    *public_key_size = 0;

    /* Start at Certificate ::= SEQUENCE and require the top-level DER object to
     * consume exactly the input buffer.
     */
    cert_end = cert_ptr + cert_size;
    cert_seq_ptr = cert_ptr;

    ret = asn1_get_der_tlv(&cert_seq_ptr, cert_end, ASN1_SEQUENCE, &cert_seq,
                           &len);
    if (ret != ASN1_DER_PARSER_SUCCESS) {
        return ret;
    }

    if (cert_seq_ptr != cert_end) {
        return ASN1_DER_PARSER_ERR_TRAILING_DATA;
    }

    cert_seq_end = cert_seq + len;
    cert_seq_ptr = cert_seq;

    /* The first Certificate child is TBSCertificate, which contains the subject
     * public key before the signatureAlgorithm and signatureValue fields.
     */
    ret = asn1_get_der_tlv(&cert_seq_ptr, cert_seq_end, ASN1_SEQUENCE,
                           &tbs_cert, &len);
    if (ret != ASN1_DER_PARSER_SUCCESS) {
        return ret;
    }

    tbs_cert_end = tbs_cert + len;
    tbs_cert_ptr = tbs_cert;

    /* The public key is stored in TBSCertificate.subjectPublicKeyInfo. The
     * fields before it are not needed here, so skip each complete ASN.1 object
     * until tbs_cert_ptr points at subjectPublicKeyInfo.
     */
    if (tbs_cert_ptr >= tbs_cert_end) {
        return ASN1_DER_PARSER_ERR_TRUNCATED;
    }

    /* Version is [0] EXPLICIT and hence optional in X.509. We skip it only
     * when present. asn1_skip_der_tlv() advances tbs_cert_ptr over the whole
     * tag-length-value object, so the next read starts at serialNumber.
     */
    if (*tbs_cert_ptr == ASN1_CONTEXT_0) {
        ret = asn1_skip_der_tlv(&tbs_cert_ptr, tbs_cert_end, ASN1_CONTEXT_0);
        if (ret != ASN1_DER_PARSER_SUCCESS) {
            return ret;
        }
    }

    /* Skip TBSCertificate.serialNumber: CertificateSerialNumber is an INTEGER. */
    ret = asn1_skip_der_tlv(&tbs_cert_ptr, tbs_cert_end, ASN1_INTEGER);
    if (ret != ASN1_DER_PARSER_SUCCESS) {
        return ret;
    }

    /* Skip TBSCertificate.signature: AlgorithmIdentifier is a SEQUENCE. */
    ret = asn1_skip_der_tlv(&tbs_cert_ptr, tbs_cert_end, ASN1_SEQUENCE);
    if (ret != ASN1_DER_PARSER_SUCCESS) {
        return ret;
    }

    /* Skip TBSCertificate.issuer: Name is encoded as a SEQUENCE. */
    ret = asn1_skip_der_tlv(&tbs_cert_ptr, tbs_cert_end, ASN1_SEQUENCE);
    if (ret != ASN1_DER_PARSER_SUCCESS) {
        return ret;
    }

    /* Skip TBSCertificate.validity: Validity is a SEQUENCE of two Time values. */
    ret = asn1_skip_der_tlv(&tbs_cert_ptr, tbs_cert_end, ASN1_SEQUENCE);
    if (ret != ASN1_DER_PARSER_SUCCESS) {
        return ret;
    }

    /* Skip TBSCertificate.subject: Name is encoded as a SEQUENCE. */
    ret = asn1_skip_der_tlv(&tbs_cert_ptr, tbs_cert_end, ASN1_SEQUENCE);
    if (ret != ASN1_DER_PARSER_SUCCESS) {
        return ret;
    }

    /* SubjectPublicKeyInfo ::= SEQUENCE { algorithm, subjectPublicKey }. */
    ret = asn1_get_der_tlv(&tbs_cert_ptr, tbs_cert_end, ASN1_SEQUENCE,
                           &subject_public_key_info, &len);
    if (ret != ASN1_DER_PARSER_SUCCESS) {
        return ret;
    }

    subject_public_key_info_end = subject_public_key_info + len;
    subject_public_key_info_ptr = subject_public_key_info;

    /* Skip SubjectPublicKeyInfo.algorithm: the caller only needs the EC point,
     * not the algorithm OID or optional parameters.
     */
    ret = asn1_skip_der_tlv(&subject_public_key_info_ptr,
                            subject_public_key_info_end, ASN1_SEQUENCE);
    if (ret != ASN1_DER_PARSER_SUCCESS) {
        return ret;
    }

    /* Read SubjectPublicKeyInfo.subjectPublicKey. It is a BIT STRING whose
     * first payload byte is the unused-bits count; for an EC point it must be 0.
     */
    ret = asn1_get_der_tlv(&subject_public_key_info_ptr,
                           subject_public_key_info_end, ASN1_BIT_STRING,
                           &subject_public_key, &len);
    if (ret != ASN1_DER_PARSER_SUCCESS) {
        return ret;
    }

    if (subject_public_key_info_ptr != subject_public_key_info_end) {
        return ASN1_DER_PARSER_ERR_TRAILING_DATA;
    }

    if (len < 1 || subject_public_key[0] != 0) {
        return ASN1_DER_PARSER_ERR_INVALID_BITSTR;
    }

    /* Drop the BIT STRING unused-bits byte and return only the raw EC point. */
    *public_key = subject_public_key + 1;
    *public_key_size = len - 1;

    return ASN1_DER_PARSER_SUCCESS;
}
