/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_IMAGE_VERIFICATION_HELPERS_H__
#define __RSE_IMAGE_VERIFICATION_HELPERS_H__

#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * This helper function is copied from the
 * tf-m-tests/tests_reg/test/secure_fw/suites/crypto/crypto_tests_common.c file.
 */

/**
 * @brief This helper function parses the DER encoding of a ASN.1 specified
 *        ECDSA signature as described by RFC 5480 into a buffer as raw bytes
 *        of the (r,s) integer pair
 *
 * @note  This helper function assumes that the length field of the TLV types
 *        involved is never greater than 127, i.e. the MSB of the length byte
 *        is never set, which is the case for signatures generated up to the
 *        P384 curve. For longer curves, this needs to be revisited.
 *
 * @note  This function considers an encoding as valid even if it contains only
 *        the first integer. It then sets the second integer as zero.
 *
 * @param[in] sig          Buffer containing the ASN.1 DER encoded signature
 * @param[in] sig_len      Size in bytes of the buffer pointed by \a sig
 * @param[out] r_s_pair    Buffer to contain the raw bytes of the (r,s) pair
 * @param[in] r_s_pair_len Size in bytes of the \a r_s_pair buffer. It must
 *                         account for the maximum possible value, i.e. in
 *                         a P384 curve it must 48 * 2 bytes long
 *
 * @return true   The ASN.1 encoding is valid and follows the specification
 * @return false  The ASN.1 encoding is not valid or does not follow the spec
 */
static inline bool parse_signature_from_rfc5480_encoding(const uint8_t *sig,
                                                  size_t sig_len,
                                                  uint8_t *r_s_pair,
                                                  size_t r_s_pair_len)
{
    const uint8_t *start = NULL;
    size_t integer_len = 0;
    size_t integer_offset = 0;
    size_t component_size;

    if ((sig == NULL) || (r_s_pair == NULL) || ((r_s_pair_len % 2) != 0) || (sig_len < 4)) {
        return false;
    }

    if ((sig[0] != 0x30) || ((sig[1] & 0x80) != 0) || ((size_t)sig[1] != (sig_len - 2))) {
        return false;
    }

    component_size = r_s_pair_len / 2;
    memset(r_s_pair, 0, r_s_pair_len);

    if (sig[2] != 0x02) {
        return false;
    }

    integer_len = sig[3];
    integer_offset = 4;
    if ((integer_len == 0) || (integer_offset > sig_len) || (integer_len > (sig_len - integer_offset))) {
        return false;
    }

    start = &sig[integer_offset];
    if ((integer_len > 1) && (start[0] == 0x00)) {
        integer_len--;
        start++;
    }

    if (integer_len > component_size) {
        return false;
    }

    memcpy(&r_s_pair[component_size - integer_len], start, integer_len);

    integer_offset += sig[3];
    if (integer_offset == sig_len) {
        /* This encoding has only one integer, just set the other to zero */
        return true;
    }

    if ((sig_len - integer_offset) < 2) {
        return false;
    }

    if (sig[integer_offset] != 0x02) {
        return false;
    }

    integer_len = sig[integer_offset + 1];
    integer_offset += 2;
    if ((integer_len == 0) || (integer_offset > sig_len) || (integer_len > (sig_len - integer_offset))) {
        return false;
    }

    start = &sig[integer_offset];
    if ((integer_len > 1) && (start[0] == 0x00)) {
        integer_len--;
        start++;
    }

    if ((integer_len > component_size) || ((integer_offset + sig[integer_offset - 1]) != sig_len)) {
        return false;
    }

    memcpy(&r_s_pair[r_s_pair_len - integer_len], start, integer_len);

    return true;
}

#ifdef __cplusplus
}
#endif

#endif /* __RSE_IMAGE_VERIFICATION_HELPERS_H__ */
