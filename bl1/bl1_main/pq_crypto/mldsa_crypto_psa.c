/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "sign.h"
#include "mldsa_native.h"
#include "tfm_log.h"
#include "tfm_plat_defs.h"
#include "region_defs.h"
#include "crypto.h"
#include "mldsa_crypto_psa.h"
#include <assert.h>

int mldsa_derive_key(uint8_t *seed, uint8_t *private_key, uint8_t *public_key)
{
    int rc;
    rc = mld_sign_keypair_internal(public_key, private_key, seed, NULL);
    if (rc) {
        return PSA_ERROR_GENERIC_ERROR;
    }
    return PSA_SUCCESS;
}

int mldsa_generate_keypair(uint8_t *public_key, uint8_t *private_key)
{
    return mld_sign_keypair(public_key, private_key, NULL);
}

int mldsa_crypto_sign(const uint8_t *private_key, const uint8_t *msg, size_t msg_len,
                      uint8_t *signature, size_t *signature_len)
{
    return mld_sign_signature(signature, signature_len, msg, msg_len, NULL, 0,
                              private_key, NULL);
}

int randombytes(uint8_t *buf, size_t n)
{
    return psa_generate_random(buf, n);
}

int mldsa_crypto_verify(uint8_t *public_key, uint8_t *signature, size_t sig_len,
                        uint8_t *msg, size_t msg_len, uint8_t external_mu)
{
    int rc;

    if (sig_len != MLDSA_SIGNATURE_SIZE) {
        return -1;
    }

    if (!external_mu) {
        rc = mld_sign_verify(signature,
                             sig_len,
                             msg,
                             msg_len,
                             NULL,
                             0,
                             public_key, NULL);
    } else {
        rc = mld_sign_verify_extmu(signature,
                                   sig_len,
                                   msg,
                                   public_key, NULL);
    }

    return rc;
}
