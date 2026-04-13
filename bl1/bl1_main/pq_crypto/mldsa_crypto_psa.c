/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "sign.h"
#include "mldsa_native.h"
#include "fih.h"
#include "tfm_log.h"
#include "tfm_plat_defs.h"
#include "region_defs.h"
#include "crypto.h"
#include "mldsa_crypto_psa.h"
#include <assert.h>

fih_ret mldsa_generate_keypair(uint8_t *public_key, uint8_t *private_key)
{
    int rc;
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    rc = mld_sign_keypair(public_key, private_key, NULL);
    fih_rc = fih_ret_encode_zero_equality(rc);
    FIH_RET(fih_rc);
}

fih_ret mldsa_crypto_sign(const uint8_t *private_key, const uint8_t *msg, size_t msg_len,
                          uint8_t *signature, size_t *signature_len)
{
    int rc;
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    rc = mld_sign_signature(signature, signature_len, msg, msg_len, NULL, 0,
                            private_key, NULL);
    fih_rc = fih_ret_encode_zero_equality(rc);
    FIH_RET(fih_rc);
}

int randombytes(uint8_t *buf, size_t n)
{
    return psa_generate_random(buf, n);
}

fih_ret mldsa_crypto_verify(uint8_t *public_key, uint8_t *signature, size_t sig_len,
                     uint8_t *msg, size_t msg_len, uint8_t external_mu)
{
    int rc;
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    if (sig_len != MLDSA_SIGNATURE_SIZE) {
        FIH_RET(fih_rc);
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

    fih_rc = fih_ret_encode_zero_equality(rc);
    FIH_RET(fih_rc);
}
