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
#include <assert.h>

void randombytes(uint8_t *buf, size_t n)
{
    /* TODO: Implement this as this is just a dummy implementation */
    WARN("WARNING: This is a dummy implementation for randombytes and \
       should not be used in production enviroment");

    assert(0);
}

fih_ret mldsa_crypto_verify(uint8_t *public_key, uint8_t *signature, size_t sig_len,
                     uint8_t *msg, size_t msg_len, uint8_t external_mu)
{
    int rc;
    FIH_DECLARE(fih_rc, FIH_FAILURE);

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
