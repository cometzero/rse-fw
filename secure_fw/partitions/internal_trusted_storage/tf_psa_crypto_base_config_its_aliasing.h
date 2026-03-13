/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __TF_PSA_CRYPTO_BASE_CONFIG_ITS_ALIASING_H__
#define __TF_PSA_CRYPTO_BASE_CONFIG_ITS_ALIASING_H__

#ifdef __cplusplus
extern "C" {
#endif

#define MBEDTLS_PSA_CRYPTO_C
#define MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG

#define PSA_WANT_ALG_CCM                        1
#define PSA_WANT_ALG_CTR                        1
#define PSA_WANT_ALG_SP800_108_COUNTER_CMAC     1
#define PSA_WANT_KEY_TYPE_AES                   1
#define PSA_WANT_ALG_SHA_256                    1

#if defined(CRYPTO_HW_ACCELERATOR) && defined(TF_PSA_CRYPTO_ACCELERATOR_CONFIG_FILE)
#include TF_PSA_CRYPTO_ACCELERATOR_CONFIG_FILE
#endif


#ifdef __cplusplus
}
#endif

#endif /* __TF_PSA_CRYPTO_BASE_CONFIG_ITS_ALIASING_H__ */
