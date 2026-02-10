/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __BL1_LOADER_MBEDCRYPTO_CONFIG_H__
#define __BL1_LOADER_MBEDCRYPTO_CONFIG_H__

#ifdef __cplusplus
extern "C" {
#endif

#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#define MBEDTLS_SHA512_C
#define MBEDTLS_SHA384_C

#define MBEDTLS_PSA_CRYPTO_C
#define MBEDTLS_PSA_CRYPTO_EXTERNAL_RNG

#if defined(CRYPTO_HW_ACCELERATOR) && defined(MBEDTLS_ACCELERATOR_CONFIG_FILE)
#include MBEDTLS_ACCELERATOR_CONFIG_FILE
#endif

#ifdef __cplusplus
}
#endif

#endif /* __BL1_LOADER_MBEDCRYPTO_CONFIG_H__ */
