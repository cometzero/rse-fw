/*
 * Copyright (c) 2024-2025, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_PROVISIONING_TESTS_H__
#define __RSE_PROVISIONING_TESTS_H__

#include "test_framework.h"

#ifdef __cplusplus
extern "C" {
#endif

#include "fih.h"
#include "mldsa_crypto_psa.h"

#if defined(RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES)
#define SIGNATURE_ALGO_STR "MLDSA"
#else
#define SIGNATURE_ALGO_STR "ECDSA"
#endif

#if defined(RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES)
#define RSE_PROVISIONING_PRIV_KEY_MAX_SIZE   MLDSA_PRIVATE_KEY_SIZE
#define RSE_PROVISIONING_PUB_KEY_MAX_SIZE    MLDSA_PUBLIC_KEY_SIZE
#else
#define RSE_PROVISIONING_PRIV_KEY_MAX_SIZE   48
#define RSE_PROVISIONING_PUB_KEY_MAX_SIZE    48  /* per coordinate */
#endif

struct rse_provisioning_gen_key_data_t {
    union {
        uint32_t private_key[RSE_PROVISIONING_PRIV_KEY_MAX_SIZE / sizeof(uint32_t)];
        uint8_t private_key_bytes[RSE_PROVISIONING_PRIV_KEY_MAX_SIZE];
    };
#if defined(RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES)
    union {
        uint32_t public_key[RSE_PROVISIONING_PUB_KEY_MAX_SIZE / sizeof(uint32_t)];
        uint8_t public_key_bytes[RSE_PROVISIONING_PUB_KEY_MAX_SIZE];
    };
#else
    union {
        uint32_t public_key_x[RSE_PROVISIONING_PUB_KEY_MAX_SIZE / sizeof(uint32_t)];
        uint8_t public_key_x_bytes[RSE_PROVISIONING_PUB_KEY_MAX_SIZE];
    };
    union {
        uint32_t public_key_y[RSE_PROVISIONING_PUB_KEY_MAX_SIZE / sizeof(uint32_t)];
        uint8_t public_key_y_bytes[RSE_PROVISIONING_PUB_KEY_MAX_SIZE];
    };
#endif
    size_t private_key_len;
#if defined(RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES)
    size_t public_key_len;
#else
    size_t public_key_x_len;
    size_t public_key_y_len;
#endif
};

void rse_bl1_provisioning_test_0001(struct test_result_t *ret);
void rse_bl1_provisioning_test_0002(struct test_result_t *ret);
void rse_bl1_provisioning_test_0003(struct test_result_t *ret);
void rse_bl1_provisioning_test_0004(struct test_result_t *ret);
void rse_bl1_provisioning_test_0005(struct test_result_t *ret);

void rse_bl1_provisioning_test_0101(struct test_result_t *ret);

void rse_bl1_provisioning_test_0201(struct test_result_t *ret);
void rse_bl1_provisioning_test_0202(struct test_result_t *ret);

void rse_bl1_provisioning_test_0301(struct test_result_t *ret);
void rse_bl1_provisioning_test_0302(struct test_result_t *ret);

void rse_bl1_provisioning_test_0401(struct test_result_t *ret);
void rse_bl1_provisioning_test_0402(struct test_result_t *ret);
void rse_bl1_provisioning_test_0403(struct test_result_t *ret);
void rse_bl1_provisioning_test_0404(struct test_result_t *ret);
void rse_bl1_provisioning_test_0405(struct test_result_t *ret);
void rse_bl1_provisioning_test_0415(struct test_result_t *ret);
#ifdef RSE_NON_ENDORSED_DM_PROVISIONING
void rse_bl1_provisioning_test_0425(struct test_result_t *ret);
#endif
void rse_bl1_provisioning_test_0406(struct test_result_t *ret);
void rse_bl1_provisioning_test_0407(struct test_result_t *ret);
void rse_bl1_provisioning_test_0408(struct test_result_t *ret);
void rse_bl1_provisioning_test_0409(struct test_result_t *ret);

void rse_bl1_provisioning_test_0501(struct test_result_t *ret);
void rse_bl1_provisioning_test_0502(struct test_result_t *ret);
void rse_bl1_provisioning_test_0510(struct test_result_t *ret);
void rse_bl1_provisioning_test_0511(struct test_result_t *ret);

#ifdef RSE_ROTPK_REVOCATION
void rse_bl1_provisioning_test_0600(struct test_result_t *ret);
void rse_bl1_provisioning_test_0601(struct test_result_t *ret);
void rse_bl1_provisioning_test_0602(struct test_result_t *ret);
void rse_bl1_provisioning_test_0603(struct test_result_t *ret);
void rse_bl1_provisioning_test_0604(struct test_result_t *ret);
void rse_bl1_provisioning_test_0605(struct test_result_t *ret);
void rse_bl1_provisioning_test_0606(struct test_result_t *ret);
void rse_bl1_provisioning_test_0607(struct test_result_t *ret);
void rse_bl1_provisioning_test_0610(struct test_result_t *ret);
void rse_bl1_provisioning_test_0611(struct test_result_t *ret);
#endif

#ifdef RSE_NON_ENDORSED_DM_PROVISIONING
void rse_bl1_provisioning_test_0700(struct test_result_t *ret);
void rse_bl1_provisioning_test_0701(struct test_result_t *ret);
void rse_bl1_provisioning_test_0702(struct test_result_t *ret);
#ifdef RSE_ROTPK_REVOCATION
void rse_bl1_provisioning_test_0703(struct test_result_t *ret);
void rse_bl1_provisioning_test_0704(struct test_result_t *ret);
#endif
#endif

#ifdef __cplusplus
}
#endif

#endif /* __RSE_PROVISIONING_TESTS_H__ */
