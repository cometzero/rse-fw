/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __BL1_MAIN_CONFIG_H__
#define __BL1_MAIN_CONFIG_H__

#ifndef TFM_BL1_MAIN_SIG_MAX_SIZE
#ifdef TFM_BL1_MAIN_ENABLE_MLDSA
/* MLDSA-87 signature size is 4627 and for
 * alignment reasons the buffer size is 4628
 */
#define TFM_BL1_MAIN_SIG_MAX_SIZE 4628
#else
#define TFM_BL1_MAIN_SIG_MAX_SIZE 1452
#endif /* TFM_BL1_MAIN_ENABLE_MLDSA */
#endif /* TFM_BL1_MAIN_SIG_MAX_SIZE */

#ifndef TFM_BL1_MAIN_SIGNER_AMOUNT
#define TFM_BL1_MAIN_SIGNER_AMOUNT 1
#endif

#ifndef TFM_BL1_MAIN_ROTPK_MAX_SIZE
#ifdef TFM_BL1_MAIN_ENABLE_MLDSA
/* MLDSA Public key is 2592 */
#define TFM_BL1_MAIN_ROTPK_MAX_SIZE 2592
#else
#define TFM_BL1_MAIN_ROTPK_MAX_SIZE 120
#endif /* TFM_BL1_MAIN_ENABLE_MLDSA */
#endif /* TFM_BL1_MAIN_ROTPK_MAX_SIZE */

#ifndef TFM_BL1_MAIN_ROTPK_HASH_MAX_SIZE
#define TFM_BL1_MAIN_ROTPK_HASH_MAX_SIZE 48
#endif

/* These are defined by the build system, change them there */
/* #define TFM_BL1_MAIN_EMBED_ROTPK_IN_IMAGE */
/* #define TFM_BL1_MAIN_IMAGE_ENCRYPTION */
/* #define TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES */
/* #define TFM_BL1_MAIN_IMAGE_BINDING */

/* #define TFM_BL1_MAIN_ENABLE_LMS */
/* #define TFM_BL1_MAIN_ENABLE_ECDSA */

/* #define TFM_BL1_ENABLE_SHA256 */
/* #define TFM_BL1_ENABLE_SHA384 */

#ifndef TFM_BL1_MAIN_ECDSA_CURVE
#define TFM_BL1_MAIN_ECDSA_CURVE TFM_BL1_CURVE_P256
#endif

#ifndef TFM_BL1_MAIN_MEASUREMENT_HASH_ALG
#define TFM_BL1_MAIN_MEASUREMENT_HASH_ALG TFM_BL1_HASH_ALG_SHA256
#endif

#ifndef TFM_BL1_MAIN_MEASUREMENT_HASH_MAX_SIZE
#define TFM_BL1_MAIN_MEASUREMENT_HASH_MAX_SIZE 48
#endif

/* This must be at minimum 0x100-byte aligned */
#ifndef TFM_BL1_MAIN_HEADER_MAX_SIZE
#ifdef TFM_BL1_MAIN_ENABLE_MLDSA
/* Based on MLDSA signature size and public key aligned to 0x100 */
#define TFM_BL1_MAIN_HEADER_MAX_SIZE 0x1D00
#else
#define TFM_BL1_MAIN_HEADER_MAX_SIZE 0xD00
#endif /* TFM_BL1_MAIN_ENABLE_MLDSA */
#endif /* TFM_BL1_MAIN_HEADER_MAX_SIZE */

#endif /* __BL1_MAIN_CONFIG_H__ */
