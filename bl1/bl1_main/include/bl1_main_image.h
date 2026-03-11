/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __BL1_MAIN_IMAGE_H__
#define __BL1_MAIN_IMAGE_H__

#include "image.h"

/** @brief BL1 main image descriptor type. */
typedef struct bl1_2_image_t bl1_main_image_t;

/** @brief Hash algorithm used for BL1 main image measurements. */
#define TFM_BL1_MAIN_MEASUREMENT_HASH_ALG       TFM_BL1_2_MEASUREMENT_HASH_ALG
/** @brief Maximum size in bytes of a BL1 main image measurement hash. */
#define TFM_BL1_MAIN_MEASUREMENT_HASH_MAX_SIZE  TFM_BL1_2_MEASUREMENT_HASH_MAX_SIZE
/** @brief Maximum size in bytes of a BL1 main image ROTPK. */
#define TFM_BL1_MAIN_ROTPK_MAX_SIZE             TFM_BL1_2_ROTPK_MAX_SIZE
/** @brief Maximum size in bytes of a BL1 main image ROTPK hash. */
#define TFM_BL1_MAIN_ROTPK_HASH_MAX_SIZE        TFM_BL1_2_ROTPK_HASH_MAX_SIZE
/** @brief Number of BL1 main image signers supported by the platform. */
#define TFM_BL1_MAIN_SIGNER_AMOUNT              TFM_BL1_2_SIGNER_AMOUNT
/** @brief ECDSA curve used to verify BL1 main images. */
#define TFM_BL1_MAIN_ECDSA_CURVE                TFM_BL1_2_ECDSA_CURVE
/** @brief Expected magic value for encrypted BL1 main images. */
#define TFM_BL1_MAIN_IMAGE_DECRYPT_MAGIC_EXPECTED TFM_BL1_2_IMAGE_DECRYPT_MAGIC_EXPECTED

#if defined(TFM_BL1_2_ENABLE_LMS)
/** @brief Enables LMS verification support for BL1 main images. */
#define TFM_BL1_MAIN_ENABLE_LMS TFM_BL1_2_ENABLE_LMS
#endif

#if defined(TFM_BL1_2_ENABLE_ECDSA)
/** @brief Enables ECDSA verification support for BL1 main images. */
#define TFM_BL1_MAIN_ENABLE_ECDSA TFM_BL1_2_ENABLE_ECDSA
#endif

#if defined(TFM_BL1_2_ENABLE_ROTPK_POLICIES)
/** @brief Enables ROTPK policy checks for BL1 main images. */
#define TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES TFM_BL1_2_ENABLE_ROTPK_POLICIES
#endif

#if defined(TFM_BL1_2_IMAGE_BINDING)
/** @brief Enables image binding support for BL1 main images. */
#define TFM_BL1_MAIN_IMAGE_BINDING TFM_BL1_2_IMAGE_BINDING
#endif

#if defined(TFM_BL1_2_EMBED_ROTPK_IN_IMAGE)
/** @brief Indicates that the BL1 main image embeds its ROTPK. */
#define TFM_BL1_MAIN_EMBED_ROTPK_IN_IMAGE TFM_BL1_2_EMBED_ROTPK_IN_IMAGE
#endif

#if defined(TFM_BL1_2_IMAGE_ENCRYPTION)
/** @brief Enables encrypted BL1 main image support. */
#define TFM_BL1_MAIN_IMAGE_ENCRYPTION TFM_BL1_2_IMAGE_ENCRYPTION
#endif

#endif /* __BL1_MAIN_IMAGE_H__ */
