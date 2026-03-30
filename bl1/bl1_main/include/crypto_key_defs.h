/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef BL1_MAIN_CRYPTO_KEY_DEFS_H
#define BL1_MAIN_CRYPTO_KEY_DEFS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Size in bytes of the hardware unique key. */
#ifndef HUK_SIZE
#define HUK_SIZE (32)
#endif /* HUK_SIZE */

/** @brief Size in bytes of the global unique key. */
#ifndef GUK_SIZE
#define GUK_SIZE (32)
#endif /* GUK_SIZE */

/** @brief Size in bytes of the BL2 image encryption key. */
#ifndef BL2_ENCRYPTION_KEY_SIZE
#define BL2_ENCRYPTION_KEY_SIZE (32)
#endif /* BL2_ENCRYPTION_KEY_SIZE */

/** @brief Default number of BL1 signers supported by BL1 main-compatible images. */
#ifndef TFM_BL1_MAIN_SIGNER_AMOUNT
#define TFM_BL1_MAIN_SIGNER_AMOUNT 1
#endif /* TFM_BL1_MAIN_SIGNER_AMOUNT */

/**
 * @brief Key IDs associated to usable keys by BL1
 *
 */
enum tfm_bl1_key_id_t {
    TFM_BL1_KEY_HUK,
    TFM_BL1_KEY_GUK,
    TFM_BL1_KEY_BL2_ENCRYPTION,
    TFM_BL1_KEY_IAK_SEED,

    TFM_BL1_KEY_ROTPK_0,
    TFM_BL1_KEY_ROTPK_MAX = TFM_BL1_KEY_ROTPK_0 + TFM_BL1_MAIN_SIGNER_AMOUNT,

    TFM_BL1_KEY_USER,
};

#ifdef __cplusplus
}
#endif

#endif /* BL1_MAIN_CRYPTO_KEY_DEFS_H */
