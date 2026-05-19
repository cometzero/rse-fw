/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __RSE_BOOT_MEASUREMENT_H__
#define __RSE_BOOT_MEASUREMENT_H__

#include <psa/crypto.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

#include "psa/crypto_sizes.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef COUNTERSIGNER_MAX_AMOUNT
#define COUNTERSIGNER_MAX_AMOUNT     4U
#endif /* COUNTERSIGNER_MAX_AMOUNT */

/* Minimum measurement value size that can be requested to store */
#define MEASUREMENT_VALUE_MIN_SIZE          32U
/* Maximum measurement value size that can be requested to store (SHA-384) */
#define MEASUREMENT_VALUE_MAX_SIZE          48U
/* Minimum signer id size that can be requested to store */
#define SIGNER_ID_MIN_SIZE                  0U
/* Maximum signer id size that can be requested to store */
#define SIGNER_ID_MAX_SIZE   MEASUREMENT_VALUE_MAX_SIZE
/* The theoretical maximum image version is: "255.255.65535\0" */
#define VERSION_MAX_SIZE                    14U
/* Example sw_type: "TFM_BLX, AP_BL1, etc." */
#define SW_TYPE_MAX_SIZE                    32U

#define NUM_OF_MEASUREMENT_SLOTS            32U

#define MEASUREMENT_VALUE_INIT_PATTERN        0

struct rse_boot_measurement_version {
    uint8_t major;
    uint8_t minor;
    uint16_t revision;
    uint32_t build_num;
};

/* UINT8_MAX UINT8_MAX UINT16_MAX UINT32_MAX */
#define MAX_RSE_BOOT_MEASUREMENT_VERSION_STR_LEN (size_t) 3 + 3 + 5 + 10

struct rse_boot_measurement_signer_t {
    uint8_t signer_id[SIGNER_ID_MAX_SIZE];
    size_t  signer_id_size;
};

struct rse_boot_measurement_metadata_t {
    struct rse_boot_measurement_signer_t signer;
    struct rse_boot_measurement_version version;
    uint32_t measurement_algo;
    uint8_t  sw_type[SW_TYPE_MAX_SIZE];
    size_t   sw_type_size;
    uint32_t countersigner_amount;
    struct rse_boot_measurement_signer_t countersigners[COUNTERSIGNER_MAX_AMOUNT];
};

struct rse_boot_measurement_value_t {
    uint8_t hash_buf[MEASUREMENT_VALUE_MAX_SIZE];
    uint8_t hash_buf_size;
};

struct rse_boot_measurement_t {
    struct rse_boot_measurement_value_t value;                   /* measurement value */
    struct rse_boot_measurement_metadata_t metadata;             /* metadata */
};

/**
 * \brief Stores single boot measurement and associated metadata in a
 *        non-persistent storage to a known location.
 *
 * \note  The measurement values and associated metadata are stored at a known
 *        location where they can be accessed later at runtime from secure
 *        software.
 *
 * \param[in] index                 In which measurement slot to store,
 *                                  the largest allowed index is 63 (0x3F).
 * \param[in] measurement           Pointer to buffer that stores the
 *                                  measurement value.
 * \param[in] measurement_size      Size of the measurement value in bytes.
 * \param[in] metadata              Pointer to a structure, containing the
 *                                  associated metadata.
 * \param[in] lock_measurement      If true, it locks the measurement slot and
 *                                  it is not allowed the extend it anymore with
 *                                  additional measurement values.
 *
 * \return Returns 0 on success, non-zero otherwise.
 */
int boot_store_measurement(uint8_t index,
                           const uint8_t *measurement,
                           size_t measurement_size,
                           const struct rse_boot_measurement_metadata_t *metadata,
                           bool lock_measurement);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_BOOT_MEASUREMENT_H__ */
