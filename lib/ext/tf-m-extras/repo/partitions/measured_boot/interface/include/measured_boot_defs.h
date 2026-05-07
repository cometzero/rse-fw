/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __TFM_MEASURED_BOOT_DEFS_H__
#define __TFM_MEASURED_BOOT_DEFS_H__

#include "measured_boot_api.h"
#include "rse_boot_measurement.h"
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Measured boot message types that distinguish its services */
/* FIXME: Remove support for the old variants */
#define TFM_MEASURED_BOOT_READ              1001U
#define TFM_MEASURED_BOOT_EXTEND            1002U
#define TFM_MEASURED_BOOT_READ_V2           1003U
#define TFM_MEASURED_BOOT_EXTEND_V2         1004U

struct measured_boot_read_iovec_in_t {
    uint8_t index;
    uint8_t sw_type_size;
    uint8_t version_size;
};

struct measured_boot_read_iovec_out_t {
    uint8_t  is_locked;
    uint32_t measurement_algo;
    uint8_t  sw_type[SW_TYPE_MAX_SIZE];
    uint8_t  sw_type_len;
    uint8_t  version[VERSION_MAX_SIZE];
    uint8_t  version_len;
};

struct measured_boot_read_v2_iovec_in_t {
    uint8_t index;
};

struct measured_boot_read_v2_iovec_out_t {
    uint8_t  is_locked;
    struct rse_boot_measurement_t measurement;
};

struct measured_boot_extend_iovec_t {
    uint8_t  index;
    uint8_t  lock_measurement;
    uint32_t measurement_algo;
    uint8_t  sw_type[SW_TYPE_MAX_SIZE];
    uint8_t  sw_type_size;
};

struct measured_boot_extend_v2_iovec_t {
    uint8_t  index;
    uint8_t  lock_measurement;
    uint32_t measurement_algo;
    struct rse_boot_measurement_version version;
    uint8_t  sw_type[SW_TYPE_MAX_SIZE];
    uint8_t  sw_type_size;
    uint32_t countersigner_amount;
};

#ifdef __cplusplus
}
#endif

#endif /* __TFM_MEASURED_BOOT_DEFS_H__ */
