/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * Test-side mirror of struct rse_persistent_data for Python parsing.
 * Pointer fields are represented by fixed-width scalars so tfm_tools.c_struct
 * can reconstruct the SRAM layout.
 */

#ifndef __TEST_RSE_PERSISTENT_DATA_LAYOUT_H__
#define __TEST_RSE_PERSISTENT_DATA_LAYOUT_H__

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config_tfm.h"
#include "rse_otp_config.h"
#include "rse_provisioning_message.h"
#include "region_defs.h"

#ifdef RSE_SUBPLATFORM_PAL_PERSISTENT_DATA
#include "rse_subplatform_persistent_data.h"
#endif

struct rse_persistent_data {
    struct rse_bl1_persistent_data {
        uintptr_t provisioning_blob_buf;
        size_t provisioning_blob_buf_size;
        uint8_t bl1_main_hash[RSE_OTP_CONFIG_BL1_MAIN_HASH_SIZE];
        uint32_t bl1_main_patch_version;
        uint8_t provisioning_staging_status;
        struct {
            uint32_t certified_debug_vector[4];
            uint32_t mac_tag[4];
            uint32_t cookie;
        } debug_request;
        struct {
            struct rse_provisioning_reply_t cod_reply;
            bool cod_reply_is_valid;
        };
    } bl1_data;

#ifdef RSE_SUBPLATFORM_PAL_PERSISTENT_DATA
    struct rse_subplatform_persistent_data subplatform_data;
#endif

    struct rse_persistent_shared_data {
        uint32_t shared_boot_measurement[SHARED_BOOT_MEASUREMENT_SIZE / sizeof(uint32_t)];
        uint32_t runtime_to_boot_data[RUNTIME_SERVICE_TO_BOOT_SHARED_REGION_SIZE / sizeof(uint32_t)];
    } shared_data;

#ifndef RSE_PERSISTENT_DATA_FLAG_REG_ADDR
    uint32_t flags_data;
#endif
};

#endif
