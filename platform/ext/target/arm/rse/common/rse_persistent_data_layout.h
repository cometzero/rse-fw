/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __RSE_PERSISTENT_DATA_LAYOUT_H__
#define __RSE_PERSISTENT_DATA_LAYOUT_H__

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#include "config_tfm.h"
#include "region_defs.h"
#include "rse_provisioning_message.h"
#include "rse_otp_config.h"

#ifndef __ALIGNED
#define __ALIGNED(x) __attribute__((aligned(x)))
#endif

#ifdef RSE_SUBPLATFORM_PAL_PERSISTENT_DATA
#include "rse_subplatform_persistent_data.h"
#endif /* RSE_SUBPLATFORM_PAL_PERSISTENT_DATA */

struct rse_lfsr_delay_state_t {
    uint32_t state;
    uint32_t count;
};

/*
 * Data in this struct is expected to persist over multiple RSE cold resets,
 * stored in SRAM.
 */
struct rse_persistent_data {
    /* Data in this part of the struct is used by ROM */
    struct rse_bl1_persistent_data {
        /* Provisioning blob buffer pointer */
        uint32_t *provisioning_blob_buf;
        size_t provisioning_blob_buf_size;
        /* BL1 loader stored verified BL1 main hash */
        uint8_t bl1_main_hash[RSE_OTP_CONFIG_BL1_MAIN_HASH_SIZE];
        uint32_t bl1_main_patch_version;
        struct rse_lfsr_delay_state_t lfsr_delay_state;
        /* Used to keep track of the provisioning message which is staged */
        uint8_t provisioning_staging_status;
        /*
         * Vector that to store debug vector for ROM to open for certified
         * debug open
         */
        struct {
            uint32_t certified_debug_vector[4];
            uint32_t mac_tag[4];
            uint32_t cookie;
        } debug_request;
        /*
         * Cookie used to stage SoC UID generation across a reset into secure
         * provisioning mode.
         */
        uint32_t soc_uid_generation_request_cookie;
        /*
         * FIXME: rse_provisioning_reply_t might not get resolved in
         * BL2/runtime.
         */
        /* This stores ~200B of COD reply in SRAM instead of wasting BL1 DATA
         * region
         */
        struct {
            __ALIGNED(4)
            struct rse_provisioning_reply_t cod_reply;
            /*!< Stored COD reply in SRAM */
            bool cod_reply_is_valid; /*!< Whether COD reply is valid */
        };
    } bl1_data;

#ifdef RSE_SUBPLATFORM_PAL_PERSISTENT_DATA
    /*
     * Subplatform-defined data structure for communication between boot stages
     * and runtime software.
     */
    struct rse_subplatform_persistent_data subplatform_data;
#endif /* RSE_SUBPLATFORM_PAL_PERSISTENT_DATA */

    /* Data shared between bootloaders and runtime */
    struct rse_persistent_shared_data {
        uint32_t
            shared_boot_measurement[SHARED_BOOT_MEASUREMENT_SIZE /
                                    sizeof(uint32_t)];
        uint32_t
            runtime_to_boot_data[RUNTIME_SERVICE_TO_BOOT_SHARED_REGION_SIZE /
                                 sizeof(uint32_t)];
    } shared_data;

    struct rse_persistent_rotpk_data {
        struct rse_otp_cm_rotpk_area_t cm_rotpk_area;
        struct rse_otp_dm_rotpk_area_t dm_rotpk_area;
    } rotpk_data;

#ifndef RSE_PERSISTENT_DATA_FLAG_REG_ADDR
    /*
     * Persistent data flags if register not available
     */
    uint32_t flags_data;
#endif /* RSE_PERSISTENT_DATA_FLAG_REG_ADDR */
};

#endif /* __RSE_PERSISTENT_DATA_LAYOUT_H__ */
