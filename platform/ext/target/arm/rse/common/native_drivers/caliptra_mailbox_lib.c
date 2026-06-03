/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <string.h>

#include "caliptra_mailbox_lib.h"
#include "caliptra_drv.h"

/* Check configs */
#include "bl1_main_config.h"
#include "rse_otp_config.h"
#include "rse_rom_config.h"
#include "rse_rotpk_policy.h"
#if (RSE_OTP_CONFIG_BL1_MAIN_HASH_SIZE != CALIPTRA_HASH_SIZE) || \
    (TFM_BL1_MAIN_MEASUREMENT_HASH_MAX_SIZE != CALIPTRA_HASH_SIZE) || \
    (RSE_ROTPK_MAX_SIZE > CALIPTRA_HASH_SIZE)
#error "Caliptra supports only SHA384 hashes"
#endif

#define MIN(x,y) ((x) > (y) ? (y) : (x))

enum caliptra_mailbox_commands {
    CALIPTRA_CMD_STASH_MEASUREMENT  = 0x4D454153, /* "MEAS" */

    CALIPTRA_CMD_MAX = UINT32_MAX
};

enum caliptra_mailbox_error_t caliptra_stash_measurement(struct caliptra_dev_t *dev,
                                                         uint32_t metadata,
                                                         const uint8_t *measurement,
                                                         size_t measurement_size,
                                                         const uint8_t *context,
                                                         size_t context_size,
                                                         uint32_t svn)
{
    enum caliptra_mailbox_error_t err = (enum caliptra_mailbox_error_t)CALIPTRA_ERROR_NONE;
    size_t dataout_len = 0;

    if ((dev == NULL) || (measurement == NULL) || (context == NULL) ||
        (measurement_size != CALIPTRA_HASH_SIZE)) {
        return CALIPTRA_ERROR_STASH_MEASUREMENT_INVALID_ARGUMENT;
    }

    struct {
        uint32_t metadata;                       /* 4-byte measurement identifier. */
        uint8_t measurement[CALIPTRA_HASH_SIZE]; /* Data to measure into DPE. */
        uint8_t context[CALIPTRA_HASH_SIZE];     /* Context field for svn */
        uint32_t svn;                            /* Security version number passed to the DPE to be used in the derived child. */
    } __attribute__((packed)) payload = { 0 };

    struct {
        uint32_t fips_status;                    /* Indicates if the command is FIPS approved or an error. */
        uint32_t dpe_result;                     /* Result code of DPE DeriveContext command. */
    } __attribute__((packed)) results = { 0 };

    payload.metadata = metadata;
    memcpy(payload.measurement, measurement, measurement_size);
    memcpy(payload.context, context, MIN(context_size, CALIPTRA_HASH_SIZE));
    payload.svn = svn;

    dataout_len = sizeof(results);
    err = caliptra_mailbox_send_cmd(dev, CALIPTRA_CMD_STASH_MEASUREMENT, (uint8_t *)&payload,
                                    sizeof(payload), (uint8_t *)&results, &dataout_len);

    if (err == (enum caliptra_mailbox_error_t)CALIPTRA_ERROR_NONE) {
        if (results.fips_status) {
            err = CALIPTRA_ERROR_MAILBOX_FIPS_ERROR;
        }

        if (results.dpe_result) {
            err = CALIPTRA_ERROR_MAILBOX_DPE_ERROR;
        }
    }

    return (enum caliptra_mailbox_error_t)err;
}
