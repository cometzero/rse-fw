/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "lcm_drv.h"
#include "rse_provisioning_message.h"
#include "tfm_plat_provisioning.h"

#include "region_defs.h"
#include "rse_provisioning_message_handler.h"
#include "rse_provisioning_message_status.h"
#include "rse_provisioning_auth_message_handler.h"
#include "device_definition.h"
#include "fatal_error.h"
#include "tfm_log.h"
#include "tfm_hal_platform.h"
#include "rse_provisioning_aes_key.h"
#include "rse_provisioning_rotpk.h"
#include "rse_persistent_data.h"
#include "rse_bl1_main_helpers.h"
#include "rse_provisioning_comms.h"

#include <assert.h>
#include <string.h>

static bool provisioning_requested_from_recovery;

static enum tfm_plat_err_t
blob_pre_run_hook(const struct rse_provisioning_authentication_header_t *header)
{
#ifdef RSE_ENABLE_CHIP_OUTPUT_DATA
    if (rse_provisioning_master_key_is_setup()) {
        return TFM_PLAT_ERR_SUCCESS;
    }

    /* COD generation derives KEXPORT from the master key even when the
     * blob does not need a provisioning key for authentication or
     * decryption.
     */
    return rse_provisioning_setup_master_key(header);
#else
    (void)header;

    return TFM_PLAT_ERR_SUCCESS;
#endif /* RSE_ENABLE_CHIP_OUTPUT_DATA */
}

static inline bool blob_is_in_sram(const struct rse_provisioning_message_t *message, size_t size)
{
    uintptr_t message_ptr = (uintptr_t)message;

    return (message_ptr <= (UINTPTR_MAX - size)) && (message_ptr >= VM0_BASE_S) &&
           ((message_ptr + size) <= (VM0_BASE_S + VM0_SIZE + VM1_SIZE));
}

void tfm_plat_provisioning_check_for_dummy_keys(void)
{
    /* FixMe: Check for dummy key must be implemented */
}

void tfm_plat_provisioning_request_recovery_mode(void)
{
    provisioning_requested_from_recovery = true;
}

#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
static bool provisioning_required_from_runtime(enum lcm_lcs_t lcs)
{
    if (rse_get_provisioning_staging_status() != PROVISIONING_STAGING_STATUS_RUNTIME_MESSAGE) {
        return false;
    }

    switch (lcs) {
#if defined(RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING) || \
    defined(RSE_ROTPK_REVOCATION)
    case LCM_LCS_SE:
        return true;
#endif
#if defined(RSE_BOOT_IN_DM_LCS) || \
    defined(RSE_ROTPK_REVOCATION)
    case LCM_LCS_DM:
        return true;
#endif
    default:
        return false;
    }
}

static bool provisioning_required_without_flash(enum lcm_lcs_t lcs)
{
    switch (lcs) {
#if defined(RSE_NON_ENDORSED_DM_PROVISIONING) || \
    defined(RSE_ROTPK_REVOCATION)
    case LCM_LCS_SE:
        return true;
#endif
#if defined(RSE_BOOT_IN_DM_LCS) || \
    defined(RSE_ROTPK_REVOCATION)
    case LCM_LCS_DM:
        return true;
#endif
    default:
        return false;
    }
}
#endif /* RSE_ENABLE_DCSU_PROVISIONING_COMMS */

static bool provisioning_required_from_bl1_main(enum lcm_lcs_t lcs)
{
    bool provisioning_required;

    provisioning_required = (lcs == LCM_LCS_CM) || !rse_bl1_main_is_flash_ready();
#ifndef RSE_BOOT_IN_DM_LCS
    provisioning_required = provisioning_required || (lcs == LCM_LCS_DM);
#endif

    return provisioning_required;
}

static enum tfm_plat_err_t
get_provisioning_message(enum lcm_lcs_t lcs,
                         bool recovery_requested,
                         const struct rse_provisioning_message_t **provisioning_message,
                         size_t *provisioning_message_size)
{
    if (rse_get_provisioning_staging_status() == PROVISIONING_STAGING_STATUS_BL1_MAIN_MESSAGE) {
        return TFM_PLAT_ERR_SUCCESS;
    }

#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
    enum tfm_plat_err_t err;
    bool got_tx_response = false;

    if (provisioning_required_from_runtime(lcs)) {
        const struct rse_provisioning_message_t
            *message = (const struct rse_provisioning_message_t *)
                           RSE_PERSISTENT_DATA->bl1_data.provisioning_blob_buf;
        size_t size = RSE_PERSISTENT_DATA->bl1_data.provisioning_blob_buf_size;

        /* Blob must be in SRAM. */
        if (!blob_is_in_sram(message, size)) {
            FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_LOCATION);
            return TFM_PLAT_ERR_PROVISIONING_MESSAGE_INVALID_LOCATION;
        }

        *provisioning_message = message;
        *provisioning_message_size = size;
        return TFM_PLAT_ERR_SUCCESS;
    }

    err = provisioning_comms_init(*provisioning_message, *provisioning_message_size);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = provisioning_comms_signal_ready_non_blocking();
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    /* Poll DCSU for message, while continually checking that we are in a state
     * where provisioning is required
     */
    while (recovery_requested || provisioning_required_from_bl1_main(lcs) ||
           provisioning_required_without_flash(lcs)) {
        enum tx_response_type_handled tx_response;
        enum rx_command_type_handled rx_handled;

        err = provisioning_comms_receive_command_non_blocking(&tx_response, &rx_handled);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        if (tx_response == TX_RESPONSE_TYPE_HANDLED_SUCCESS) {
            got_tx_response = true;
        }

        /* The READY_FOR_IMPORT response must be observed before the host
         * starts sending provisioning RX commands
         */
        if (!got_tx_response && (rx_handled != RX_COMMAND_TYPE_HANDLED_NONE)) {
            FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_PROVISIONING_INVALID_MESSAGE);
            return TFM_PLAT_ERR_BL1_MAIN_PROVISIONING_INVALID_MESSAGE;
        }

        if (rx_handled == RX_COMMAND_TYPE_HANDLED_DATA_COMPLETE) {
            rse_set_provisioning_staging_status(PROVISIONING_STAGING_STATUS_BL1_MAIN_MESSAGE);
            return TFM_PLAT_ERR_SUCCESS;
        }
    }

    FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_PROVISIONING_NOT_REQUIRED);
    return TFM_PLAT_ERR_BL1_MAIN_PROVISIONING_NOT_REQUIRED;
#else  /* !RSE_ENABLE_DCSU_PROVISIONING_COMMS */
    if (!rse_provisioning_message_is_valid(*provisioning_message)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_MESSAGE_NOT_FOUND);
        return TFM_PLAT_ERR_PROVISIONING_MESSAGE_NOT_FOUND;
    }

    rse_set_provisioning_staging_status(PROVISIONING_STAGING_STATUS_BL1_MAIN_MESSAGE);
    return TFM_PLAT_ERR_SUCCESS;
#endif /* RSE_ENABLE_DCSU_PROVISIONING_COMMS */
}

enum tfm_plat_err_t tfm_plat_provisioning_is_required(bool *provisioning_required)
{
    enum lcm_error_t err;
    enum lcm_lcs_t lcs;

    if (provisioning_required == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_PROVISIONING_IS_REQUIRED_NULL);
        return TFM_PLAT_ERR_BL1_MAIN_PROVISIONING_IS_REQUIRED_NULL;
    }

    err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)err;
    }

    *provisioning_required = provisioning_required_from_bl1_main(lcs);

#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
    *provisioning_required = *provisioning_required || provisioning_required_from_runtime(lcs);
#endif

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t tfm_plat_provisioning_perform(void)
{
    INFO("Beginning RSE provisioning\n");
    enum tfm_plat_err_t err;
    enum lcm_error_t lcm_err;
    enum lcm_lcs_t lcs;
    const bool recovery_requested = provisioning_requested_from_recovery;
    const struct rse_provisioning_message_t *provisioning_message =
        (const struct rse_provisioning_message_t *)PROVISIONING_MESSAGE_START;
    size_t provisioning_message_size = RSE_PROVISIONING_MESSAGE_MAX_SIZE;

    struct provisioning_message_handler_config config = {
        .blob_handler = &default_blob_handler,
#ifdef RSE_ROTPK_REVOCATION
        .authenticated_plain_data_handler = &default_authenticated_plain_data_handler,
#endif
    };

    struct default_blob_authenticated_data_handler_ctx_t ctx = {
        .setup_blob_decryption_key = rse_provisioning_setup_blob_decryption_key,
        .blob_pre_run_hook = blob_pre_run_hook,
#if defined(RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES) || defined(RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES)
        .get_rotpk = provisioning_rotpk_get,
#endif
        .message_is_chainloaded = false,
    };

    provisioning_requested_from_recovery = false;

    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    err = get_provisioning_message(lcs, recovery_requested, &provisioning_message,
                                   &provisioning_message_size);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = handle_provisioning_message(provisioning_message, provisioning_message_size, &config,
                                      (void *)&ctx);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        memset((void *)provisioning_message, 0, provisioning_message_size);
        rse_set_provisioning_staging_status(PROVISIONING_STAGING_STATUS_NO_MESSAGE);
        message_handling_status_report_error(PROVISIONING_REPORT_STEP_RUN_BLOB, err);
        return err;
    }

    tfm_hal_system_reset(TFM_PLAT_SWSYN_DEFAULT);

    return TFM_PLAT_ERR_SUCCESS;
}
