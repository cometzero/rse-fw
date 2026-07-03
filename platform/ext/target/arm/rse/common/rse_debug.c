/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "rse_debug.h"
#include "device_definition.h"
#include "lcm_drv.h"
#include "rse_persistent_data.h"
#include "rse_debug_config.h"
#include "rse_device_status.h"
#include "rse_otp_dev.h"
#include "rse_security_state.h"
#include "tfm_log.h"
#include "tfm_hal_platform.h"
#include "fatal_error.h"
#include "platform_error_codes.h"
#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
#include "rse_kmu_slot_ids.h"
#include "cc3xx_opaque_keys.h"
#include "psa/crypto.h"
#endif /* RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION */

#include <assert.h>
#include <string.h>

static bool any_bits_overlap(const uint32_t *v1, const uint32_t *v2)
{
    for (uint32_t idx = 0; idx < LCM_DCU_WIDTH_IN_WORDS; idx++) {
        if ((v1[idx] & v2[idx]) != 0) {
            return true;
        }
    }

    return false;
}

static bool rse_debug_would_be_enabled(const uint32_t *request)
{
    const uint32_t mask[LCM_DCU_WIDTH_IN_WORDS] = RSE_DEBUG_CONFIG_RSE_DEBUG_MASK;

    return any_bits_overlap(request, mask);
}

static bool request_opens_new_rse_debug(const uint32_t *request,
                                        const uint32_t *default_debug_vector)
{
    const uint32_t mask[LCM_DCU_WIDTH_IN_WORDS] = RSE_DEBUG_CONFIG_RSE_DEBUG_MASK;

    for (uint32_t idx = 0; idx < LCM_DCU_WIDTH_IN_WORDS; idx++) {
        if ((request[idx] & mask[idx] & ~default_debug_vector[idx]) != 0) {
            return true;
        }
    }

    return false;
}

#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
static enum tfm_plat_err_t get_high_value_dcu_mask(uint32_t *mask)
{
    enum lcm_error_t err;

    /* Don't use tfm_plat_otp_read() as it massively increases BL1 loader size */
    err = lcm_otp_read(&LCM_DEV_S,
                       offsetof(struct rse_otp_header_area_t, high_value_dcu_mask),
                       LCM_DCU_WIDTH_IN_BYTES,
                       (uint8_t *)mask);

    return (err == LCM_ERROR_NONE) ? TFM_PLAT_ERR_SUCCESS : (enum tfm_plat_err_t)err;
}

static enum tfm_plat_err_t high_value_debug_would_be_enabled(const uint32_t *request,
                                                             bool *would_be_enabled)
{
    uint32_t high_value_mask[LCM_DCU_WIDTH_IN_WORDS];
    enum tfm_plat_err_t err;

    err = get_high_value_dcu_mask(high_value_mask);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    *would_be_enabled = any_bits_overlap(request, high_value_mask);

    return TFM_PLAT_ERR_SUCCESS;
}
#endif /* RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION */

bool rse_debug_request_requires_reset(const uint32_t *request)
{
    const uint32_t mask[LCM_DCU_WIDTH_IN_WORDS] = RSE_DEBUG_CONFIG_RESET_REQUIRED_MASK;
    bool has_rse_debug = rse_debug_would_be_enabled(request);
#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
    bool has_high_value_debug;

    if (high_value_debug_would_be_enabled(request, &has_high_value_debug) !=
        TFM_PLAT_ERR_SUCCESS) {
        return true;
    }
#else
    bool has_high_value_debug = false;
#endif
    bool has_reset_required_debug = any_bits_overlap(request, mask);

    return (has_rse_debug || has_high_value_debug || has_reset_required_debug);
}

#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
static enum tfm_plat_err_t mac_op(const uint32_t *request, uint32_t *tag, bool is_check)
{
    psa_status_t status;
    psa_mac_operation_t operation = PSA_MAC_OPERATION_INIT;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;

    status = cc3xx_get_opaque_key(RSE_KMU_SLOT_CM_AUTHENTICATION_KEY, &key_id);
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }

    if (is_check) {
        status = psa_mac_verify_setup(&operation,
                                      mbedtls_svc_key_id_make(0, key_id),
                                      PSA_ALG_CMAC);
    } else {
        status = psa_mac_sign_setup(&operation,
                                    mbedtls_svc_key_id_make(0, key_id),
                                    PSA_ALG_CMAC);
    }
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }

    status = psa_mac_update(&operation, (const uint8_t *)request, LCM_DCU_WIDTH_IN_BYTES);
    if (status != PSA_SUCCESS) {
        NONFATAL_ERR(TFM_PLAT_ERR_RSE_DEBUG_MAC_UPDATE_FAILED);
        status = TFM_PLAT_ERR_RSE_DEBUG_MAC_UPDATE_FAILED;
        goto out;
    }

    if (is_check) {
        status = psa_mac_verify_finish(&operation, (const uint8_t *)tag,
                                       sizeof(RSE_PERSISTENT_DATA->bl1_data.debug_request.mac_tag));
    } else {
        size_t tag_len;

        status = psa_mac_sign_finish(&operation, (uint8_t *)tag,
                                     sizeof(RSE_PERSISTENT_DATA->bl1_data.debug_request.mac_tag),
                                     &tag_len);
        if ((status == PSA_SUCCESS) &&
            (tag_len != sizeof(RSE_PERSISTENT_DATA->bl1_data.debug_request.mac_tag))) {
            status = PSA_ERROR_DATA_INVALID;
        }
    }

out:
    psa_mac_abort(&operation);
    return (status == PSA_SUCCESS) ? TFM_PLAT_ERR_SUCCESS : (enum tfm_plat_err_t)status;
}

static enum tfm_plat_err_t check_mac_tag(const uint32_t *request, const uint32_t *tag)
{
    return mac_op(request, (uint32_t *)tag, true);
}

static enum tfm_plat_err_t calc_mac_tag(const uint32_t *request, uint32_t *tag)
{
    return mac_op(request, tag, false);
}
#endif /* RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION */

static void clear_debug_request(void)
{
    memset(&RSE_PERSISTENT_DATA->bl1_data.debug_request, 0,
           sizeof(RSE_PERSISTENT_DATA->bl1_data.debug_request));
}

static enum tfm_plat_err_t should_skip_debug_request_handling(bool *skip_handling)
{
    enum lcm_lcs_t lcs;
    enum lcm_bool_t sp_enabled;
    enum lcm_error_t lcm_err;

    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    lcm_err = lcm_get_sp_enabled(&LCM_DEV_S, &sp_enabled);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    /*
     * In CM and RMA state debug is always open so no need to open further
     * If SP Mode is Enabled then debug is always closed and shouldn't be opened
     *
     * This is to prevent debug being closed in these states so is not part of
     * the secure path so does not need glitch protection.
     */
    if ((lcs == LCM_LCS_CM) || (lcs == LCM_LCS_RMA) || (sp_enabled == LCM_TRUE)) {
        *skip_handling = true;
    } else {
        *skip_handling = false;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

/**
 * @brief Combine two DCU debug vectors by OR-ing them element-wise.
 *
 * Merges the bits from @p vec1 into @p vec2 across the full DCU vector width.
 * Any debug domain enabled in either input remains enabled in the output.
 *
 * @param[in] vec1 Pointer to the source debug vector to merge from.
 * @param[in,out] vec2 Pointer to the destination debug vector to update.
 */
static void combine_debug_vectors(const uint32_t *vec1, uint32_t *vec2)
{
    for (size_t idx = 0; idx < LCM_DCU_WIDTH_IN_WORDS; idx++) {
        vec2[idx] |= vec1[idx];
    }
}

#ifdef RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS
static enum tfm_plat_err_t apply_subplatform_debug_override(uint32_t *debug_vector)
{
    enum tfm_plat_err_t err;
    uint32_t platform_debug_vector[LCM_DCU_WIDTH_IN_WORDS] = {0};
#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
    bool has_high_value_debug;
#endif

    err = subplatform_override_debug_state(platform_debug_vector);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
    err = high_value_debug_would_be_enabled(platform_debug_vector, &has_high_value_debug);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (has_high_value_debug) {
        /* sub-platforms are not allowed to open high-value debug */
        FATAL_ERR(TFM_PLAT_ERR_INVALID_RSE_PLATFORM_DEBUG_OVERRIDE);
        return TFM_PLAT_ERR_INVALID_RSE_PLATFORM_DEBUG_OVERRIDE;
    }
#endif /* RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION */

    INFO("Platform Debug override %08X_%08X_%08X_%08X\n",
            platform_debug_vector[3], platform_debug_vector[2],
            platform_debug_vector[1], platform_debug_vector[0]);

    combine_debug_vectors((const uint32_t *)platform_debug_vector, debug_vector);

    return TFM_PLAT_ERR_SUCCESS;
}
#endif /* RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS */

static enum tfm_plat_err_t get_default_debug_vector(uint32_t *debug_vector)
{
    enum lcm_error_t lcm_err;

    /* Start from LCM DCU baseline */
    lcm_err = lcm_dcu_get_enabled(&LCM_DEV_S, (uint8_t *)debug_vector);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

#ifdef RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS
    return apply_subplatform_debug_override(debug_vector);
#else
    return TFM_PLAT_ERR_SUCCESS;
#endif /* RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS */
}

static enum tfm_plat_err_t record_rse_debug_opened(void)
{
    if (RSE_DEVICE_STATUS_CODE_DECODE(P_RSE_OTP_HEADER->device_status) ==
        RSE_DEBUG_HAS_BEEN_OPENED_AT_LEAST_ONCE) {
        return TFM_PLAT_ERR_SUCCESS;
    }

    return rse_update_device_status(RSE_DEBUG_HAS_BEEN_OPENED_AT_LEAST_ONCE);
}

static enum tfm_plat_err_t set_debug_vector(uint32_t *debug_vector)
{
#ifdef RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS
    enum tfm_plat_err_t err;
#endif /* RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS */

    INFO("Setting DCUs to this vector: %08X_%08X_%08X_%08X\n",
         debug_vector[3], debug_vector[2], debug_vector[1], debug_vector[0]);

#ifdef RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS
    err = subplatform_pre_set_debug_state(debug_vector);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS */

    return (enum tfm_plat_err_t)lcm_dcu_set_enabled(&LCM_DEV_S, (uint8_t *)debug_vector);
}

enum tfm_plat_err_t handle_early_rse_debug_req(void)
{
    const uint32_t *requested_debug_vector =
        RSE_PERSISTENT_DATA->bl1_data.debug_request.certified_debug_vector;
    const bool pending_debug_req =
        (RSE_PERSISTENT_DATA->bl1_data.debug_request.cookie == RSE_DEBUG_REQUEST_COOKIE);
#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
    uint32_t high_value_mask[LCM_DCU_WIDTH_IN_WORDS] = {0};
    enum lcm_error_t lcm_err;
#endif /* RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION */
    uint32_t debug_vector[LCM_DCU_WIDTH_IN_WORDS] = {0};
    uint32_t default_debug_vector[LCM_DCU_WIDTH_IN_WORDS] = {0};
    enum tfm_plat_err_t err;
    bool skip_handling = false;

    if (pending_debug_req) {
        memcpy(debug_vector, requested_debug_vector, LCM_DCU_WIDTH_IN_BYTES);
    }

#ifndef RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS
    if (!pending_debug_req) {
        /* No debug request and no platform overrides */
        return TFM_PLAT_ERR_SUCCESS;
    }
#else
    err = apply_subplatform_debug_override(debug_vector);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS */

    err = should_skip_debug_request_handling(&skip_handling);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (skip_handling) {
        if (pending_debug_req) {
            clear_debug_request();
        }
        return TFM_PLAT_ERR_SUCCESS;
    }

    /* We don't need to do anything now */
    if (!rse_debug_would_be_enabled(debug_vector)) {
        return TFM_PLAT_ERR_SUCCESS;
    }

#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
    /* This is unsupported as it requires calculating CMAC tag in bl1 loader */
    if (pending_debug_req) {
        bool has_high_value_debug;

        err = high_value_debug_would_be_enabled(requested_debug_vector,
                                                &has_high_value_debug);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        if (has_high_value_debug) {
            assert(false);
            FATAL_ERR(TFM_PLAT_ERR_INVALID_RSE_DEBUG_REQUEST);
            return TFM_PLAT_ERR_INVALID_RSE_DEBUG_REQUEST;
        }
    }
#endif /* RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION */

    err = rse_enter_insecure_state();
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = get_default_debug_vector(default_debug_vector);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (pending_debug_req &&
        request_opens_new_rse_debug(requested_debug_vector,
                                    default_debug_vector)) {
        err = record_rse_debug_opened();
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }
    }

#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
    err = get_high_value_dcu_mask(high_value_mask);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    lcm_err = lcm_dcu_set_locked(&LCM_DEV_S, (uint8_t *)high_value_mask);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
#endif /* RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION */

    combine_debug_vectors((const uint32_t *)default_debug_vector, debug_vector);

    err = set_debug_vector(debug_vector);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    clear_debug_request();

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t handle_debug_request_from_runtime(void)
{
    const uint32_t *requested_debug_vector =
        RSE_PERSISTENT_DATA->bl1_data.debug_request.certified_debug_vector;
    const bool pending_debug_req =
        (RSE_PERSISTENT_DATA->bl1_data.debug_request.cookie == RSE_DEBUG_REQUEST_COOKIE);
    uint32_t debug_vector[LCM_DCU_WIDTH_IN_WORDS] = {0};
    uint32_t default_debug_vector[LCM_DCU_WIDTH_IN_WORDS] = {0};
#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
    uint32_t high_value_mask[LCM_DCU_WIDTH_IN_WORDS] = {0};
#endif /* RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION */
    uint32_t lock_mask[LCM_DCU_WIDTH_IN_WORDS] = RSE_DEBUG_CONFIG_RESET_REQUIRED_MASK;
    enum lcm_error_t lcm_err;
    enum tfm_plat_err_t err;
    bool skip_handling = false;

    if (pending_debug_req) {
        memcpy(debug_vector, requested_debug_vector, LCM_DCU_WIDTH_IN_BYTES);
    }

#ifndef RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS
    if (!pending_debug_req) {
        /* No debug request and no platform overrides */
        return TFM_PLAT_ERR_SUCCESS;
    }
#else
    err = apply_subplatform_debug_override(debug_vector);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* RSE_SUBPLATFORM_OVERRIDE_DEBUG_STATE_HOOKS */

    err = should_skip_debug_request_handling(&skip_handling);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (skip_handling) {
        if (pending_debug_req) {
            clear_debug_request();
        }
        return TFM_PLAT_ERR_SUCCESS;
    }

    if (rse_debug_would_be_enabled(debug_vector)) {
        /* This should never happen */
        assert(false);
        FATAL_ERR(TFM_PLAT_ERR_INVALID_RSE_DEBUG_REQUEST);
        return TFM_PLAT_ERR_INVALID_RSE_DEBUG_REQUEST;
    }

#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
    if (pending_debug_req) {
        bool has_high_value_debug;

        err = high_value_debug_would_be_enabled(requested_debug_vector,
                                                &has_high_value_debug);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        if (has_high_value_debug) {
            err = check_mac_tag(requested_debug_vector,
                                RSE_PERSISTENT_DATA->bl1_data.debug_request.mac_tag);
            if (err != TFM_PLAT_ERR_SUCCESS) {
                ERROR("Debug mac verification failed\n");
                return err;
            }
        }
    }
#endif /* RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION */

    err = get_default_debug_vector(default_debug_vector);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    combine_debug_vectors((const uint32_t *)default_debug_vector, debug_vector);
    err = set_debug_vector(debug_vector);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
    err = get_high_value_dcu_mask(high_value_mask);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    lcm_err = lcm_dcu_set_locked(&LCM_DEV_S, (uint8_t *)high_value_mask);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
#endif /* RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION */

    lcm_err = lcm_dcu_set_locked(&LCM_DEV_S, (uint8_t *)lock_mask);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    clear_debug_request();

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t make_debug_request_and_reset(uint32_t *request)
{
#ifdef RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION
    enum tfm_plat_err_t err;
    bool has_high_value_debug;

    err = high_value_debug_would_be_enabled(request, &has_high_value_debug);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (has_high_value_debug) {
        enum tfm_plat_err_t err = calc_mac_tag(request,
                                               RSE_PERSISTENT_DATA->bl1_data.debug_request.mac_tag);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            ERROR("Debug mac signing failed\n");
            return err;
        }
    }
#endif /* RSE_ENABLE_HIGH_VALUE_DCU_AUTHENTICATION */

    for (uint32_t idx = 0; idx < LCM_DCU_WIDTH_IN_WORDS; idx++) {
        RSE_PERSISTENT_DATA->bl1_data.debug_request.certified_debug_vector[idx] = request[idx];
    }

    RSE_PERSISTENT_DATA->bl1_data.debug_request.cookie = RSE_DEBUG_REQUEST_COOKIE;

    INFO("Debug requested %08X_%08X_%08X_%08X\n", request[3], request[2], request[1], request[0]);

    tfm_hal_system_reset(0);
}

enum tfm_plat_err_t handle_debug_request_no_reset(uint32_t *request)
{
    enum tfm_plat_err_t err = TFM_PLAT_ERR_SUCCESS;
    uint32_t debug_vector[LCM_DCU_WIDTH_IN_WORDS] = {0};
    bool skip_handling;

    err = should_skip_debug_request_handling(&skip_handling);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
    if (skip_handling) {
        return TFM_PLAT_ERR_SUCCESS;
    }
    err = get_default_debug_vector(debug_vector);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
    combine_debug_vectors(request, debug_vector);
    return set_debug_vector(debug_vector);
}
