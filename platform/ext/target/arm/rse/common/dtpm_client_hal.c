/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>

#include "measured_boot_api.h"
#include "dtpm_client_partition_hal.h"
#include "device_definition.h"
#include "tfm_plat_defs.h"
#include "tfm_boot_measurement.h"
#include "boot_hal.h"
#include "rse_rotpk_mapping.h"
#include "tfm_plat_nv_counters.h"
#include "tfm_log.h"
#include "tfm_utils.h"
#include "tfm_plat_otp.h"
#include "dtpm_client_arm_security_config.h"

#include "psa/crypto.h"
#include "cmsis_compiler.h"

#define DEVICE_STATUS_FUNCTIONAL_STATUS_OFFSET 15
#define DEVICE_STATUS_FUNCTIONAL_STATUS_DEVICE_FUNCTIONAL 0x0
#define SECURITY_CONFIG_CLAIMS (    \
    1 +  /* debug */                \
    1 +  /* lifecycle */            \
    1 +  /* Arm OTP code */         \
    RSE_OTP_CM_ROTPK_AMOUNT +       \
    RSE_OTP_DM_ROTPK_AMOUNT         \
)

#define MAX_ROTPK_AMOUNT \
    ((RSE_OTP_CM_ROTPK_AMOUNT > RSE_OTP_DM_ROTPK_AMOUNT) ? \
     RSE_OTP_CM_ROTPK_AMOUNT : RSE_OTP_DM_ROTPK_AMOUNT)


enum security_config_event_id_t {
    INSECURE_LIFECYCLE_EVENT_ID,
    DEBUG_EVENT_ID,
    ARM_CM_ROTPK_EVENT_ID,
    ARM_DM_ROTPK_EVENT_ID,
    ARM_OTP_CODE_EVENT_ID,
};

static struct security_config security_config_arr[SECURITY_CONFIG_CLAIMS];

struct platform_security_config {
    enum tfm_plat_err_t (*security_config_function)(struct security_config *security_config,
                         size_t security_config_free_cnt,
                         size_t *number_of_claims);
};

/* This implementation is platform-specific. The determination of TCG_INSECURE_LIFECYCLE
 * may depend on additional system attributes not reflected in the implementation below.
 */
static enum tfm_plat_err_t get_tcg_insecure_lifecycle(struct security_config *security_config,
                                                      size_t security_config_free_cnt,
                                                      size_t *number_of_claims)
{
    enum lcm_error_t lcm_err;
    enum tfm_plat_err_t err;
    enum lcm_lcs_t lcs;
    enum lcm_tp_mode_t mode;
    uint32_t device_status;
    uint16_t functional_status;

    bool tcg_insecure_lifecycle = true;
    const char tcg_insecure_lifecycle_name[] = "TCG_INSECURE_LIFECYCLE";

    if (security_config_free_cnt < 1) {
        return TFM_PLAT_ERR_MAX_VALUE;
    }

    *number_of_claims = 1;

    security_config->pcr_index = 1;

    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    lcm_err = lcm_get_tp_mode(&LCM_DEV_S, &mode);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    err = tfm_plat_otp_read(PLAT_OTP_ID_DEVICE_STATUS, sizeof(device_status),
                           (uint8_t *)&device_status);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    functional_status = device_status >> DEVICE_STATUS_FUNCTIONAL_STATUS_OFFSET;

    if ((lcs == LCM_LCS_SE) && (mode == LCM_TP_MODE_PCI) &&
        (functional_status == DEVICE_STATUS_FUNCTIONAL_STATUS_DEVICE_FUNCTIONAL)) {
        tcg_insecure_lifecycle = false;
    }

    if (sizeof(tcg_insecure_lifecycle_name) > MAX_SECURITY_CONFIG_NAME_LEN) {
        return TFM_PLAT_ERR_MAX_VALUE;
    }

    security_config->security_config_data.name_length = sizeof(tcg_insecure_lifecycle_name);
    memcpy(&security_config->security_config_data.name, tcg_insecure_lifecycle_name,
           security_config->security_config_data.name_length);

    security_config->security_config_data.config_data_length = sizeof(uint8_t);
    security_config->security_config_data.config_data[0] = (uint8_t)tcg_insecure_lifecycle;

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t get_arm_otp_code(struct security_config *security_config,
                                            size_t security_config_free_cnt,
                                            size_t *number_of_claims)
{
    enum tfm_plat_err_t err;
    struct arm_otp_code arm_otp_code;

    const char arm_otp_code_name[] = "ARM_OTP_CODE";
    /* tfm_plat_otp_read() expects 32bit aligned buffer and we'll read the entire 48 bytes for bl1_main
     * hash from the OTP.
     */
    uint8_t __ALIGNED(4) otp_read_buffer[PSA_HASH_LENGTH(PSA_ALG_SHA_384)];

    if (security_config_free_cnt < 1) {
        return TFM_PLAT_ERR_MAX_VALUE;
    }

    if (MEASURED_BOOT_HASH_ALG == PSA_ALG_SHA_256) {
        arm_otp_code.algorithm_id = EVLOG_TPM_ALG_SHA256;
    } else if (MEASURED_BOOT_HASH_ALG == PSA_ALG_SHA_384) {
        arm_otp_code.algorithm_id = EVLOG_TPM_ALG_SHA384;
    } else {
        return TFM_PLAT_ERR_MAX_VALUE;
    }

    *number_of_claims = 1;

    security_config->pcr_index = 1;

    err = tfm_plat_otp_read(PLAT_OTP_ID_BL1_MAIN_IMAGE_HASH, sizeof(otp_read_buffer),
                            (uint8_t *)otp_read_buffer);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    assert((sizeof(arm_otp_code_name) - 1) < MAX_SECURITY_CONFIG_NAME_LEN);

    security_config->security_config_data.name_length = sizeof(arm_otp_code_name) - 1;
    memcpy(&security_config->security_config_data.name, arm_otp_code_name,
           security_config->security_config_data.name_length);

    /* The size of bl1_main image hash depends on MEASURED_BOOT_HASH_ALG  */
    assert(sizeof(arm_otp_code.otp_code_digest) >= PSA_HASH_LENGTH(MEASURED_BOOT_HASH_ALG));

    memcpy(arm_otp_code.otp_code_digest, otp_read_buffer, PSA_HASH_LENGTH(MEASURED_BOOT_HASH_ALG));

    assert(sizeof(struct arm_otp_code) <= MAX_SECURITY_CONFIG_DATA_LEN);

    security_config->security_config_data.config_data_length = sizeof(struct arm_otp_code);
    memcpy(security_config->security_config_data.config_data, &arm_otp_code,
           security_config->security_config_data.config_data_length);

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t get_tcg_debug(struct security_config *security_config,
                                         size_t security_config_free_cnt,
                                         size_t *number_of_claims)
{
    enum lcm_error_t lcm_err;
    int i;
    uint32_t dcu_state[LCM_DCU_WIDTH_IN_BYTES / sizeof(uint32_t)];

    bool tcg_debug = false;
    const char tcg_debug_name[] = "TCG_DEBUG";

    if (security_config_free_cnt < 1) {
        return TFM_PLAT_ERR_MAX_VALUE;
    }

    *number_of_claims = 1;

    security_config->pcr_index = 1;

    lcm_err = lcm_dcu_get_enabled(&LCM_DEV_S, (uint8_t *)&dcu_state);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    for (i = 0; i < sizeof(dcu_state)/sizeof(uint32_t); i++) {
        if (dcu_state[i]) {
            tcg_debug = true;
            break;
        }
    }

    if (sizeof(tcg_debug_name) > MAX_SECURITY_CONFIG_NAME_LEN) {
        return TFM_PLAT_ERR_MAX_VALUE;
    }

    security_config->security_config_data.name_length = sizeof(tcg_debug_name);
    memcpy(&security_config->security_config_data.name, tcg_debug_name,
           security_config->security_config_data.name_length);

    security_config->security_config_data.config_data_length = sizeof(uint8_t);
    security_config->security_config_data.config_data[0] = (uint8_t)tcg_debug;

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t get_arm_rotpk_data_array(bool is_cm,
                                                    struct arm_rotpk_data *arm_rotpk_data,
                                                    size_t arm_rotpk_data_len, size_t *arr_len)
{
    enum tfm_plat_err_t status;
    size_t rotpk_len;
    uint8_t rotpk_buf[RSE_ROTPK_MAX_SIZE];
    enum rse_rotpk_hash_alg rse_hash_alg;
    uint32_t active_idx;
    enum tfm_nv_counter_t counter_id;
    enum tfm_otp_element_id_t id;
    enum tfm_otp_element_id_t id_max;

    uint8_t rotpk_cnt = 0;

    if (is_cm) {
        id = PLAT_OTP_ID_CM_ROTPK;
        id_max = PLAT_OTP_ID_CM_ROTPK_MAX;
        counter_id = PLAT_NV_COUNTER_CM_ROTPK_REPROVISIONING;
    } else {
        id = PLAT_OTP_ID_DM_ROTPK;
        id_max = PLAT_OTP_ID_DM_ROTPK_MAX;
        counter_id = PLAT_NV_COUNTER_DM_ROTPK_REPROVISIONING;
    }

    status = tfm_plat_read_nv_counter(counter_id, sizeof(active_idx), (uint8_t *)&active_idx);
    if (status) {
        return status;
    }

    for (; id < id_max; id++, rotpk_cnt++) {

        status = tfm_plat_otp_get_size(id, &rotpk_len);
        if (status != TFM_PLAT_ERR_SUCCESS) {
            return status;
        }

        assert(rotpk_len <= RSE_ROTPK_MAX_SIZE);

        status = tfm_plat_otp_read(id, rotpk_len, rotpk_buf);
        if (status != TFM_PLAT_ERR_SUCCESS) {
            return status;
        }

        if (rotpk_len > RSE_OTP_CONFIG_MCUBOOT_ROTPK_HASH_ALG_SIZE) {
            return TFM_PLAT_ERR_MAX_VALUE;
        }

        status = rse_rotpk_get_hash_alg(id, &rse_hash_alg);
        if (status != TFM_PLAT_ERR_SUCCESS) {
            return status;
        }

        if (arm_rotpk_data_len < rotpk_cnt) {
            return TFM_PLAT_ERR_MAX_VALUE;
        }

        arm_rotpk_data[rotpk_cnt].arr_idx = active_idx;
        arm_rotpk_data[rotpk_cnt].slot_idx = rotpk_cnt;

        if (rse_hash_alg == RSE_ROTPK_HASH_ALG_SHA256) {
            arm_rotpk_data[rotpk_cnt].algorithm_id = EVLOG_TPM_ALG_SHA256;
        } else if (rse_hash_alg == RSE_ROTPK_HASH_ALG_SHA384) {
            arm_rotpk_data[rotpk_cnt].algorithm_id = EVLOG_TPM_ALG_SHA384;
        } else {
            return TFM_PLAT_ERR_UNSUPPORTED;
        }

        memcpy(arm_rotpk_data[rotpk_cnt].rotpk_digest, rotpk_buf, rotpk_len);
    }

    *arr_len = rotpk_cnt;

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t get_arm_rotpk_data(struct security_config *security_config,
                                              size_t security_config_free_cnt,
                                              size_t *number_of_claims, bool is_cm)
{
    enum tfm_plat_err_t status;
    const char *sec_config_name;

    struct arm_rotpk_data arm_rotpk_data[MAX_ROTPK_AMOUNT] = {0};
    size_t claim_count = 0;

    if (is_cm) {
        sec_config_name = "ARM_CM_ROTPK";
    } else {
        sec_config_name = "ARM_DM_ROTPK";
    }

    status = get_arm_rotpk_data_array(is_cm, arm_rotpk_data, ARRAY_SIZE(arm_rotpk_data),
                                      &claim_count);
    if (status) {
        return status;
    }

    if (security_config_free_cnt < claim_count) {
        return TFM_PLAT_ERR_MAX_VALUE;
    }

    for (int i = 0; i < claim_count; i++) {
        if (strlen(sec_config_name) > MAX_SECURITY_CONFIG_NAME_LEN) {
            return TFM_PLAT_ERR_MAX_VALUE;
        }

        security_config[i].security_config_data.name_length = strlen(sec_config_name);
        memcpy(security_config[i].security_config_data.name, sec_config_name,
               strlen(sec_config_name));

        if (sizeof(struct arm_rotpk_data) > MAX_SECURITY_CONFIG_DATA_LEN) {
            return TFM_PLAT_ERR_MAX_VALUE;
        }

        security_config[i].security_config_data.config_data_length = sizeof(struct arm_rotpk_data);
        memcpy(security_config[i].security_config_data.config_data, &arm_rotpk_data[i],
               sizeof(struct arm_rotpk_data));

        security_config[i].pcr_index = 1;
    }

    *number_of_claims = claim_count;

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t get_arm_rotpk_cm_data(struct security_config *security_config,
                                                 size_t security_config_free_cnt,
                                                 size_t *number_of_claims)
{
    enum tfm_plat_err_t status;

    status = get_arm_rotpk_data(security_config, security_config_free_cnt, number_of_claims, true);
    if (status) {
        return status;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t get_arm_rotpk_dm_data(struct security_config *security_config,
                                                 size_t security_config_free_cnt,
                                                 size_t *number_of_claims)
{
    enum tfm_plat_err_t status;

    status = get_arm_rotpk_data(security_config, security_config_free_cnt, number_of_claims, false);
    if (status) {
        return status;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static const struct platform_security_config platform_sec_config[] = {
    [INSECURE_LIFECYCLE_EVENT_ID] = { .security_config_function = get_tcg_insecure_lifecycle },
    [DEBUG_EVENT_ID] = { .security_config_function = get_tcg_debug },
    [ARM_CM_ROTPK_EVENT_ID] = { .security_config_function = get_arm_rotpk_cm_data },
    [ARM_DM_ROTPK_EVENT_ID] = { .security_config_function = get_arm_rotpk_dm_data },
    [ARM_OTP_CODE_EVENT_ID] = { .security_config_function = get_arm_otp_code },
};

enum tfm_plat_err_t tfm_plat_get_security_config_data(struct security_config **security_config,
                                                      size_t *security_config_len)
{
    enum tfm_plat_err_t err;
    size_t arr_index;

    size_t security_config_arr_len, total_security_config_count = 0;
    size_t security_config_arr_remaining = ARRAY_SIZE(security_config_arr);

    for (arr_index = 0; arr_index < ARRAY_SIZE(platform_sec_config); arr_index++) {
        err = platform_sec_config[arr_index].security_config_function(
                &security_config_arr[total_security_config_count],
                security_config_arr_remaining,
                &security_config_arr_len);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        assert(security_config_arr_remaining >= security_config_arr_len);

        security_config_arr_remaining -= security_config_arr_len;
        total_security_config_count += security_config_arr_len;
    }

    *security_config_len = total_security_config_count;
    *security_config = security_config_arr;

    return TFM_PLAT_ERR_SUCCESS;
}

/* Stub function */
int tpm_plat_get_tpm_platform_config(struct tpm_timeout_ops *timeout_ops,
                                     const struct tpm_spi_plat **spi_plat, uint8_t tpm_instance_id)
{
    if (tpm_instance_id > 0) {
        return -1;
    }

    (void)timeout_ops;
    (void)spi_plat;

    return 0;
}
