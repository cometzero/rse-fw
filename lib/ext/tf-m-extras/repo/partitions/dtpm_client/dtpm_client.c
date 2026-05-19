/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#include <stdint.h>
#include <stdbool.h>
#include <string.h>

#include "dtpm_client.h"
#include "dtpm_client_api.h"
#include "platform/tpm_platform.h"

#include "measured_boot_api.h"
#include "rse_boot_measurement.h"

#include "psa/crypto.h"

#include "config_tfm.h"
#include "tfm_boot_measurement.h"
#include "dtpm_client_partition_hal.h"
#include "tfm_log.h"
#include "tfm_utils.h"

#include "event_record.h"
#include "event_print.h"

#ifndef TPM_INSTANCE_ID
#define TPM_INSTANCE_ID 0
#endif

/* Caller needs to check that `str` can fit in `event_name_buffer` */
#define APPEND_TO_EVENT_NAME(event_name_buffer, str, str_len, index)           \
do {                                                                           \
    memcpy(event_name_buffer + index, str, str_len);                           \
    index += str_len;                                                          \
} while (0)

static int int_to_str(uint32_t val, uint8_t *buf,
                      size_t buf_size, size_t *str_len)
{
    uint32_t scratch_val = val;
    size_t num_of_digits = NUM_OF_DIGITS(val);
    size_t index = num_of_digits;

    if (num_of_digits > buf_size) {
        return 1;
    }

    buf[index--] = 0;


    while (scratch_val != 0) {
        buf[index--] = (scratch_val % 10) + '0';

        scratch_val = scratch_val / 10;
    }

    if (val == 0) {
        buf[0] = '0';
    }

    *str_len = num_of_digits;

    return 0;
}


static uint8_t event_log_buf[EVENT_LOG_BUFFER_SIZE] = {0};
static struct security_config *security_config_arr;

static const struct tpm_spi_plat *tpm_spi_plat;
static struct tpm_timeout_ops tpm_timeout_ops;

static const struct tpm_chip_timeouts tpm_timeouts = {
        .msec_a = 750,
        .msec_b = 2000,
        .msec_c = 200,
        .msec_d = 30,
};

static struct tpm_chip_data tpm_chip_data = {
    .locality = 0,
    .timeouts = &tpm_timeouts,
};

static psa_status_t tpm_ret_to_psa(enum tpm_ret_value val)
{
    switch (val) {
    case TPM_SUCCESS:
        return PSA_SUCCESS;
    case TPM_INVALID_PARAM:
        return PSA_ERROR_INVALID_ARGUMENT;
    case TPM_ERR_RESPONSE:
        return PSA_ERROR_BAD_STATE;
    case TPM_ERR_TIMEOUT:
        return PSA_ERROR_CONNECTION_BUSY;
    case TPM_ERR_TRANSFER:
        return PSA_ERROR_HARDWARE_FAILURE;
    case TPM_ERR_ITERATION_LIMIT:
         return PSA_ERROR_PROGRAMMER_ERROR;
    default:
         return PSA_ERROR_GENERIC_ERROR;
    }
}

static void initialise_measurement(struct rse_boot_measurement_t *measurement)
{
    (void)memset(measurement, 0, (sizeof(struct rse_boot_measurement_t)));
    measurement->value.hash_buf_size = MEASUREMENT_VALUE_MAX_SIZE;
    measurement->metadata.signer.signer_id_size = SIGNER_ID_MAX_SIZE;
    measurement->metadata.sw_type_size = SW_TYPE_MAX_SIZE;
}

static psa_status_t dtpm_startup(void)
{
    enum tpm_ret_value tpm_ret;

    tpm_ret = tpm_interface_init(tpm_spi_plat, &tpm_timeout_ops, &tpm_chip_data, 0);
    if (tpm_ret != TPM_SUCCESS) {
        ERROR("%s: Interface init failed\n", __func__);
        return tpm_ret_to_psa(tpm_ret);
    }

    /* Mode in this case means TPM_SU contants */
    tpm_ret = tpm_startup(&tpm_chip_data, TPM_SU_CLEAR);
    if (tpm_ret != TPM_SUCCESS) {
        ERROR("%s: TPM startup failed\n", __func__);
        if (tpm_interface_close(&tpm_chip_data, 0) != TPM_SUCCESS) {
            ERROR("%s:Interface close failed \n", __func__);
        }
        return tpm_ret_to_psa(tpm_ret);
    }

    tpm_ret = tpm_interface_close(&tpm_chip_data, 0);
    if (tpm_ret != TPM_SUCCESS) {
        ERROR("%s:Interface close failed \n", __func__);
    }

    return tpm_ret_to_psa(tpm_ret);
}

psa_status_t dtpm_client_extend(uint8_t pcr_index, const uint8_t *value,
                                uint16_t hash_alg, size_t hash_size)
{
    enum tpm_ret_value tpm_ret;

    tpm_ret = tpm_interface_init(tpm_spi_plat, &tpm_timeout_ops, &tpm_chip_data, 0);
    if (tpm_ret != TPM_SUCCESS) {
        ERROR("%s: Interface init failed\n", __func__);
        return tpm_ret_to_psa(tpm_ret);
    }

    tpm_ret = tpm_pcr_extend(&tpm_chip_data, pcr_index, hash_alg, value, hash_size);
    if (tpm_ret != TPM_SUCCESS) {
        ERROR("dTPM Client extend failed\n");
        if (tpm_interface_close(&tpm_chip_data, 0) != TPM_SUCCESS) {
            ERROR("%s:Interface close failed \n", __func__);
            return tpm_ret_to_psa(tpm_ret);
        }
        return tpm_ret_to_psa(tpm_ret);
    }

    tpm_ret = tpm_interface_close(&tpm_chip_data, 0);
    if (tpm_ret != TPM_SUCCESS) {
        ERROR("%s:Interface close failed \n", __func__);
    }

    return tpm_ret_to_psa(tpm_ret);
}

static psa_status_t get_tpm_hash_alg(uint32_t psa_algo, uint16_t *hash_alg)
{
    switch (psa_algo) {
    case PSA_ALG_SHA_256:
        *hash_alg = TPM_ALG_SHA256;
        return PSA_SUCCESS;
    case PSA_ALG_SHA_384:
        *hash_alg = TPM_ALG_SHA384;
        return PSA_SUCCESS;
    default:
        return PSA_ERROR_INVALID_ARGUMENT;
    }
}

static size_t get_event_log_size()
{
     return event_log_get_cur_size(event_log_buf);
}

static psa_status_t serialize_security_config_data(const struct security_config_data *config_data,
                                                   uint8_t *serialized_data_buf,
                                                   size_t *serialized_data_len,
                                                   size_t serialized_data_buf_len)
{
    size_t offset = 0;

    if (serialized_data_buf_len < sizeof(struct security_config_data)) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    memcpy(serialized_data_buf, &(config_data->name_length), sizeof(uint64_t));
    offset += sizeof(uint64_t);

    memcpy(serialized_data_buf + offset, &(config_data->config_data_length), sizeof(uint64_t));
    offset += sizeof(uint64_t);

    memcpy(serialized_data_buf + offset,
           &(config_data->name), config_data->name_length);
    offset += config_data->name_length;

    memcpy(serialized_data_buf + offset, &(config_data->config_data),
           config_data->config_data_length);
    offset += config_data->config_data_length;

    *serialized_data_len = offset;

    return PSA_SUCCESS;
}

static psa_status_t check_dtpm_alg_supported(uint16_t alg, bool *alg_supported)
{
    enum tpm_ret_value tpm_ret;

    if (alg_supported == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    tpm_ret = tpm_interface_init(tpm_spi_plat, &tpm_timeout_ops, &tpm_chip_data, 0);
    if (tpm_ret != TPM_SUCCESS) {
        ERROR("%s: Interface init failed\n", __func__);
        if (tpm_interface_close(&tpm_chip_data, 0) != TPM_SUCCESS) {
            ERROR("%s:Interface close failed \n", __func__);
        }
        return tpm_ret_to_psa(tpm_ret);
    }

    tpm_ret = tpm_has_alg(&tpm_chip_data, alg, alg_supported);
    if (tpm_ret != TPM_SUCCESS) {
        ERROR("%s: tpm_has_alg failed with error: %d\n", __func__, tpm_ret);
        if (tpm_interface_close(&tpm_chip_data, 0) != TPM_SUCCESS) {
            ERROR("%s:Interface close failed \n", __func__);
        }
        return tpm_ret_to_psa(tpm_ret);
    }

    tpm_ret = tpm_interface_close(&tpm_chip_data, 0);
    if (tpm_ret != TPM_SUCCESS) {
        ERROR("%s:Interface close failed \n", __func__);
    }

    return tpm_ret_to_psa(tpm_ret);
}

static psa_status_t get_dtpm_alg_allocation_for_pcr(uint16_t alg, bool *alg_allocated)
{
    enum tpm_ret_value tpm_ret;

    tpm_pcr_bank_query_t query[] = {
        [0] = {.hash_alg = alg},
        [1] = {.hash_alg = TPM_ALG_NULL},
    };

    if (alg_allocated == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    tpm_ret = tpm_interface_init(tpm_spi_plat, &tpm_timeout_ops, &tpm_chip_data, 0);
    if (tpm_ret != TPM_SUCCESS) {
        ERROR("%s: Interface init failed\n", __func__);
        return tpm_ret_to_psa(tpm_ret);
    }

    tpm_ret = tpm_getcap_query_pcrs(&tpm_chip_data, query);
    if (tpm_ret != TPM_SUCCESS) {
        ERROR("%s: tpm_getcap_query_pcrs failed with error: %d\n", __func__, tpm_ret);
        if (tpm_interface_close(&tpm_chip_data, 0) != TPM_SUCCESS) {
            ERROR("%s:Interface close failed \n", __func__);
        }
        return tpm_ret_to_psa(tpm_ret);
    }

    *alg_allocated = true;

    /* Check if the PCR mask returned has all PCRs allocated to alg of choice */
    for (int i = 0; i < TPM_PCR_SELECT_SIZE; i++) {
        if (query[0].pcr_select[i] != 0xff) {
            *alg_allocated = false;
        }
    }

    tpm_ret = tpm_interface_close(&tpm_chip_data, 0);
    if (tpm_ret != TPM_SUCCESS) {
        ERROR("%s:Interface close failed \n", __func__);
        return tpm_ret_to_psa(tpm_ret);
    }

    return PSA_SUCCESS;
}

static psa_status_t hash_platform_config_data(const uint8_t *serialized_config_data,
                                              size_t serialized_config_data_len,
                                              psa_algorithm_t hash_algo, uint8_t *digest_buf,
                                              size_t digest_buf_size, size_t *digest_len)
{
    if (digest_buf_size < PSA_HASH_LENGTH(hash_algo)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    return(psa_hash_compute(hash_algo,
                            serialized_config_data, serialized_config_data_len,
                            digest_buf, digest_buf_size, digest_len));

}

static psa_status_t form_event_log_name(struct rse_boot_measurement_t *measurement,
                                        char *event_name, size_t event_name_size)
{
    int status;
    uint8_t int_str[NUM_OF_DIGITS(UINT32_MAX) + 1];

    size_t index = 0;
    size_t int_str_len = 0;

    if (measurement->metadata.sw_type_size == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (measurement->metadata.sw_type_size + strlen("-v") +
            MAX_RSE_BOOT_MEASUREMENT_VERSION_STR_LEN + 3 + 1 >
        event_name_size) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    APPEND_TO_EVENT_NAME(event_name, measurement->metadata.sw_type,
                         measurement->metadata.sw_type_size, index);

    if (measurement->metadata.version.major == 0 &&
        measurement->metadata.version.minor == 0 &&
        measurement->metadata.version.revision == 0 &&
        measurement->metadata.version.build_num == 0) {
        goto end;
    }

    APPEND_TO_EVENT_NAME(event_name, "-v", strlen("-v"), index);

    status = int_to_str(measurement->metadata.version.major, int_str, ARRAY_SIZE(int_str),
                        &int_str_len);
    if (status) {
        return PSA_ERROR_GENERIC_ERROR;
    }

    APPEND_TO_EVENT_NAME(event_name, int_str, int_str_len, index);
    APPEND_TO_EVENT_NAME(event_name, ".", strlen("."), index);

    status = int_to_str(measurement->metadata.version.minor, int_str, ARRAY_SIZE(int_str),
                        &int_str_len);
    if (status) {
        return PSA_ERROR_GENERIC_ERROR;
    }

    APPEND_TO_EVENT_NAME(event_name, int_str, int_str_len, index);
    APPEND_TO_EVENT_NAME(event_name, ".", strlen("."), index);

    status = int_to_str(measurement->metadata.version.revision, int_str, ARRAY_SIZE(int_str),
                        &int_str_len);
    if (status) {
        return PSA_ERROR_GENERIC_ERROR;
    }

    APPEND_TO_EVENT_NAME(event_name, int_str, int_str_len, index);
    APPEND_TO_EVENT_NAME(event_name, ".", strlen("."), index);

    status = int_to_str(measurement->metadata.version.build_num, int_str, ARRAY_SIZE(int_str),
                        &int_str_len);
    if (status) {
        return PSA_ERROR_GENERIC_ERROR;
    }

    APPEND_TO_EVENT_NAME(event_name, int_str, int_str_len, index);

end:
    event_name[index] = 0;

    return PSA_SUCCESS;
}

psa_status_t get_event_log(uint8_t *buffer, size_t buffer_size, size_t *event_log_size)
{
    size_t ev_log_size = get_event_log_size();

    if (buffer == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (buffer_size < ev_log_size) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    memcpy(buffer, event_log_buf, ev_log_size);

    *event_log_size = ev_log_size;

    return PSA_SUCCESS;
}

static psa_status_t log_dtpm_err_to_eventlog(uint16_t hash_alg,
                                             const char *err_msg,
                                             size_t err_msg_len)
{
    int event_log_status;

    event_log_status = event_log_write_pcr_event2_single(0, EV_NO_ACTION, hash_alg, NULL,
                                                         (const uint8_t *)err_msg,
                                                         err_msg_len);
    if (event_log_status) {
        ERROR("Event log record failed %d\n", event_log_status);
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    return PSA_SUCCESS;
}

static psa_status_t check_dtpm_alg_config(uint16_t hash_alg)
{
    psa_status_t status;

    bool alg_supported, alg_allocated = false;

    static const char allocation_err[] = "Unsupported alg for PCR bank allocation";
    static const char unsupported_alg_err[] = "TPM does not support required alg";

    /* Check if connected dTPM supports required alg */
    status = check_dtpm_alg_supported(hash_alg , &alg_supported);
    if (status != PSA_SUCCESS) {
        ERROR("%s: Failed to check dTPM supported algs %d\n", __func__, status);
        return status;
    }

    /* Check if connected dTPM has PCR bank for required alg allocated */
    status = get_dtpm_alg_allocation_for_pcr(hash_alg, &alg_allocated);
    if (status != PSA_SUCCESS) {
        ERROR("%s: Failed to check PCR allocation %d\n", __func__, status);
        return status;
    }

    if (alg_supported == false) {
        ERROR("%s: connected dTPM does not support required TPM alg 0x%x\n", __func__, hash_alg);

        status = log_dtpm_err_to_eventlog(hash_alg, unsupported_alg_err,
                                          sizeof(unsupported_alg_err) - 1);
        if (status != PSA_SUCCESS) {
            return status;
        }

        return PSA_ERROR_NOT_SUPPORTED;
    }

    if (alg_allocated == false) {
        ERROR("%s: connected dTPM does not have PCRs allocated to required TPM alg 0x%x\n", __func__, hash_alg);

        status = log_dtpm_err_to_eventlog(hash_alg, allocation_err,
                                          sizeof(allocation_err) - 1);
        if (status != PSA_SUCCESS) {
            return status;
        }

        return PSA_ERROR_BAD_STATE;
    }

    return PSA_SUCCESS;
}

psa_status_t tfm_dtpm_client_init(void)
{
    INFO_RAW("dTPM Client Partition initializing\n");

    psa_status_t status;
    int event_log_status, plat_hal_status;
    struct rse_boot_measurement_t measurement;
    bool is_locked;
    int8_t pcr_index;
    uint16_t hash_alg;
    int slot;
    event_log_metadata_t event_log_metadata;
    size_t security_config_digest_len;
    size_t security_config_len, serialized_security_config_len;
    uint16_t supported_algs[1];

    /* <SW_TYPE_STR>-v<VERSION_STR>\0
     * VERSION_STR = major.minor.revision.buildnum
     */
    char event_name[SW_TYPE_MAX_SIZE + MAX_RSE_BOOT_MEASUREMENT_VERSION_STR_LEN + 6] = {0};
    uint8_t security_config_digest_buf[MAX_DIGEST_SIZE] = {0};
    uint8_t serialized_security_config_data_buf[sizeof(struct security_config_data)] = {0};
    static const char dtpm_startup_err[] = "dTPM hardware error during startup";
    static const char dtpm_alg_config_err[] = "dTPM hardware error during config check";
    static const char dtpm_extend_err[] = "dTPM hardware error during extend";

    plat_hal_status = tpm_plat_get_tpm_platform_config(&tpm_timeout_ops, &tpm_spi_plat,
                                                       TPM_INSTANCE_ID);
    if (plat_hal_status != 0) {
        ERROR("%s: Invalid instance ID supplied\n", __func__);
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    status = get_tpm_hash_alg(DTPM_CLIENT_PSA_HASH_ALG, &hash_alg);
    if (status != PSA_SUCCESS) {
        return status;
    }

    supported_algs[0] = hash_alg;

    event_log_status = event_log_init(event_log_buf, event_log_buf + sizeof(event_log_buf));
    if (event_log_status != 0) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    event_log_status = event_log_write_header(supported_algs, ARRAY_SIZE(supported_algs), 0, NULL,
                                              0U);
    if (event_log_status != 0) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    status = dtpm_startup();
    if (status != PSA_SUCCESS) {
        status = log_dtpm_err_to_eventlog(hash_alg, dtpm_startup_err,
                                          sizeof(dtpm_startup_err) - 1);
        if (status != PSA_SUCCESS) {
            return status;
        }
        goto end;
    }

    /* Let the partition boot on algorithm misconfiguration or comms failure:
     * check_dtpm_alg_config() logs misconfig errors itself to event log, and
     * we log PSA_ERROR_HARDWARE_FAILURE here before continuing.
     */
    status = check_dtpm_alg_config(hash_alg);
    if (status != PSA_SUCCESS) {
        if (status == PSA_ERROR_INVALID_ARGUMENT) {
            return status;
        }

        if (status == PSA_ERROR_HARDWARE_FAILURE) {
            status = log_dtpm_err_to_eventlog(hash_alg, dtpm_alg_config_err,
                                              sizeof(dtpm_alg_config_err) - 1);
            if (status != PSA_SUCCESS) {
                return status;
            }
        }

        goto end;
    }

    /* Lowest possible slot number is Zero */
    for (slot = 0; slot < BOOT_MEASUREMENT_SLOT_MAX; slot++) {
        pcr_index = get_pcr_index_for_boot_measurement(slot);
        if (pcr_index < 0) {
            continue;
        }

        initialise_measurement(&measurement);
        status = tfm_measured_boot_read_measurement(slot, &measurement, &is_locked);
        if (status != PSA_SUCCESS) {
            if (status == PSA_ERROR_DOES_NOT_EXIST) {
                INFO("Measurement not found at slot %d\n", slot);
                continue;
            }

            return status;
        }

        if (measurement.metadata.measurement_algo != DTPM_CLIENT_PSA_HASH_ALG) {
            return PSA_ERROR_PROGRAMMER_ERROR;
        }

        status = dtpm_client_extend(pcr_index, &measurement.value.hash_buf[0], hash_alg,
                                    measurement.value.hash_buf_size);
        if (status != PSA_SUCCESS) {
            ERROR("Extend to dTPM client failed\n");
            status = log_dtpm_err_to_eventlog(hash_alg, dtpm_extend_err,
                                              sizeof(dtpm_extend_err) - 1);
            if (status != PSA_SUCCESS) {
                return status;
            }
            goto end;
        }

        plat_hal_status = get_event_log_metadata_for_measurement_slot(slot, &event_log_metadata);
        if (plat_hal_status != 0) {
            return PSA_ERROR_PROGRAMMER_ERROR;
        }

        /* Form event name string using measured boot measurement metadata sw_type + version in
         * format `<SW_TYPE_STR>-v<VERSION_STR>`. If these are missing from the measured boot
         * metadata, fall back to using platform defined `name` supplied with `event_log_metadata`.
         */
        status = form_event_log_name(&measurement, (char *)event_name, ARRAY_SIZE(event_name));
        if (status != PSA_SUCCESS) {
            if (ARRAY_SIZE(event_name) < strlen(event_log_metadata.name) + 1) {
                return PSA_ERROR_PROGRAMMER_ERROR;
            }

            memcpy(event_name, event_log_metadata.name, strlen(event_log_metadata.name) + 1);
        }

        event_log_status = event_log_write_pcr_event2_single(event_log_metadata.pcr,
                                                             EV_POST_CODE, hash_alg,
                                                             &measurement.value.hash_buf[0],
                                                             (const uint8_t *)event_name,
                                                             strlen(event_name) + 1);
        if (event_log_status) {
            ERROR("Event log record failed for measured boot metadata %d\n", event_log_status);
            return PSA_ERROR_PROGRAMMER_ERROR;
        }
    }

    plat_hal_status = tfm_plat_get_security_config_data(&security_config_arr, &security_config_len);
    if (plat_hal_status != TFM_PLAT_ERR_SUCCESS) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    for (int i = 0; i < security_config_len; i++) {
        status = serialize_security_config_data(&security_config_arr[i].security_config_data,
                                                serialized_security_config_data_buf,
                                                &serialized_security_config_len,
                                                sizeof(serialized_security_config_data_buf));
        if (status != PSA_SUCCESS) {
            return status;
        }

        status = hash_platform_config_data(serialized_security_config_data_buf,
                                           serialized_security_config_len,
                                           DTPM_CLIENT_PSA_HASH_ALG, security_config_digest_buf,
                                           sizeof(security_config_digest_buf),
                                           &security_config_digest_len);
        if (status != PSA_SUCCESS) {
            return status;
        }

        status = dtpm_client_extend(security_config_arr[i].pcr_index, security_config_digest_buf,
                                    hash_alg, security_config_digest_len);
        if (status != PSA_SUCCESS) {
            ERROR("Extend to dTPM client failed\n");
            status = log_dtpm_err_to_eventlog(hash_alg, dtpm_extend_err,
                                              sizeof(dtpm_extend_err) - 1);
            if (status != PSA_SUCCESS) {
                return status;
            }
            goto end;
        }

        event_log_status = event_log_write_pcr_event2_single(
            security_config_arr[i].pcr_index, EV_SECURITY_CONFIG, hash_alg,
            security_config_digest_buf, serialized_security_config_data_buf,
            serialized_security_config_len);
        if (event_log_status) {
            ERROR("Event log record failed for security config data %d\n", event_log_status);
            return PSA_ERROR_PROGRAMMER_ERROR;
        }
    }

end:
    event_log_dump(event_log_buf, get_event_log_size());

    return PSA_SUCCESS;
}
