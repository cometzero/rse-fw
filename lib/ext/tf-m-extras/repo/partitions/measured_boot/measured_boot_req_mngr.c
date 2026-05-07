/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <string.h>
#include "measured_boot.h"
#include "measured_boot_defs.h"
#include "tfm_log_unpriv.h"

#include "psa/service.h"
#include "psa_manifest/pid.h"
#include "psa/crypto.h"
#include "psa_manifest/tfm_measured_boot.h"
#include "rse_boot_measurement.h"

#define MIN(x, y) (((x) < (y)) ? (x) : (y))

/* TODO: This info will be used later on as input to decide access control */
static int32_t g_measured_boot_caller_id;

static int parse_version_component(const char **str, size_t *remaining_size,
                                   char separator, uint32_t max_value,
                                   uint32_t *value)
{
    const char *curr = *str;
    size_t remaining = *remaining_size;
    uint32_t parsed_value = 0;

    if (remaining == 0U) {
        return 1;
    }

    if ((*curr < '0') || (*curr > '9')) {
        return 1;
    }

    while ((remaining > 0U) && (*curr >= '0') && (*curr <= '9')) {
        uint32_t digit = (uint32_t)(*curr - '0');

        if (parsed_value > ((max_value - digit) / 10U)) {
            return 1;
        }

        parsed_value = (parsed_value * 10U) + digit;
        curr++;
        remaining--;
    }

    if (separator == '\0') {
        if (remaining != 0U) {
            return 1;
        }
    } else {
        if ((remaining == 0U) || (*curr != separator)) {
            return 1;
        }

        curr++;
        remaining--;
    }

    *str = curr;
    *remaining_size = remaining;
    *value = parsed_value;

    return 0;
}

static size_t append_decimal_uint(uint8_t *buffer, size_t pos, size_t buffer_size,
                                  uint32_t value)
{
    uint8_t digits[10];
    size_t digit_count = 0;

    do {
        digits[digit_count++] = (uint8_t)('0' + (value % 10U));
        value /= 10U;
    } while (value != 0U);

    if ((buffer_size - pos) < digit_count) {
        return buffer_size + 1U;
    }

    while (digit_count > 0U) {
        buffer[pos++] = digits[--digit_count];
    }

    return pos;
}

static int version_to_string(const struct rse_boot_measurement_version *version,
                             uint8_t *buffer, size_t buffer_size, size_t *string_len)
{
    size_t pos = 0;

    /* Support empty versions */
    if ((version->major == 0) &&
        (version->minor == 0) &&
        (version->revision == 0) &&
        (version->build_num == 0)) {

        *string_len = 0;
        return 0;
    }

    pos = append_decimal_uint(buffer, pos, buffer_size, version->major);
    if ((pos > buffer_size) || ((buffer_size - pos) < 1U)) {
        return 1;
    }

    buffer[pos++] = '.';

    pos = append_decimal_uint(buffer, pos, buffer_size, version->minor);
    if ((pos > buffer_size) || ((buffer_size - pos) < 1U)) {
        return 1;
    }

    buffer[pos++] = '.';

    pos = append_decimal_uint(buffer, pos, buffer_size, version->revision);
    if ((pos > buffer_size) || (pos >= buffer_size)) {
        return 1;
    }

    buffer[pos] = '\0';
    *string_len = pos;

    return 0;
}

/* Converts "255.255.65535" version to struct rse_boot_measurement_version */
static int string_to_version(size_t str_size, const char *str,
                      struct rse_boot_measurement_version *v)
{
    size_t remaining_size = str_size;
    uint32_t major;
    uint32_t minor;
    uint32_t revision;

    /* Support empty versions */
    if (str_size == 0U) {
        v->major = 0;
        v->minor = 0;
        v->revision = 0;
        v->build_num = 0;
        return 0;
    }

    /* major */
    if (parse_version_component(&str, &remaining_size, '.',
                                UINT8_MAX, &major) != 0) {
        return 1;
    }

    /* minor */
    if (parse_version_component(&str, &remaining_size, '.',
                                UINT8_MAX, &minor) != 0) {
        return 1;
    }

    /* revision */
    if (parse_version_component(&str, &remaining_size, '\0',
                                UINT16_MAX, &revision) != 0) {
        return 1;
    }

    v->major = (uint8_t)major;
    v->minor = (uint8_t)minor;
    v->revision = (uint16_t)revision;
    v->build_num = 0;

    return 0;
}

static psa_status_t read_measurements(const psa_msg_t *msg)
{
    struct measured_boot_read_iovec_in_t read_iov_in;
    struct measured_boot_read_iovec_out_t read_iov_out;
    struct measured_boot_read_v2_iovec_in_t read_v2_iov_in;
    struct measured_boot_read_v2_iovec_out_t read_v2_iov_out;
    size_t num;
    psa_status_t status;
    size_t version_str_len;

    /* store the client ID here for later use in service */
    g_measured_boot_caller_id = msg->client_id;

    /* Check input parameter */
    if ((msg->in_size[0] != sizeof(struct measured_boot_read_iovec_in_t)) ||
        (msg->out_size[0] != sizeof(struct measured_boot_read_iovec_out_t))) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    num = psa_read(msg->handle, 0, &read_iov_in, sizeof(read_iov_in));
    if (num != sizeof(read_iov_in)) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    /* Validate requested slot number */
    if (read_iov_in.index >= NUM_OF_MEASUREMENT_SLOTS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    memset(&read_iov_out, 0, sizeof(read_iov_out));

    /* Convert v1 to v2 input structure for the handler */
    read_v2_iov_in.index = read_iov_in.index;

    status = measured_boot_read_measurement(read_v2_iov_in.index,
                                            &read_v2_iov_out.measurement,
                                            &read_v2_iov_out.is_locked);

    if (status == PSA_SUCCESS) {
        if (version_to_string(&read_v2_iov_out.measurement.metadata.version,
                              read_iov_out.version, VERSION_MAX_SIZE,
                              &version_str_len) != 0) {
            return PSA_ERROR_PROGRAMMER_ERROR;
        }

        if ((read_v2_iov_out.measurement.metadata.sw_type_size > read_iov_in.sw_type_size) ||
            (version_str_len > read_iov_in.version_size) ||
            (read_v2_iov_out.measurement.metadata.signer.signer_id_size > msg->out_size[1]) ||
            (read_v2_iov_out.measurement.value.hash_buf_size > msg->out_size[2])) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }

        /* Convert v2 results to v1 for the original PSA interface */
        read_iov_out.is_locked = read_v2_iov_out.is_locked;
        read_iov_out.measurement_algo = read_v2_iov_out.measurement.metadata.measurement_algo;
        if (read_v2_iov_out.measurement.metadata.sw_type_size != 0U) {
            memcpy(read_iov_out.sw_type,
                   read_v2_iov_out.measurement.metadata.sw_type,
                   read_v2_iov_out.measurement.metadata.sw_type_size);
        }
        read_iov_out.sw_type_len = read_v2_iov_out.measurement.metadata.sw_type_size;
        read_iov_out.version_len =  version_str_len;

        /* Send results */
        psa_write(msg->handle, 0, &read_iov_out, sizeof(read_iov_out));
        psa_write(msg->handle, 1, &read_v2_iov_out.measurement.metadata.signer.signer_id[0],
                  read_v2_iov_out.measurement.metadata.signer.signer_id_size);
        psa_write(msg->handle, 2, &read_v2_iov_out.measurement.value.hash_buf[0],
                  (size_t) read_v2_iov_out.measurement.value.hash_buf_size);
    }

    return status;
}

static psa_status_t extend_measurement(const psa_msg_t *msg)
{
    struct measured_boot_extend_iovec_t extend_iov;
    struct rse_boot_measurement_t measurement = {0};
    size_t num;
    size_t version_size;
    uint8_t version[VERSION_MAX_SIZE] = {0};

    /* store the client ID here for later use in service */
    g_measured_boot_caller_id = msg->client_id;

    /* Check input parameter */
    if (msg->in_size[0] != sizeof(struct measured_boot_extend_iovec_t)) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    measurement.metadata.signer.signer_id_size = msg->in_size[1];
    version_size = msg->in_size[2];
    measurement.value.hash_buf_size = msg->in_size[3];

    memset(&extend_iov, 0, sizeof(extend_iov));
    num = psa_read(msg->handle, 0, &extend_iov,
                   sizeof(struct measured_boot_extend_iovec_t));
    if (num != sizeof(struct measured_boot_extend_iovec_t)) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    /* Validate size limits of input parameters */
    /* cppcheck-suppress unsignedLessThanZero */
    if ((measurement.metadata.signer.signer_id_size < SIGNER_ID_MIN_SIZE) ||
        (measurement.metadata.signer.signer_id_size > SIGNER_ID_MAX_SIZE) ||
        (version_size > VERSION_MAX_SIZE)                                 ||
        (measurement.value.hash_buf_size < MEASUREMENT_VALUE_MIN_SIZE)    ||
        (measurement.value.hash_buf_size > MEASUREMENT_VALUE_MAX_SIZE)    ||
        (extend_iov.sw_type_size > SW_TYPE_MAX_SIZE)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* Validate requested slot number */
    if (extend_iov.index >= NUM_OF_MEASUREMENT_SLOTS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    num = psa_read(msg->handle, 1, measurement.metadata.signer.signer_id,
                   measurement.metadata.signer.signer_id_size);
    if (num != measurement.metadata.signer.signer_id_size) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    num = psa_read(msg->handle, 2, version, version_size);
    if (num != version_size) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    num = psa_read(msg->handle, 3, &measurement.value.hash_buf[0],
                   measurement.value.hash_buf_size);
    if (num != measurement.value.hash_buf_size) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    if (string_to_version(version_size, (const char *)&version[0], &measurement.metadata.version)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    measurement.metadata.measurement_algo = extend_iov.measurement_algo;
    memcpy(measurement.metadata.sw_type, extend_iov.sw_type, extend_iov.sw_type_size);
    measurement.metadata.sw_type_size = extend_iov.sw_type_size;

    return measured_boot_extend_measurement(extend_iov.index,
                                            &measurement.metadata,
                                            &measurement.value,
                                            extend_iov.lock_measurement);
}

static psa_status_t read_measurements_v2(const psa_msg_t *msg)
{
    struct measured_boot_read_v2_iovec_in_t read_iov_in;
    struct measured_boot_read_v2_iovec_out_t read_iov_out;
    size_t num;
    psa_status_t status;

    /* store the client ID here for later use in service */
    g_measured_boot_caller_id = msg->client_id;

    /* Check input parameter */
    if ((msg->in_size[0] != sizeof(struct measured_boot_read_v2_iovec_in_t)) ||
        (msg->out_size[0] != sizeof(struct measured_boot_read_v2_iovec_out_t))) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    num = psa_read(msg->handle, 0, &read_iov_in, sizeof(read_iov_in));
    if (num != sizeof(read_iov_in)) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    /* Validate requested slot number */
    if (read_iov_in.index >= NUM_OF_MEASUREMENT_SLOTS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    memset(&read_iov_out, 0, sizeof(read_iov_out));

    status = measured_boot_read_measurement(read_iov_in.index,
                                            &read_iov_out.measurement,
                                            &read_iov_out.is_locked);

    if (status == PSA_SUCCESS) {
        psa_write(msg->handle, 0, &read_iov_out, sizeof(read_iov_out));
    }

    return status;
}

static psa_status_t extend_measurement_v2(const psa_msg_t *msg)
{
    struct measured_boot_extend_v2_iovec_t extend_iov;
    struct rse_boot_measurement_t measurement = {0};
    size_t countersigners_size;
    size_t num;

    /* store the client ID here for later use in service */
    g_measured_boot_caller_id = msg->client_id;

    /* Check input parameter */
    if (msg->in_size[0] != sizeof(struct measured_boot_extend_v2_iovec_t)) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    measurement.metadata.signer.signer_id_size = msg->in_size[1];
    measurement.value.hash_buf_size = msg->in_size[2];

    memset(&extend_iov, 0, sizeof(extend_iov));
    num = psa_read(msg->handle, 0, &extend_iov,
                   sizeof(struct measured_boot_extend_v2_iovec_t));
    if (num != sizeof(struct measured_boot_extend_v2_iovec_t)) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    /* Validate size limits of input parameters */
    /* cppcheck-suppress unsignedLessThanZero */
    if ((measurement.metadata.signer.signer_id_size < SIGNER_ID_MIN_SIZE)          ||
        (measurement.metadata.signer.signer_id_size > SIGNER_ID_MAX_SIZE)          ||
        (measurement.value.hash_buf_size < MEASUREMENT_VALUE_MIN_SIZE) ||
        (measurement.value.hash_buf_size > MEASUREMENT_VALUE_MAX_SIZE) ||
        (extend_iov.sw_type_size > SW_TYPE_MAX_SIZE) ||
        (extend_iov.countersigner_amount > COUNTERSIGNER_MAX_AMOUNT)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    countersigners_size = extend_iov.countersigner_amount *
                          sizeof(measurement.metadata.countersigners[0]);
    if (msg->in_size[3] != countersigners_size) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    /* Validate requested slot number */
    if (extend_iov.index >= NUM_OF_MEASUREMENT_SLOTS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    num = psa_read(msg->handle, 1, &measurement.metadata.signer.signer_id,
                   measurement.metadata.signer.signer_id_size);
    if (num != measurement.metadata.signer.signer_id_size) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    num = psa_read(msg->handle, 2, &measurement.value.hash_buf,
                   measurement.value.hash_buf_size);
    if (num != measurement.value.hash_buf_size) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    if (countersigners_size != 0) {
        num = psa_read(msg->handle, 3, measurement.metadata.countersigners,
                       countersigners_size);
        if (num != countersigners_size) {
            return PSA_ERROR_PROGRAMMER_ERROR;
        }
    }

    for (uint32_t i = 0; i < extend_iov.countersigner_amount; i++) {
        if (measurement.metadata.countersigners[i].signer_id_size > SIGNER_ID_MAX_SIZE) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    }

    measurement.metadata.measurement_algo = extend_iov.measurement_algo;
    measurement.metadata.version = extend_iov.version;
    memcpy(measurement.metadata.sw_type, extend_iov.sw_type, extend_iov.sw_type_size);
    measurement.metadata.sw_type_size = extend_iov.sw_type_size;
    measurement.metadata.countersigner_amount = extend_iov.countersigner_amount;

    return measured_boot_extend_measurement(extend_iov.index,
                                            &measurement.metadata,
                                            &measurement.value,
                                            extend_iov.lock_measurement);
}

/**
 * \brief The measured_boot partition's entry function.
 */
psa_status_t tfm_measured_boot_init(void)
{
    psa_status_t status = PSA_SUCCESS;

    /* Initialise all measurements & related metadata */
    initialise_all_measurements();

    VERBOSE_UNPRIV_RAW("Measured Boot : selected algorithm: %x\n",
               TFM_MEASURED_BOOT_HASH_ALG);

#ifdef CONFIG_TFM_BOOT_STORE_MEASUREMENTS
    status = collect_shared_measurements();
#endif

    return status;
}

psa_status_t tfm_measured_boot_sfn(const psa_msg_t *msg)
{
    switch (msg->type) {
    case TFM_MEASURED_BOOT_READ:
        return read_measurements(msg);
    case TFM_MEASURED_BOOT_EXTEND:
        return extend_measurement(msg);
    case TFM_MEASURED_BOOT_READ_V2:
        return read_measurements_v2(msg);
    case TFM_MEASURED_BOOT_EXTEND_V2:
        return extend_measurement_v2(msg);
    default:
        /* Invalid message type */
        return PSA_ERROR_NOT_SUPPORTED;
    }
}
