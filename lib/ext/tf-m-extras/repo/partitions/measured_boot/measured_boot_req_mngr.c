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

static psa_status_t read_measurements(const psa_msg_t *msg)
{
    struct measured_boot_read_iovec_in_t read_iov_in;
    struct measured_boot_read_iovec_out_t read_iov_out;
    size_t num;
    psa_status_t status;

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

    status = measured_boot_read_measurement(read_iov_in.index,
                                            &read_iov_out.measurement,
                                            &read_iov_out.is_locked);

    if (status == PSA_SUCCESS) {
        psa_write(msg->handle, 0, &read_iov_out, sizeof(read_iov_out));
    }

    return status;
}

static psa_status_t extend_measurement(const psa_msg_t *msg)
{
    struct measured_boot_extend_iovec_t extend_iov;
    struct rse_boot_measurement_t measurement = {0};
    size_t additional_signers_size;
    size_t num;

    /* store the client ID here for later use in service */
    g_measured_boot_caller_id = msg->client_id;

    /* Check input parameter */
    if (msg->in_size[0] != sizeof(struct measured_boot_extend_iovec_t)) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    measurement.metadata.signer_id_size = msg->in_size[1];
    measurement.value.hash_buf_size = msg->in_size[2];

    memset(&extend_iov, 0, sizeof(extend_iov));
    num = psa_read(msg->handle, 0, &extend_iov,
                   sizeof(struct measured_boot_extend_iovec_t));
    if (num != sizeof(struct measured_boot_extend_iovec_t)) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    /* Validate size limits of input parameters */
    /* cppcheck-suppress unsignedLessThanZero */
    if ((measurement.metadata.signer_id_size < SIGNER_ID_MIN_SIZE)                 ||
        (measurement.metadata.signer_id_size > SIGNER_ID_MAX_SIZE)                 ||
        (measurement.value.hash_buf_size < MEASUREMENT_VALUE_MIN_SIZE) ||
        (measurement.value.hash_buf_size > MEASUREMENT_VALUE_MAX_SIZE) ||
        (extend_iov.sw_type_size > SW_TYPE_MAX_SIZE) ||
        (extend_iov.additional_signer_amount > ADDITIONAL_SIGNER_MAX_AMOUNT)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    additional_signers_size = extend_iov.additional_signer_amount *
                              sizeof(measurement.metadata.additional_signers[0]);
    if (msg->in_size[3] != additional_signers_size) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    /* Validate requested slot number */
    if (extend_iov.index >= NUM_OF_MEASUREMENT_SLOTS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    num = psa_read(msg->handle, 1, &measurement.metadata.signer_id,
                   measurement.metadata.signer_id_size);
    if (num != measurement.metadata.signer_id_size) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    num = psa_read(msg->handle, 2, &measurement.value.hash_buf,
                   measurement.value.hash_buf_size);
    if (num != measurement.value.hash_buf_size) {
        return PSA_ERROR_PROGRAMMER_ERROR;
    }

    if (additional_signers_size != 0) {
        num = psa_read(msg->handle, 3, measurement.metadata.additional_signers,
                       additional_signers_size);
        if (num != additional_signers_size) {
            return PSA_ERROR_PROGRAMMER_ERROR;
        }
    }

    for (uint32_t i = 0; i < extend_iov.additional_signer_amount; i++) {
        if (measurement.metadata.additional_signers[i].signer_id_size > SIGNER_ID_MAX_SIZE) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    }

    measurement.metadata.measurement_algo = extend_iov.measurement_algo;
    measurement.metadata.version = extend_iov.version;
    memcpy(measurement.metadata.sw_type, extend_iov.sw_type, extend_iov.sw_type_size);
    measurement.metadata.sw_type_size = extend_iov.sw_type_size;
    measurement.metadata.additional_signer_amount = extend_iov.additional_signer_amount;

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
    default:
        /* Invalid message type */
        return PSA_ERROR_NOT_SUPPORTED;
    }
}
