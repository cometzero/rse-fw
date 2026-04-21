/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "measured_boot_api.h"
#include "measured_boot_defs.h"
#include "psa/client.h"
#include "psa_manifest/sid.h"
#include <string.h>
#include "rse_boot_measurement.h"

psa_status_t tfm_measured_boot_read_measurement(uint8_t index,
                                                struct rse_boot_measurement_t *measurement,
                                                bool *is_locked)
{
    psa_status_t status;
    struct measured_boot_read_iovec_in_t read_iov_in = {
        .index = index,
    };

    struct measured_boot_read_iovec_out_t read_iov_out;

    psa_invec in_vec[] = {
        {.base = &read_iov_in,
         .len = sizeof(struct measured_boot_read_iovec_in_t)},
    };

    psa_outvec out_vec[] = {
        {.base = &read_iov_out,
         .len = sizeof(struct measured_boot_read_iovec_out_t)},
    };

    status = psa_call(TFM_MEASURED_BOOT_HANDLE, TFM_MEASURED_BOOT_READ,
                      in_vec, IOVEC_LEN(in_vec),
                      out_vec, IOVEC_LEN(out_vec));

    if (status == PSA_SUCCESS) {
        *is_locked = read_iov_out.is_locked;
        memcpy(measurement, &read_iov_out.measurement, sizeof(struct rse_boot_measurement_t));
    }

    return status;
}

psa_status_t tfm_measured_boot_extend_measurement(uint8_t index,
                                                  const struct rse_boot_measurement_t *measurement,
                                                  bool lock_measurement)
{
    struct measured_boot_extend_iovec_t extend_iov = {
        .index = index,
        .lock_measurement = lock_measurement,
        .measurement_algo = measurement->metadata.measurement_algo,
        .version = measurement->metadata.version,
        .sw_type = {0},
        .sw_type_size = measurement->metadata.sw_type_size,
        .additional_signer_amount = measurement->metadata.additional_signer_amount,
    };
    const struct rse_boot_measurement_signer_t *additional_signers = NULL;
    size_t additional_signers_size = 0;

    if (measurement->metadata.signer_id_size > SIGNER_ID_MAX_SIZE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (measurement->metadata.additional_signer_amount > ADDITIONAL_SIGNER_MAX_AMOUNT) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (measurement->value.hash_buf_size > MEASUREMENT_VALUE_MAX_SIZE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    for (uint32_t i = 0; i < measurement->metadata.additional_signer_amount; i++) {
        if (measurement->metadata.additional_signers[i].signer_id_size > SIGNER_ID_MAX_SIZE) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    }

    if (measurement->metadata.additional_signer_amount != 0) {
        additional_signers = measurement->metadata.additional_signers;
        additional_signers_size = measurement->metadata.additional_signer_amount *
                                  sizeof(measurement->metadata.additional_signers[0]);
    }

    psa_invec in_vec[] = {
        {.base = &extend_iov, .len = sizeof(struct measured_boot_extend_iovec_t)},
        {.base = measurement->metadata.signer_id, .len = measurement->metadata.signer_id_size},
        {.base = measurement->value.hash_buf, .len = measurement->value.hash_buf_size},
        {.base = additional_signers, .len = additional_signers_size}
    };

    if (extend_iov.sw_type_size != 0) {
        if (extend_iov.sw_type_size > SW_TYPE_MAX_SIZE) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        if (measurement->metadata.sw_type[extend_iov.sw_type_size - 1] == '\0') {
            extend_iov.sw_type_size--;
        }
        memcpy(extend_iov.sw_type, &measurement->metadata.sw_type, extend_iov.sw_type_size);
    }

    return psa_call(TFM_MEASURED_BOOT_HANDLE,
                    TFM_MEASURED_BOOT_EXTEND,
                    in_vec, IOVEC_LEN(in_vec),
                    NULL, 0);
}
