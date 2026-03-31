/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "rse_bootloader_service_api.h"
#include "rse_bootloader_service_defs.h"

#include "psa/client.h"
#include "psa_manifest/sid.h"

enum rse_bootloader_error_t
rse_bootloader_load_image(uuid_t uuid, struct rse_boot_measurement_t *boot_measurement,
                          uint32_t boot_measurement_len, uint32_t *boot_measurement_size)
{
    psa_status_t status;

    psa_invec in_vec[] = {
        { .base = &uuid, .len = sizeof(uuid) },
    };

    psa_outvec out_vec[] = {
        { .base = boot_measurement, .len = boot_measurement_len }, /* Memory-mapped IOVEC */
    };

    status = psa_call(TFM_RSE_BOOTLOADER_SERVICE_HANDLE,
                      RSE_BOOTLOADER_SERVICE_LOAD_IMAGE, in_vec,
                      IOVEC_LEN(in_vec), out_vec, IOVEC_LEN(out_vec));
    if (status != PSA_SUCCESS) {
        return status;
    }

    *boot_measurement_size = out_vec[0].len;

    return PSA_SUCCESS;
}
