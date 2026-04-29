/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "measured_boot_common.h"
#include "test_values.h"
#include <string.h>
#include "psa/crypto_types.h"
#include "psa/crypto_values.h"
#include "rse_boot_measurement.h"

const uint8_t sw_type_desc[] = { SW_TYPE_DESC_TEST_0 };
const uint8_t sw_version[]   = { SW_VERSION_TEST_0 };
const uint8_t sw_version_1[] = { SW_VERSION_TEST_1 };
const uint8_t signer_id[]    = { SIGNER_ID_TEST_0 };

#define TEST_VALUE_SW_TYPE_DESC  \
    (struct test_buf_t) {        \
        sw_type_desc,            \
        sizeof(sw_type_desc)     \
    }

#define TEST_VALUE_SW_VERSION    \
    (struct test_buf_t) {        \
        sw_version,              \
        sizeof(sw_version)       \
    }

#define TEST_VALUE_SW_VERSION_1  \
    (struct test_buf_t) {        \
        sw_version_1,            \
        sizeof(sw_version_1)     \
    }

#define TEST_VALUE_SIGNER_ID     \
    (struct test_buf_t) {        \
        signer_id,               \
        sizeof(signer_id)        \
    }

const struct test_measurement_data_t input_test_data[TEST_DATA_COUNT] = {
    {
    .slot_index = TEST_1001_SLOT_INDEX,
    .measurement_algo = PSA_ALG_SHA_256,
    .signer_id = TEST_VALUE_SIGNER_ID,
    .version = TEST_VALUE_SW_VERSION,
    .sw_type = TEST_VALUE_SW_TYPE_DESC,
    .hash_buf = {(uint8_t[]){SW_SHA256_VAL_TEST_0}, SHA256_SIZE},
    },
    {
    .slot_index = TEST_1001_SLOT_INDEX,
    .measurement_algo = PSA_ALG_SHA_256,
    .signer_id = TEST_VALUE_SIGNER_ID,
    .version = TEST_VALUE_SW_VERSION_1,
    .sw_type = TEST_VALUE_SW_TYPE_DESC,
    .hash_buf = {(uint8_t[]){SW_SHA256_VAL_TEST_1}, SHA256_SIZE},
    },
    {
    .slot_index = TEST_1002_SLOT_INDEX,
    .measurement_algo = PSA_ALG_SHA_384,
    .signer_id = TEST_VALUE_SIGNER_ID,
    .version = TEST_VALUE_SW_VERSION,
    .sw_type = TEST_VALUE_SW_TYPE_DESC,
    .hash_buf = {(uint8_t[]){SW_SHA384_VAL_TEST_2}, SHA384_SIZE},
    },
    {
    .slot_index = TEST_1002_SLOT_INDEX,
    .measurement_algo = PSA_ALG_SHA_384,
    .signer_id = TEST_VALUE_SIGNER_ID,
    .version = TEST_VALUE_SW_VERSION_1,
    .sw_type = TEST_VALUE_SW_TYPE_DESC,
    .hash_buf = {(uint8_t[]){SW_SHA384_VAL_TEST_3}, SHA384_SIZE},
    },
};

#if MEASUREMENT_VALUE_SIZE == 32
const struct test_measurement_data_t expected_test_data[TEST_DATA_COUNT] = {
    {
    .slot_index = TEST_1001_SLOT_INDEX,
    .measurement_algo = PSA_ALG_SHA_256,
    .signer_id = TEST_VALUE_SIGNER_ID,
    .version = TEST_VALUE_SW_VERSION,
    .sw_type = TEST_VALUE_SW_TYPE_DESC,
    .hash_buf = {(uint8_t[]){EXPECTED_SHA256_MEASUREMENT_VAL_TEST_0},
                 SHA256_SIZE},
    },
    {
    .slot_index = TEST_1001_SLOT_INDEX,
    .measurement_algo = PSA_ALG_SHA_256,
    .signer_id = TEST_VALUE_SIGNER_ID,
    .version = TEST_VALUE_SW_VERSION_1,
    .sw_type = TEST_VALUE_SW_TYPE_DESC,
    .hash_buf = {(uint8_t[]){EXPECTED_SHA256_MEASUREMENT_VAL_TEST_1},
                 SHA256_SIZE},
    },
    {
    .slot_index = TEST_1002_SLOT_INDEX,
    .measurement_algo = PSA_ALG_SHA_384,
    .signer_id = TEST_VALUE_SIGNER_ID,
    .version = TEST_VALUE_SW_VERSION,
    .sw_type = TEST_VALUE_SW_TYPE_DESC,
    .hash_buf = {(uint8_t[]){EXPECTED_SHA256_MEASUREMENT_VAL_TEST_2},
                 SHA256_SIZE},
    },
    {
    .slot_index = TEST_1002_SLOT_INDEX,
    .measurement_algo = PSA_ALG_SHA_384,
    .signer_id = TEST_VALUE_SIGNER_ID,
    .version = TEST_VALUE_SW_VERSION_1,
    .sw_type = TEST_VALUE_SW_TYPE_DESC,
    .hash_buf = {(uint8_t[]){EXPECTED_SHA256_MEASUREMENT_VAL_TEST_3},
                 SHA256_SIZE},
    },
};
#elif MEASUREMENT_VALUE_SIZE == 48
const struct test_measurement_data_t expected_test_data[TEST_DATA_COUNT] = {
    {
    .slot_index = TEST_1001_SLOT_INDEX,
    .measurement_algo = PSA_ALG_SHA_256,
    .signer_id = TEST_VALUE_SIGNER_ID,
    .version = TEST_VALUE_SW_VERSION,
    .sw_type = TEST_VALUE_SW_TYPE_DESC,
    .hash_buf = {(uint8_t[]){EXPECTED_SHA384_MEASUREMENT_VAL_TEST_0},
                 SHA384_SIZE},
    },
    {
    .slot_index = TEST_1001_SLOT_INDEX,
    .measurement_algo = PSA_ALG_SHA_256,
    .signer_id = TEST_VALUE_SIGNER_ID,
    .version = TEST_VALUE_SW_VERSION_1,
    .sw_type = TEST_VALUE_SW_TYPE_DESC,
    .hash_buf = {(uint8_t[]){EXPECTED_SHA384_MEASUREMENT_VAL_TEST_1},
                 SHA384_SIZE},
    },
    {
    .slot_index = TEST_1002_SLOT_INDEX,
    .measurement_algo = PSA_ALG_SHA_384,
    .signer_id = TEST_VALUE_SIGNER_ID,
    .version = TEST_VALUE_SW_VERSION,
    .sw_type = TEST_VALUE_SW_TYPE_DESC,
    .hash_buf = {(uint8_t[]){EXPECTED_SHA384_MEASUREMENT_VAL_TEST_2},
                 SHA384_SIZE},
    },
    {
    .slot_index = TEST_1002_SLOT_INDEX,
    .measurement_algo = PSA_ALG_SHA_384,
    .signer_id = TEST_VALUE_SIGNER_ID,
    .version = TEST_VALUE_SW_VERSION_1,
    .sw_type = TEST_VALUE_SW_TYPE_DESC,
    .hash_buf = {(uint8_t[]){EXPECTED_SHA384_MEASUREMENT_VAL_TEST_3},
                 SHA384_SIZE},
    },
};
#else
#error "Unknown hash algorithm"
#endif

/*
 * Public function. See measured_boot_common.h
 */
int load_test_measurement_data(struct test_measurement_data_t *test_data_ptr,
                                struct rse_boot_measurement_t *measurement,
                                uint8_t *slot_index)
{
    *slot_index = test_data_ptr->slot_index;

    memset(measurement, 0, sizeof(*measurement));
    measurement->metadata.measurement_algo = test_data_ptr->measurement_algo;

    memcpy((uint8_t *)measurement->metadata.signer.signer_id,
           (uint8_t *)test_data_ptr->signer_id.ptr,
           test_data_ptr->signer_id.len);
    measurement->metadata.signer.signer_id_size = test_data_ptr->signer_id.len;

    if (test_data_ptr->version.len > sizeof(measurement->metadata.version)) {
        return -1;
    }

    memcpy(&measurement->metadata.version,
           (uint8_t *)test_data_ptr->version.ptr,
           test_data_ptr->version.len);

    memcpy((uint8_t *)measurement->metadata.sw_type,
           (uint8_t *)test_data_ptr->sw_type.ptr,
           test_data_ptr->sw_type.len);
    measurement->metadata.sw_type_size = test_data_ptr->sw_type.len;

    memcpy((uint8_t *)measurement->value.hash_buf,
           (uint8_t *)test_data_ptr->hash_buf.ptr,
           test_data_ptr->hash_buf.len);
    measurement->value.hash_buf_size = test_data_ptr->hash_buf.len;

    return 0;
}

/*
 * Public function. See measured_boot_common.h
 */
void load_default_valid_test_data(struct rse_boot_measurement_t *measurement)
{
    struct test_buf_t tmp;
    struct test_buf_t default_sha_value =
        {(uint8_t[]){SW_SHA256_VAL_TEST_0}, SHA256_SIZE};

    memset(measurement, 0, sizeof(struct rse_boot_measurement_t));

    tmp = TEST_VALUE_SIGNER_ID;
    memcpy((uint8_t *)measurement->metadata.signer.signer_id, (uint8_t *)tmp.ptr,
           tmp.len);
    measurement->metadata.signer.signer_id_size = tmp.len;

    measurement->metadata.measurement_algo = MEASURED_BOOT_HASH_ALG;

    tmp = TEST_VALUE_SW_VERSION;
    memcpy(&measurement->metadata.version, (uint8_t *)tmp.ptr,
           tmp.len);

    tmp = TEST_VALUE_SW_TYPE_DESC;
    memcpy((uint8_t *)measurement->metadata.sw_type, (uint8_t *)tmp.ptr,
           tmp.len);
    measurement->metadata.sw_type_size = tmp.len;

    memcpy((uint8_t *)measurement->value.hash_buf,
           (uint8_t *)default_sha_value.ptr, default_sha_value.len);
    measurement->value.hash_buf_size = default_sha_value.len;
}

/*
 * Public function. See measured_boot_common.h
 */
psa_status_t extend_measurement(uint8_t slot_index,
                                struct rse_boot_measurement_t *measurement,
                                bool lock_measurement)
{
    return tfm_measured_boot_extend_measurement(
                                    slot_index,
                                    measurement,
                                    lock_measurement);
}

/*
 * Public function. See measured_boot_common.h
 */
void initialise_measurement(struct rse_boot_measurement_t *measurement)
{
    (void)memset(measurement, 0, (sizeof(struct rse_boot_measurement_t)));
    measurement->value.hash_buf_size = MEASUREMENT_VALUE_MAX_SIZE;
    measurement->metadata.signer.signer_id_size = SIGNER_ID_MAX_SIZE;
    measurement->metadata.sw_type_size = SW_TYPE_MAX_SIZE;
    measurement->metadata.measurement_algo = MEASURED_BOOT_HASH_ALG;
}

/*
 * Public function. See measured_boot_common.h
 */
psa_status_t read_measurement(uint8_t slot_index,
                              struct rse_boot_measurement_t *measurement,
                              bool *is_locked)
{
    return tfm_measured_boot_read_measurement(slot_index,
                                              measurement,
                                              is_locked);
}
