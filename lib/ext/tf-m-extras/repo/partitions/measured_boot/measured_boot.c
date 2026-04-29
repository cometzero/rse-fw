/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "measured_boot.h"
#include "measured_boot_utils.h"
#include "measured_boot_api.h"
#include "rse_boot_measurement.h"
#include "psa/crypto.h"
#include "tfm_boot_status.h"
#include "tfm_boot_measurement.h"
#include "service_api.h"
#include "tfm_string.h"
#include "tfm_log_unpriv.h"
#include <stdint.h>
#include <string.h>
#include <stdbool.h>

#define TEMP_BUFFER_SIZE (MEASUREMENT_VALUE_SIZE + MEASUREMENT_VALUE_MAX_SIZE)

#ifdef CONFIG_TFM_BOOT_STORE_MEASUREMENTS
/* Size of 1 complete measurement (value + metadata) in TLV format. */
#ifndef SHARED_BOOT_MEASUREMENT_SIZE
#define SHARED_BOOT_MEASUREMENT_SIZE                                           \
                            ((2 * SHARED_DATA_ENTRY_HEADER_SIZE)               \
                             + sizeof(struct rse_boot_measurement_metadata_t)  \
                             + MEASUREMENT_VALUE_MAX_SIZE)
#endif /* SHARED_BOOT_MEASUREMENT_SIZE */

/*!
 * \struct boot_measurement_data
 *
 * \brief Contains all the measurement and related metadata (from BL1 and BL2).
 *
 * \details This is a redefinition of \ref tfm_boot_data to allocate the
 *          appropriate, service dependent size of \ref boot_data.
 */
struct boot_measurement_data {
    struct shared_data_tlv_header header;
    uint8_t data[MAX_SHARED_BOOT_DATA_LENGTH];
};

/*!
 * \var boot_measurements
 *
 * \brief Store the boot measurements in the service's memory.
 *
 * \details Boot measurements come from the BL1 and BL2 boot stages and stored
 *          on a memory area which is shared between the bootloaders and SPM.
 *          SPM provides the \ref tfm_core_get_boot_data() API to retrieve
 *          the service related data from shared area.
 */
__attribute__ ((aligned(4)))
static struct boot_measurement_data boot_measurements;
#endif /* CONFIG_TFM_BOOT_STORE_MEASUREMENTS */

struct measured_boot_slot_t {
    bool is_locked;
    bool is_populated;
    bool is_common;
    struct rse_boot_measurement_t measurement;
};

static struct measured_boot_slot_t measurement_slot[NUM_OF_MEASUREMENT_SLOTS];

static bool is_signer_id_different(uint8_t index,
                                   const uint8_t *signer_id,
                                   size_t signer_id_size)
{
    const uint8_t *stored_signer_id =
                     &measurement_slot[index].measurement.metadata.signer.signer_id[0];
    uint8_t stored_signer_id_size =
        measurement_slot[index].measurement.metadata.signer.signer_id_size;

    if (signer_id_size != stored_signer_id_size) {
        return true;
    }

    if (memcmp(signer_id, stored_signer_id, stored_signer_id_size) != 0) {
        return true;
    }

    return false;
}

static bool is_sw_type_different(uint8_t index,
                                 const uint8_t *sw_type,
                                 size_t sw_type_size)
{
    const uint8_t *stored_sw_type =
                     &measurement_slot[index].measurement.metadata.sw_type[0];
    uint8_t stored_sw_type_size =
                    measurement_slot[index].measurement.metadata.sw_type_size;

    if (sw_type_size != stored_sw_type_size) {
        return true;
    }

    if (memcmp(sw_type, stored_sw_type, stored_sw_type_size) != 0) {
        return true;
    }

    return false;
}


/* TODO: Access control strategy to be updated */
static bool is_slot_access_prohibited(uint8_t slot_index,
                                      const uint8_t *signer_id,
                                      size_t signer_id_size,
                                      uint32_t measurement_algo,
                                      const uint8_t *sw_type,
                                      size_t sw_type_size)
{
    if (measurement_algo != measurement_slot[slot_index].measurement.metadata.measurement_algo) {
        /* The client hash algorithm is different from the current slot hash algorithm */
        return true;
    }

    if (is_signer_id_different(slot_index, signer_id, signer_id_size) ||
        is_sw_type_different(slot_index, sw_type, sw_type_size)) {
        /* The signer-id or sw-type is different from the current value of the slot */
        return true;
    }

    /* The client signer-id, sw-type and hash algo is same as the current value
     * in the slot; hence it must be allowed full access
     */
    return false;
}

/* TODO: Implement updates for access control strategy here. */
static bool is_read_access_prohibited(uint8_t slot_index)
{
    return false;
}

static inline bool is_measurement_slot_populated(const uint8_t index)
{
    /* Extension is required if any previous measurement value already exists
     * in this slot
     */
    return (measurement_slot[index].is_populated);
}

psa_status_t measured_boot_read_measurement(uint8_t index,
                                            struct rse_boot_measurement_t *measurement,
                                            uint8_t *is_locked)
{
    if (is_read_access_prohibited(index)) {
        return PSA_ERROR_NOT_PERMITTED;
    }

    if (!is_measurement_slot_populated(index)) {
        return PSA_ERROR_DOES_NOT_EXIST;
    }

    memcpy(measurement, &measurement_slot[index].measurement, sizeof(struct rse_boot_measurement_t));
    *is_locked = measurement_slot[index].is_locked;

    return PSA_SUCCESS;
}

static void update_metadata(const uint8_t index,
                            const struct rse_boot_measurement_metadata_t *metadata)
{
    struct rse_boot_measurement_metadata_t *dest_metadata =
        &measurement_slot[index].measurement.metadata;

    memcpy(dest_metadata, metadata, sizeof(struct rse_boot_measurement_metadata_t));
}

static void extend_metadata(const uint8_t index,
                            const struct rse_boot_measurement_version *version)
{
    struct rse_boot_measurement_metadata_t *dest_metadata =
        &measurement_slot[index].measurement.metadata;

    /* Do not update Signer ID as it should be the same */
    /* Do not update Measurement algo as it should be the same */
    /* Do not update SW-type as it should be the same */
    /* Update version info to the latest value */
    memcpy(&dest_metadata->version, version, sizeof(struct rse_boot_measurement_version));
}

static void store_measurement_value(const uint8_t index,
                                    const uint8_t *src_value,
                                    const size_t measurement_size)
{
    memcpy(&measurement_slot[index].measurement.value.hash_buf[0], src_value,
           measurement_size);
    measurement_slot[index].measurement.value.hash_buf_size = measurement_size;
}

static inline void lock_measurement_slot(const uint8_t index)
{
    measurement_slot[index].is_locked = true;
}

static inline void get_stored_measurement_value(const uint8_t index,
                                                uint8_t *output_buffer,
                                                const size_t measurement_size)
{
    memcpy(output_buffer,
           &measurement_slot[index].measurement.value.hash_buf[0],
           MEASUREMENT_VALUE_SIZE);
}

static psa_status_t extend_measurement_value(const uint8_t index,
                                             const struct rse_boot_measurement_value_t *measurement,
                                             uint8_t *hash_result,
                                             size_t *hash_len)
{
    uint8_t temp_buffer[TEMP_BUFFER_SIZE];
    size_t total_size;

    /* Read previous measurement */
    get_stored_measurement_value(index, temp_buffer, MEASUREMENT_VALUE_SIZE);

    /* concatenate new measurement */
    memcpy(&temp_buffer[MEASUREMENT_VALUE_SIZE], &measurement->hash_buf, measurement->hash_buf_size);
    total_size = measurement->hash_buf_size + MEASUREMENT_VALUE_SIZE;

    /* Perform hash calculation */
    return psa_hash_compute(TFM_MEASURED_BOOT_HASH_ALG, temp_buffer,
                              total_size, hash_result, MEASUREMENT_VALUE_SIZE,
                              hash_len);
}

static inline bool is_measurement_slot_locked(const uint8_t index)
{
    return measurement_slot[index].is_locked;
}

static inline void mark_slot_as_occupied(const uint8_t index)
{
    measurement_slot[index].is_populated = true;
}

/* This API is used to extend and store measurement and the corresponding
 * metadata / boot-record (if provided).
 */
psa_status_t measured_boot_extend_measurement(uint8_t index,
                                              const struct rse_boot_measurement_metadata_t *metadata,
                                              const struct rse_boot_measurement_value_t *measurement,
                                              uint8_t lock_measurement)
{
    psa_status_t status = PSA_SUCCESS;
    uint8_t hash_result[MEASUREMENT_VALUE_SIZE] = {0};
    size_t hash_len;

    INFO_UNPRIV("MeasuredBoot: Extending measurement for sw_type: %s\r\n", metadata->sw_type);
    log_extend_measurement(index, metadata, measurement, lock_measurement);

    if (is_measurement_slot_locked(index)) {
        /* Cannot write to measurement slot once locked */
        status = PSA_ERROR_BAD_STATE;
        goto error;
    }

    /* Check how metadata needs updating for the requested slot */
    if (is_measurement_slot_populated(index)) {
        if (is_slot_access_prohibited(index,
                                      metadata->signer.signer_id,
                                      metadata->signer.signer_id_size,
                                      metadata->measurement_algo,
                                      metadata->sw_type,
                                      metadata->sw_type_size)) {
            status = PSA_ERROR_NOT_PERMITTED;
            goto error;
        }

        /* Extend metadata */
        extend_metadata(index, &metadata->version);
    } else {
        /* Store the corresponding metadata */
        update_metadata(index, metadata);
        /* Indicate that the slot is not empty anymore */
        mark_slot_as_occupied(index);
    }

    /* Extend current measurement with new measured value */
    status = extend_measurement_value(index,
                                      measurement,
                                      hash_result, &hash_len);
    if (status != PSA_SUCCESS) {
        goto error;
    }

    /* Store calculated extended value */
    store_measurement_value(index, hash_result, hash_len);

    if (lock_measurement) {
        /* lock measurement slot if requested */
        lock_measurement_slot(index);
    }

error:
    if (status != PSA_SUCCESS) {
        ERROR_UNPRIV("MeasuredBoot: Extension failed with status: %d\r\n", status);
    }

    return status;
}

void initialise_all_measurements(void)
{
    uint32_t i;

    for (i = 0; i < NUM_OF_MEASUREMENT_SLOTS; i++) {
        measurement_slot[i].is_locked = false;
        measurement_slot[i].is_populated = false;
        /* By default, mark all slots as "not common" to avoid accidental extend
         * and write by a different signer id
         */
        measurement_slot[i].is_common = false;

        /* Clear all metadata for corresponding measurement slot */
        (void)memset(&measurement_slot[i].measurement.metadata, 0,
                     sizeof(struct rse_boot_measurement_metadata_t));
        /* Initialise measurement values to default pattern */
        (void)memset(&measurement_slot[i].measurement.value.hash_buf[0],
                     MEASUREMENT_VALUE_INIT_PATTERN,
                     sizeof(measurement_slot[i].measurement.value.hash_buf));
    }
}

#ifdef CONFIG_TFM_BOOT_STORE_MEASUREMENTS
/**
 * \brief Format an unsigned integer value into the pointed-to string.
 *
 * \param[out] str  Pointer to string
 * \param[in]  end  Pointer to end of string
 * \param[in]  val  Unsigned integer value
 *
 * \return Number of characters written (or would be written).
 */
static size_t format_uint(uint8_t **str, const uint8_t *const end, uint32_t val)
{
    uint8_t digits[10];
    size_t num = 0;

    do {
        digits[num++] = '0' + val % 10;
        val /= 10;
    } while (val > 0);

    for (size_t i = 0; i < num; i++) {
        if (*str < end) {
            *(*str)++ = digits[num - i - 1];
        }
    }

    return num;
}

/**
 * \brief Format the version into a string "major.minor.revision+build".
 *
 * \param[out] str       Version string
 * \param[in]  size      Size of version string
 * \param[in]  major     Major version
 * \param[in]  minor     Minor version
 * \param[in]  revision  Revison version
 * \param[in]  build     Build number
 *
 * \return Number of characters written (or would be written, if size is too
 *         small), excluding the NULL terminator.
 */
static size_t format_version_string(uint8_t *str, size_t size,
                                    uint8_t major, uint8_t minor,
                                    uint16_t revision, uint32_t build)
{
    uint8_t *const start = str;
    const uint8_t *const end = str + size;
    size_t num = 0;

    num += format_uint(&str, end, major);

    if (str < end) {
        *str++ = '.';
    }
    num++;

    num += format_uint(&str, end, minor);

    if (str < end) {
        *str++ = '.';
    }
    num++;

    num += format_uint(&str, end, revision);

    if (str < end) {
        *str++ = '+';
    }
    num++;

    num += format_uint(&str, end, build);

    if (str < end) {
        *str = '\0';
    } else if (size > 0) {
        start[size - 1] = '\0';
    }

    return num;
}

psa_status_t collect_shared_measurements(void)
{
    struct shared_data_tlv_entry tlv_entry;
    const struct rse_boot_measurement_metadata_t *metadata_ptr;
    struct rse_boot_measurement_value_t measurement;
    const uint8_t *tlv_end;
    uint8_t *tlv_curr;
    uint8_t claim;
    psa_status_t status = PSA_ERROR_GENERIC_ERROR;
    uint8_t version[sizeof(struct rse_boot_measurement_version)];
    size_t version_size;

    /* Collect the measurements from the shared data area and store them. */
    status = tfm_core_get_boot_data(TLV_MAJOR_MBS,
                                    (struct tfm_boot_data *)&boot_measurements,
                                    sizeof(boot_measurements));
    if (status != PSA_SUCCESS) {
        return PSA_ERROR_GENERIC_ERROR;
    }

    if (boot_measurements.header.tlv_magic != SHARED_DATA_TLV_INFO_MAGIC) {
        /* Boot measurement information is malformed. */
        return PSA_ERROR_GENERIC_ERROR;
    }

    /* Get the boundaries of TLV section where to lookup. */
    tlv_curr = boot_measurements.data;
    tlv_end = (uint8_t *)&boot_measurements
              + boot_measurements.header.tlv_tot_len;

    while (tlv_curr < tlv_end) {
        /* Copy TLV entry header - the measurement metadata must come first. */
        (void)memcpy(&tlv_entry, tlv_curr, SHARED_DATA_ENTRY_HEADER_SIZE);
        if ((GET_MBS_CLAIM(tlv_entry.tlv_type) != SW_MEASURE_METADATA) ||
            (tlv_entry.tlv_len != sizeof(struct rse_boot_measurement_metadata_t))) {
            /* Boot measurement information is malformed. */
            status = PSA_ERROR_GENERIC_ERROR;
            break;
        }

        metadata_ptr = (struct rse_boot_measurement_metadata_t *)
                       (tlv_curr + SHARED_DATA_ENTRY_HEADER_SIZE);

        /* Copy next TLV entry header - it must belong to the measurement. */
        tlv_curr += (SHARED_DATA_ENTRY_HEADER_SIZE + tlv_entry.tlv_len);
        (void)memcpy(&tlv_entry, tlv_curr, SHARED_DATA_ENTRY_HEADER_SIZE);
        claim = GET_MBS_CLAIM(tlv_entry.tlv_type);

        if ((claim != SW_MEASURE_VALUE) &&
            (claim != SW_MEASURE_VALUE_NON_EXTENDABLE)) {
            /* Boot measurement information is malformed. */
            status = PSA_ERROR_GENERIC_ERROR;
            break;
        } else {
            /* Validate size limits of metadata items (if applicable) and
             * the size limits of measurement value before storing it.
             */
            if (
#if SIGNER_ID_MIN_SIZE > 0
                (metadata_ptr->signer.signer_id_size < SIGNER_ID_MIN_SIZE) ||
#endif /* SIGNER_ID_MIN_SIZE > 0 */
                (metadata_ptr->signer.signer_id_size > SIGNER_ID_MAX_SIZE) ||
#if MEASUREMENT_VALUE_MIN_SIZE > 0
                (tlv_entry.tlv_len < MEASUREMENT_VALUE_MIN_SIZE) ||
#endif /* MEASUREMENT_VALUE_MIN_SIZE > 0 */
                (tlv_entry.tlv_len > MEASUREMENT_VALUE_MAX_SIZE)) {
                status = PSA_ERROR_GENERIC_ERROR;
                break;
            }

            version_size = format_version_string(version, sizeof(version),
                                                 metadata_ptr->version.major,
                                                 metadata_ptr->version.minor,
                                                 metadata_ptr->version.revision,
                                                 metadata_ptr->version.build_num);
            if (version_size >= sizeof(version)) {
                status = PSA_ERROR_GENERIC_ERROR;
                break;
            }

            memcpy(&measurement.hash_buf, tlv_curr + SHARED_DATA_ENTRY_HEADER_SIZE, tlv_entry.tlv_len);
            measurement.hash_buf_size = tlv_entry.tlv_len;
            /* Store the measurement and associated metadata. */
            status = measured_boot_extend_measurement(
                    (uint8_t)GET_MBS_SLOT(tlv_entry.tlv_type),
                    metadata_ptr,
                    &measurement,
                    (claim == SW_MEASURE_VALUE_NON_EXTENDABLE) ? true : false);
            if (status != PSA_SUCCESS) {
                /* Failed to store measurement. */
                break;
            }
        }
        /* Move to the next TLV entry. */
        tlv_curr += (SHARED_DATA_ENTRY_HEADER_SIZE + tlv_entry.tlv_len);
    }

    return status;
}
#endif /* CONFIG_TFM_BOOT_STORE_MEASUREMENTS */
