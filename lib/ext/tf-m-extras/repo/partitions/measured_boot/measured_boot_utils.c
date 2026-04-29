/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "measured_boot_utils.h"
#include "measured_boot_api.h"
#include "tfm_log_unpriv.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static void print_byte_array(const uint8_t *array, size_t len)
{
    size_t i;

    if (array == NULL || len == 0) {
        VERBOSE_UNPRIV_RAW("\n");
    } else {
        for (i = 0; i < len; ++i) {
            if (array[i] < 0x10) {
               VERBOSE_UNPRIV_RAW(" 0%x", array[i]);
            } else {
                VERBOSE_UNPRIV_RAW(" %x", array[i]);
            }
            if ((i & 0xFu) == 0xFu) {
                VERBOSE_UNPRIV_RAW("\n");
                if (i < (len - 1)) {
                    VERBOSE_UNPRIV_RAW("                        :");
                }
            }
        }
    }
}

static inline void add_null_terminator(uint8_t *dest,
                                       const uint8_t *src,
                                       size_t src_len)
{
    memcpy(dest, src, src_len);
    *(dest + src_len) = '\0';
}

void log_extend_measurement(uint8_t index,
                            const struct rse_boot_measurement_metadata_t *metadata,
                            const struct rse_boot_measurement_value_t *measurement,
                            uint8_t lock_measurement)
{
    uint8_t string_buf[((SW_TYPE_MAX_SIZE > sizeof(struct rse_boot_measurement_version)) ?
                         SW_TYPE_MAX_SIZE : sizeof(struct rse_boot_measurement_version)) + 1];

    VERBOSE_UNPRIV_RAW("Measured Boot : store and extend measurement:\n");
    VERBOSE_UNPRIV_RAW(" - slot                 : %u\n", index);
    VERBOSE_UNPRIV_RAW(" - signer_id            :");
    print_byte_array(metadata->signer.signer_id,
                     metadata->signer.signer_id_size);
    for (uint8_t i = 0; i < metadata->countersigner_amount; i++) {
        VERBOSE_UNPRIV_RAW(" - countersigner_id     :");
        print_byte_array(metadata->countersigners[i].signer_id, metadata->countersigners[i].signer_id_size);
    }
    VERBOSE_UNPRIV_RAW(" - version              : %u:%u:%u %u\n", metadata->version.major,
                                                         metadata->version.minor,
                                                         metadata->version.revision,
                                                         metadata->version.build_num);
    VERBOSE_UNPRIV_RAW(" - algorithm            : %x\n", metadata->measurement_algo);
    add_null_terminator(string_buf, metadata->sw_type, metadata->sw_type_size);
    VERBOSE_UNPRIV_RAW(" - sw_type              : %s\n", string_buf);
    VERBOSE_UNPRIV_RAW(" - measurement          :");
    print_byte_array(measurement->hash_buf, measurement->hash_buf_size);
    VERBOSE_UNPRIV_RAW(" - locking              : %s\n", lock_measurement ? "true" : "false");
}
