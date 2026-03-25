/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __IMAGE_VERIFICATION_H__
#define __IMAGE_VERIFICATION_H__

#include <stdint.h>
#include <stddef.h>
#include "rse_boot_measurement.h"

#ifdef __cplusplus
extern "C" {
#endif

enum nv_counter_format_t {
    NV_COUNTER_FORMAT_LITTLE_ENDIAN,
    NV_COUNTER_FORMAT_BIG_ENDIAN,
};

enum image_verification_signing_policy_t {
    IMAGE_MUST_BE_SIGNED = 0xA5A58181,
    IMAGE_MIGHT_BE_SIGNED = 0x18185A5A,
};

enum image_verification_key_type_t {
    IMAGE_VERIFICATION_KEY_TYPE_HASH,
    IMAGE_VERIFICATION_KEY_TYPE_RAW,
    IMAGE_VERIFICATION_KEY_TYPE_DER,
};

enum image_verification_data_format_t {
    IMAGE_VERIFICATION_DATA_FORMAT_RAW,
    IMAGE_VERIFICATION_DATA_FORMAT_COSE,
};

struct nv_counter_verification_info_t {
    uint32_t offset_in_image;
    uint32_t size;
    enum nv_counter_format_t format;
    uint32_t id;
};

struct rse_image_verification_chain_link_t {
    psa_algorithm_t alg;
    enum image_verification_key_type_t type;
    struct nv_counter_verification_info_t nv_counter;
    uint32_t key_offset_in_chain_data;
    uint32_t key_size;
    uint32_t chain_signature_size;
    uint32_t chain_data_size;
    uint8_t chain_signature[];
    uint8_t chain_data[];
};

struct rse_boot_verification_chain_measurement_t {
    uint8_t root_hash[];
    
    uint32_t intermediate_hashes_amount;
    struct {
        uint32_t intermediate_hash_size;
        uint8_t intermediate_hash[];
    } intermediate_hashes[];
};

struct rse_image_verification_chain_t {
    uint32_t chain_size;
    enum image_verification_signing_policy_t signing_policy;
    struct nv_counter_verification_info_t nv_counter;
    psa_key_id_t root_key_id;

    uint32_t first_signature_size;
    uint8_t first_signature[];

    struct rse_image_verification_chain_link_t chain_links[];
};

struct rse_image_verification_data_t {
    uint32_t chains_amount;
    struct rse_image_verification_chain_t chains[];
};

struct rse_image_verification_boot_measurement_t {
    uint32_t measurement_slot;
    struct rse_boot_measurement_t measurement;
};

enum rse_verification_service_err_t {
    RSE_VERIFICATION_SERVICE_ERR_SUCCESS = 0,
    RSE_VERIFICATION_SERVICE_ERR_INVALID_INPUT,
    RSE_VERIFICATION_SERVICE_ERR_VERIFICATION_FAILED,

    _RSE_VERIFICATION_SERVICE_ERR_PAD = UINT32_MAX
}

enum rse_verification_service_err_t
rse_verify_and_load_image(const uint8_t *image,
                          uint32_t image_len,

                          const struct rse_image_verification_data_t *verification_data,
                          uint32_t verification_data_len,

                          struct rse_image_verification_boot_measurement_t *boot_measurement,
                          uint32_t boot_measurement_len,
                          uint32_t *boot_measurement_size,

                          uint8_t  *destination,
                          uint32_t destination_len);

#ifdef __cplusplus
}
#endif

#endif /* __IMAGE_VERIFICATION_H__ */
