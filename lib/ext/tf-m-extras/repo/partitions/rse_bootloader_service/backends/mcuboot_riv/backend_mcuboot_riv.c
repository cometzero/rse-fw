/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stdint.h>
#include <assert.h>
#include <string.h>

#include "tfm_log_unpriv.h"
#include "tfm_utils.h"
#include "rse_bootloader_service_backend.h"
#include "rse_image_verification_api.h"
#include "mcuboot_tlv_parser.h"
#include "flash_layout.h"
#include "Driver_Flash.h"
#include "psa/crypto_values.h"
#include "rse_rotpk_mapping.h"
#include "tfm_builtin_key_ids.h"
#include "platform_nv_counters_ids.h"
#include "tfm_boot_measurement.h"
#include "mcuboot_riv_backend_hal.h"
#include "rse_image_verification_helpers.h"
#include "mcuboot_encrypted_images.h"
#include "mcuboot_image_binding.h"

#ifdef FLASH_DEV_NAME
extern ARM_DRIVER_FLASH FLASH_DEV_NAME;
#endif /* FLASH_DEV_NAME */

#ifndef RBS_MCUBOOT_RIV_BACKEND_ALGORITHM
#define RBS_MCUBOOT_RIV_BACKEND_ALGORITHM PSA_ALG_ECDSA(PSA_ALG_SHA_256)
#endif /* RBS_MCUBOOT_RIV_BACKEND_ALGORITHM */

#ifndef RBS_MCUBOOT_RIV_BACKEND_SIGNATURE_SIZE
#define RBS_MCUBOOT_RIV_BACKEND_SIGNATURE_SIZE (64)
#endif /* RBS_MCUBOOT_RIV_BACKEND_SIGNATURE_SIZE */

#ifndef RBS_MCUBOOT_RIV_BACKEND_PUBLIC_KEY_DER_SIZE
#define RBS_MCUBOOT_RIV_BACKEND_PUBLIC_KEY_DER_SIZE (91)
#endif /* RBS_MCUBOOT_RIV_BACKEND_PUBLIC_KEY_DER_SIZE */

#ifndef RBS_MCUBOOT_RIV_BACKEND_SIGNING_POLICY
#define RBS_MCUBOOT_RIV_BACKEND_SIGNING_POLICY (IMAGE_MUST_BE_SIGNED)
#endif /* RBS_MCUBOOT_RIV_BACKEND_SIGNING_POLICY */

#ifndef RBS_MCUBOOT_RIV_BACKEND_NV_COUNTER_REQUIRED
#define RBS_MCUBOOT_RIV_BACKEND_NV_COUNTER_REQUIRED (1)
#endif /* RBS_MCUBOOT_RIV_BACKEND_NV_COUNTER_REQUIRED */

#ifndef RBS_MCUBOOT_RIV_BACKEND_NV_COUNTER_FORMAT
#define RBS_MCUBOOT_RIV_BACKEND_NV_COUNTER_FORMAT NV_COUNTER_FORMAT_LITTLE_ENDIAN
#endif /* RBS_MCUBOOT_RIV_BACKEND_NV_COUNTER_FORMAT */

#ifndef RBS_MCUBOOT_RIV_BACKEND_NUMBER_VERIFICATION_CHAINS
#define RBS_MCUBOOT_RIV_BACKEND_NUMBER_VERIFICATION_CHAINS (2)
#endif /* RBS_MCUBOOT_RIV_BACKEND_NUMBER_VERIFICATION_CHAINS*/

/*
 * Calculate the hash by chunks because the whole image might not fit into the
 * PSA IOV buffers
 */
#define HASH_CHUNK_SIZE_BYTES 0x1000

#define VERIFICATION_CHAIN_SIZE                           \
    (sizeof(struct rse_image_verification_chain_t) +      \
     sizeof(struct rse_image_verification_chain_link_t) + \
     RBS_MCUBOOT_RIV_BACKEND_PUBLIC_KEY_DER_SIZE)

static __ALIGNED(4) uint8_t
    image_verification_data_buf[sizeof(struct rse_image_verification_data_t) +
                                (RBS_MCUBOOT_RIV_BACKEND_NUMBER_VERIFICATION_CHAINS *
                                 VERIFICATION_CHAIN_SIZE)];

/* Require a RIV measurment for each chain */
static struct rse_image_verification_boot_measurement_t
    image_verification_boot_measurement[RBS_MCUBOOT_RIV_BACKEND_NUMBER_VERIFICATION_CHAINS];

static inline bool size_t_safe_add(size_t a, size_t b, size_t *sum)
{
    if (a > SIZE_MAX - b) {
        return false;
    }

    *sum = a + b;

    return true;
}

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

static size_t format_version_string(uint8_t *str, size_t size, uint8_t major, uint8_t minor,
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

static size_t
find_root_key_idx_by_id(const struct mcuboot_riv_backend_hal_image_config_t *image_config,
                        psa_key_id_t key_id)
{
    for (size_t i = 0; i < image_config->num_keys; i++) {
        if (image_config->key_configs[i].key == key_id) {
            return i;
        }
    }

    return -1;
}

static size_t
get_num_must_sign_keys(const struct mcuboot_riv_backend_hal_image_config_t *image_config)
{
    size_t num_must_sign = 0;

    for (size_t i = 0; i < image_config->num_keys; i++) {
        if (image_config->key_configs[i].signing_policy == IMAGE_MUST_BE_SIGNED) {
            num_must_sign++;
        }
    }

    return num_must_sign;
}

static enum rse_bootloader_backend_error_t
initialise_rbs_boot_measurements(struct rse_boot_measurement_t *boot_measurement,
                                 size_t boot_measurement_len, size_t measurement_index,
                                 const struct mcuboot_riv_backend_hal_image_config_t *image_config,
                                 size_t key_index, const uint8_t *version, size_t version_size)
{
    struct rse_boot_measurement_t *measurement;
    const struct mcuboot_riv_backend_hal_key_config_t *key_config;
    size_t sw_type_size;

    if (measurement_index >= (boot_measurement_len / sizeof(struct rse_boot_measurement_t))) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INSUFFICIENT_SPACE;
    }

    measurement = &boot_measurement[measurement_index];
    key_config = &image_config->key_configs[key_index];

    if (version_size >= sizeof(measurement->metadata.version)) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INSUFFICIENT_SPACE;
    }
    memcpy(measurement->metadata.version, version, version_size);
    measurement->metadata.version_size = version_size;

    sw_type_size = strnlen((const char *)key_config->sw_type, sizeof(key_config->sw_type));
    memcpy(measurement->metadata.sw_type, key_config->sw_type, sw_type_size);
    measurement->metadata.sw_type_size = sw_type_size;

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

static enum rse_bootloader_backend_error_t iniatialise_all_boot_measurements(
    struct rse_image_verification_boot_measurement_t *riv_boot_measurement,
    size_t riv_boot_measurement_size, struct rse_boot_measurement_t *boot_measurement,
    size_t boot_measurement_len, size_t measurement_index,
    const struct mcuboot_riv_backend_hal_image_config_t *image_config, size_t key_index,
    const uint8_t *version, size_t version_size)
{
    enum rse_bootloader_backend_error_t backend_err;
    struct rse_boot_measurement_t *measurement;
    struct rse_image_verification_boot_measurement_t *riv_measurement;

    if (measurement_index >=
        (riv_boot_measurement_size / sizeof(struct rse_image_verification_boot_measurement_t))) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INSUFFICIENT_SPACE;
    }

    backend_err = initialise_rbs_boot_measurements(boot_measurement, boot_measurement_len,
                                                   measurement_index, image_config, key_index,
                                                   version, version_size);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        return backend_err;
    }

    riv_measurement = &riv_boot_measurement[measurement_index];
    measurement = &boot_measurement[measurement_index];

    riv_measurement->measurement_slot = image_config->key_configs[key_index].boot_measurement_slot;
    memcpy(&riv_measurement->measurement, measurement, sizeof(*boot_measurement));
    riv_measurement->record_measurement = true;

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

static enum rse_bootloader_backend_error_t
setup_verification_chains(uint8_t *image, struct rse_image_verification_data_t *verification_data,
                          size_t num_verification_data_chains,
                          const struct mcuboot_riv_backend_hal_image_config_t *image_config,
                          psa_algorithm_t image_sig_verify_alg, size_t image_sig_size,
                          enum nv_counter_format_t nv_counter_format,
                          struct rse_image_verification_boot_measurement_t *riv_boot_measurement,
                          size_t riv_boot_measurement_size,
                          struct rse_boot_measurement_t *boot_measurement,
                          size_t boot_measurement_len, const uint8_t *version, size_t version_size)
{
    int ret;
    enum rse_bootloader_backend_error_t backend_err;
    struct rse_image_verification_chain_link_t *link;
    struct rse_image_verification_chain_t *chain;
    struct image_tlv_iter tlv_iter;
    bool found_cntr = false, found_pubkey = false, found_key_id = false;
    bool found_all_required_chains = false;
    size_t num_must_sign_chains = 0;

    if (num_verification_data_chains < 1) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INSUFFICIENT_SPACE;
    }

    /* Require at least one chain for each key */
    if (num_verification_data_chains < image_config->num_keys) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INSUFFICIENT_SPACE;
    }

    verification_data->chains_amount = 0;
    chain = verification_data->chains;
    link = chain->chain_links;
    /* Each chain may not have an NV counter and the link never
     * will, initialise these to sane values
     */
    chain->nv_counter.size = 0;
    link->nv_counter.size = 0;

    /* Parse the image TLVs to obtain the NV counter data
     * signature and public key
     */
    ret = mcuboot_riv_backend_tlv_iter_begin(&tlv_iter, (const struct image_header *)image,
                                             IMAGE_TLV_ANY, false);
    if (ret != 0) {
        VERBOSE_UNPRIV("[RBS] TLV iteration failed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    /* Traverse through TLVs and populate the chain/link data when possible */
    while (1) {
        uint32_t offset;
        uint16_t length;
        uint16_t type;

        if (found_all_required_chains) {
            break;
        }

        ret = mcuboot_riv_backend_tlv_iter_next(&tlv_iter, &offset, &length, &type);
        if (ret < 0) {
            VERBOSE_UNPRIV("[RBS] TLV get next TLV failed\n");
            return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
        } else if (ret > 0) {
            break; /* No further TLVs to process */
        }

        switch (type) {
        case IMAGE_TLV_SEC_CNT:
            if (found_cntr) {
                VERBOSE_UNPRIV("[RBS] Invalid additional security counter\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
            }

            chain->nv_counter.offset_in_image = offset;
            chain->nv_counter.size = length;
            chain->nv_counter.format = nv_counter_format;
            chain->nv_counter.id = image_config->nv_counter;
            found_cntr = true;
            break;
        case IMAGE_TLV_KEYID: {
            size_t root_key_idx;

            if (found_key_id) {
                VERBOSE_UNPRIV("[RBS] Invalid additional Key ID\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
            }

            if (length != sizeof(chain->root_key_id)) {
                VERBOSE_UNPRIV("[RBS] Invalid Key ID TLV\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
            }

            memcpy(&chain->root_key_id, (const uint8_t *)((uint32_t)image + offset), length);
            /* Find key in array to determine signing policy */
            root_key_idx = find_root_key_idx_by_id(image_config, chain->root_key_id);
            if (root_key_idx == -1) {
                VERBOSE_UNPRIV("[RBS] Found Key ID TLV but key unknown\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
            }

            chain->signing_policy = image_config->key_configs[root_key_idx].signing_policy;

            backend_err = iniatialise_all_boot_measurements(
                riv_boot_measurement, riv_boot_measurement_size, boot_measurement,
                boot_measurement_len, verification_data->chains_amount, image_config, root_key_idx,
                version, version_size);
            if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
                VERBOSE_UNPRIV("[RBS] Failed to initialise boot measuements: %x\n", backend_err);
                return backend_err;
            }

            found_key_id = true;
            break;
        }
        case IMAGE_TLV_PUBKEY:
            if (found_pubkey) {
                VERBOSE_UNPRIV("[RBS] Invalid additional public key\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
            }

            /* Link for verifying hash locked public key only, no data */
            if (length != RBS_MCUBOOT_RIV_BACKEND_PUBLIC_KEY_DER_SIZE) {
                VERBOSE_UNPRIV("[RBS] Public key is invalid\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
            }

            link->type = IMAGE_VERIFICATION_KEY_TYPE_DER;
            link->alg = image_sig_verify_alg;
            link->key_family = PSA_ECC_FAMILY_SECP_R1;
            link->key_offset_in_chain_buffer = 0;
            link->chain_signature_size = 0;
            link->key_size = length;
            link->chain_data_size = link->key_size;
            memcpy(link->chain_signature_and_data + link->chain_signature_size,
                   (const uint8_t *)((uint32_t)image + offset), link->key_size);
            found_pubkey = true;
            break;
        case IMAGE_TLV_ECDSA_SIG:
            if (image_sig_size > sizeof(chain->first_signature)) {
                VERBOSE_UNPRIV("[RBS] Insufficient space for signature in chain\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_SIG_SIZE_INAVLID;
            }

            /* By the time we get to this TLV, we should have found the public key,
             * and optionally the PSA key ID and NV counter
             */
            if (!found_pubkey) {
                VERBOSE_UNPRIV("[RBS] Found signature without public key\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
            }

            if (!parse_signature_from_rfc5480_encoding(
                    (const uint8_t *)((uint32_t)image + offset), length,
                    chain->first_signature, image_sig_size)) {
                VERBOSE_UNPRIV("[RBS] Signature TLV is invalid\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
            }

            chain->first_signature_size = image_sig_size;

            /* If we do not find the key ID in the image, use the key argument instead */
            if (!found_key_id) {
                if (verification_data->chains_amount >= image_config->num_keys) {
                    VERBOSE_UNPRIV("[RBS] Unable to determine key ID for chain\n");
                    return RSE_BOOTLOADER_BACKEND_ERROR_INVALID_KEY;
                }

                chain->root_key_id = image_config->key_configs[verification_data->chains_amount]
                                         .key;
                chain->signing_policy = image_config->key_configs[verification_data->chains_amount]
                                            .signing_policy;

                backend_err = iniatialise_all_boot_measurements(
                    riv_boot_measurement, riv_boot_measurement_size, boot_measurement,
                    boot_measurement_len, verification_data->chains_amount, image_config,
                    verification_data->chains_amount, version, version_size);
                if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
                    VERBOSE_UNPRIV("[RBS] Failed to initialise boot measuements: %x\n",
                                   backend_err);
                    return backend_err;
                }
            }

            if (chain->signing_policy == IMAGE_MUST_BE_SIGNED) {
                num_must_sign_chains++;
            }

            chain->chain_size = sizeof(*chain) + sizeof(*link) + link->chain_signature_size +
                                link->chain_data_size;

            /* Reset variables and increment to populate next chain. We only support
             * one NV counter currently so do not reset found_cntr
             */
            verification_data->chains_amount++;
            if (verification_data->chains_amount >= image_config->num_keys) {
                /* We have found the required number of chains, break out of the
                 * loop and ignore any further TLVs
                 */
                found_all_required_chains = true;
                break;
            }

            found_key_id = found_pubkey = false;

            chain = (struct rse_image_verification_chain_t *)((uint32_t)chain + chain->chain_size);
            link = chain->chain_links;

            /* Each chain may not have an NV counter and the link never
             * will, initialise these to sane values
             */
            chain->nv_counter.size = 0;
            link->nv_counter.size = 0;
            break;
        default:
            VERBOSE_UNPRIV("[RBS] Unrecognised tag: %x\n", type);
        }
    }

    /* Require a chain for each key that has policy MUST_SIGN */
    if (num_must_sign_chains != get_num_must_sign_keys(image_config)) {
        VERBOSE_UNPRIV_RAW("[RBS] Chain not created for all MUST_SIGN keys\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

#if RBS_MCUBOOT_RIV_BACKEND_NV_COUNTER_REQUIRED == 1
    if (!found_cntr) {
        VERBOSE_UNPRIV("[RBS] Image NV counter missing/invalid\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }
#endif

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

static enum rse_bootloader_backend_error_t
extract_final_boot_measurement(struct rse_image_verification_boot_measurement_t *riv_measurement,
                               size_t riv_measurement_size,
                               struct rse_boot_measurement_t *boot_measurement,
                               size_t boot_measurement_len, uint32_t *boot_measurement_size)
{
    const size_t
        number_riv_measurement_elements = riv_measurement_size /
                                          sizeof(struct rse_image_verification_boot_measurement_t);
    /* Should be enough elements in boot_measurement for measurements
     * returned from the RIV
     */
    if ((boot_measurement_len / sizeof(struct rse_boot_measurement_t)) <
        number_riv_measurement_elements) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INSUFFICIENT_SPACE;
    }

    for (size_t i = 0; i < number_riv_measurement_elements; i++) {
        memcpy(&boot_measurement[i], &riv_measurement[i].measurement, sizeof(*boot_measurement));
    }

    *boot_measurement_size = number_riv_measurement_elements *
                             sizeof(struct rse_boot_measurement_t);

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

static enum rse_bootloader_backend_error_t
read_image_size(uint32_t flash_offset, size_t flash_size, const struct image_header *header,
                size_t *size)
{
    int32_t flash_bytes_read;
    struct image_tlv_info tlv_info;
    size_t tlv_offset;
    size_t image_size;
    size_t protected_tlv_size;

    if (!size_t_safe_add(header->ih_hdr_size, header->ih_img_size, &tlv_offset)) {
        VERBOSE_UNPRIV("[RBS] Image TLV offset overflowed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    if ((tlv_offset > flash_size) || ((flash_size - tlv_offset) < sizeof(tlv_info))) {
        VERBOSE_UNPRIV("[RBS] Image TLV offset is out of bounds\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    flash_bytes_read =
        FLASH_DEV_NAME.ReadData(flash_offset + tlv_offset, &tlv_info, sizeof(tlv_info));
    if (flash_bytes_read != sizeof(tlv_info)) {
        VERBOSE_UNPRIV("[RBS] Reading TLV info from flash failed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_FLASH_LOAD_FAILED;
    }

    protected_tlv_size = header->ih_protect_tlv_size;
    if (tlv_info.it_magic == IMAGE_TLV_PROT_INFO_MAGIC) {
        if (tlv_info.it_tlv_tot < sizeof(tlv_info)) {
            VERBOSE_UNPRIV("[RBS] Protected TLV size invalid\n");
            return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
        }

        if (protected_tlv_size != tlv_info.it_tlv_tot) {
            VERBOSE_UNPRIV("[RBS] Protected TLV size invalid\n");
            return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
        }

        if ((protected_tlv_size > (flash_size - tlv_offset)) ||
            ((flash_size - tlv_offset - protected_tlv_size) < sizeof(tlv_info))) {
            VERBOSE_UNPRIV("[RBS] Protected TLV area is out of bounds\n");
            return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
        }

        flash_bytes_read = FLASH_DEV_NAME.ReadData(flash_offset + tlv_offset + tlv_info.it_tlv_tot,
                                                   &tlv_info, sizeof(tlv_info));
        if (flash_bytes_read != sizeof(tlv_info)) {
            VERBOSE_UNPRIV("[RBS] Reading TLV info from flash failed\n");
            return RSE_BOOTLOADER_BACKEND_ERROR_FLASH_LOAD_FAILED;
        }
    } else if (protected_tlv_size != 0) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    if ((tlv_info.it_magic != IMAGE_TLV_INFO_MAGIC) ||
        (tlv_info.it_tlv_tot < sizeof(tlv_info))) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    if (!size_t_safe_add(tlv_offset, protected_tlv_size, &image_size) ||
        !size_t_safe_add(image_size, tlv_info.it_tlv_tot, &image_size) ||
        (image_size > flash_size)) {
        VERBOSE_UNPRIV("[RBS] Image size is out of bounds\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    *size = image_size;
    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

static enum rse_bootloader_backend_error_t
validate_image_header_and_get_image_size(uint32_t flash_offset, size_t flash_size,
                                         const struct image_header *header, size_t *image_size)
{
    if ((header->ih_magic != IMAGE_MAGIC) && (header->ih_magic != IMAGE_MAGIC_V1)) {
        VERBOSE_UNPRIV("[RBS] Image header magic invalid\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    if ((header->ih_hdr_size < sizeof(*header)) || (header->ih_hdr_size > flash_size)) {
        VERBOSE_UNPRIV("[RBS] Image header size invalid\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    return read_image_size(flash_offset, flash_size, header, image_size);
}

static enum rse_bootloader_backend_error_t
verify_load_address(const struct mcuboot_riv_backend_hal_image_config_t *image_config,
                    uint32_t image_load_addr, size_t image_load_size)
{
    uint32_t image_end_addr;

    if (image_load_addr < image_config->exec_ram_start) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    if (image_load_addr > UINT32_MAX - image_load_size) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    image_end_addr = image_load_addr + image_load_size;

    if (image_end_addr > (image_config->exec_ram_start + image_config->exec_ram_size)) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

#ifdef RBS_MCUBOOT_RIV_BACKEND_SUPPORT_IMAGE_BINDING
static psa_status_t compute_hash(uint8_t *data, uint32_t data_len, uint8_t *hash,
                                 uint32_t hash_size, size_t *hash_length, psa_algorithm_t alg)
{
    psa_hash_operation_t ctx;
    psa_status_t status;
    uint8_t *data_ptr = data;
    uint32_t remaining = data_len;

    ctx = psa_hash_operation_init();
    status = psa_hash_setup(&ctx, alg);
    if (status != PSA_SUCCESS) {
        return status;
    }

    while (remaining > 0) {
        uint32_t chunk_size = remaining > HASH_CHUNK_SIZE_BYTES ? HASH_CHUNK_SIZE_BYTES : remaining;

        status = psa_hash_update(&ctx, data_ptr, chunk_size);
        if (status != PSA_SUCCESS) {
            psa_hash_abort(&ctx);
            return status;
        }

        data_ptr += chunk_size;
        remaining -= chunk_size;
    }

    return psa_hash_finish(&ctx, hash, hash_size, hash_length);
}

static enum rse_bootloader_backend_error_t populate_submit_boot_measurement_for_binding(
    uint8_t *image, uint32_t image_len,
    const struct mcuboot_riv_backend_hal_image_config_t *image_config,
    const struct image_header *header, struct rse_boot_measurement_t *boot_measurement,
    uint32_t boot_measurement_len, uint32_t *boot_measurement_size)
{
    int ret;
    psa_status_t status;
    struct image_tlv_iter iter;
    uint32_t offset;
    uint16_t length;
    psa_key_attributes_t key_attributes = psa_key_attributes_init();
    psa_key_type_t root_key_type;
    uint8_t key_bytes_der[RBS_MCUBOOT_RIV_BACKEND_PUBLIC_KEY_DER_SIZE];
    size_t image_hash_length;

    if (boot_measurement_len < sizeof(struct rse_boot_measurement_t)) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INVALID_ARG;
    }

    /* Initially for key binding, only generate the boot measurement for the first key
     * when we have multiple keys. We assume here as well that the platform only provides
     * a single signing key.
     * TODO: Consider stashing which keys successfully verified the image before the binding
     * and submitting measurements for all of these keys
     */
    ret = mcuboot_riv_backend_tlv_iter_begin(&iter, header, IMAGE_TLV_PUBKEY, false);
    if (ret != 0) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_MEASUREMENT_FAILED;
    }

    ret = mcuboot_riv_backend_tlv_iter_next(&iter, &offset, &length, NULL);
    if (ret != 0) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_MEASUREMENT_FAILED;
    }

    if (length != RBS_MCUBOOT_RIV_BACKEND_PUBLIC_KEY_DER_SIZE) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_MEASUREMENT_FAILED;
    }

    memcpy(key_bytes_der, (const uint8_t *)((uint32_t)image + offset), length);

    status = compute_hash(key_bytes_der, length,
                          boot_measurement->metadata.additional_signers[0].signer_id,
                          sizeof(boot_measurement->metadata.additional_signers[0].signer_id),
                          &boot_measurement->metadata.additional_signers[0].signer_id_size,
                          boot_measurement->metadata.measurement_algo);
    if (status != PSA_SUCCESS) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_MEASUREMENT_FAILED;
    }

    boot_measurement->metadata.additional_signer_amount++;

    status = compute_hash(image, image_len, boot_measurement->value.hash_buf,
                          sizeof(boot_measurement->value.hash_buf), &image_hash_length,
                          boot_measurement->metadata.measurement_algo);
    if (status != PSA_SUCCESS) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_MEASUREMENT_FAILED;
    }

    assert(image_hash_length < UINT8_MAX);
    boot_measurement->value.hash_buf_size = image_hash_length;

    status = psa_get_key_attributes(image_config->key_configs[0].key, &key_attributes);
    if (status != PSA_SUCCESS) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_MEASUREMENT_FAILED;
    }

    root_key_type = psa_get_key_type(&key_attributes);
    /* Currently only support key hashes in OTP */
    assert(PSA_KEY_TYPE_IS_UNSTRUCTURED(root_key_type));

    status = psa_export_key(image_config->key_configs[0].key, boot_measurement->metadata.signer_id,
                            sizeof(boot_measurement->metadata.signer_id),
                            &boot_measurement->metadata.signer_id_size);
    if (status != PSA_SUCCESS) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_MEASUREMENT_FAILED;
    }

    status = tfm_measured_boot_extend_measurement(
        image_config->key_configs[0].boot_measurement_slot, boot_measurement->metadata.signer_id,
        boot_measurement->metadata.signer_id_size, boot_measurement->metadata.version,
        boot_measurement->metadata.version_size, boot_measurement->metadata.measurement_algo,
        boot_measurement->metadata.sw_type, boot_measurement->metadata.sw_type_size,
        boot_measurement->value.hash_buf, boot_measurement->value.hash_buf_size, false);
    if (status != PSA_SUCCESS) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_MEASUREMENT_FAILED;
    }

    *boot_measurement_size = sizeof(struct rse_boot_measurement_t);

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}
#endif /* RBS_MCUBOOT_RIV_BACKEND_SUPPORT_IMAGE_BINDING */

enum rse_bootloader_backend_error_t
rse_bootloader_backend_load_image(uuid_t uuid, uint32_t flash_offset, size_t flash_size,
                                  struct rse_boot_measurement_t *boot_measurement,
                                  uint32_t boot_measurement_len, uint32_t *boot_measurement_size)
{
    int32_t flash_bytes_read;
    enum mcuboot_riv_backend_hal_err_t mcuboot_riv_err;
    enum rse_bootloader_backend_error_t backend_err;
    enum rse_verification_service_err_t verification_err;
    struct image_header image_header;
    uint32_t image_verification_measurement_size;
    size_t image_verify_size;
    size_t image_load_size;
    uint8_t version[VERSION_MAX_SIZE];
    size_t version_size;
    struct rse_image_verification_data_t *verification_data =
        (struct rse_image_verification_data_t *)image_verification_data_buf;
    const struct mcuboot_riv_backend_hal_image_config_t *image_config;
    uint32_t verification_data_length;

    if (flash_size < sizeof(struct image_header)) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_TOO_SMALL;
    }

    memset(image_verification_data_buf, 0, sizeof(image_verification_data_buf));
    memset(image_verification_boot_measurement, 0 , sizeof(image_verification_boot_measurement));

    /* Load image header to determine load address */
    flash_bytes_read = FLASH_DEV_NAME.ReadData(flash_offset, &image_header, sizeof(image_header));
    if (flash_bytes_read != sizeof(image_header)) {
        VERBOSE_UNPRIV("[RBS] Reading image header from flash failed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_FLASH_LOAD_FAILED;
    }

#ifdef RBS_MCUBOOT_RIV_BACKEND_SUPPORT_IMAGE_BINDING
    backend_err = mcuboot_riv_image_binding_pre_load(uuid, &FLASH_DEV_NAME, flash_offset,
                                                     flash_size, &image_header);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Failed to get image binding data: %x\n", backend_err);
        return backend_err;
    }
#endif /* RBS_MCUBOOT_RIV_BACKEND_SUPPORT_IMAGE_BINDING */

    backend_err = validate_image_header_and_get_image_size(flash_offset, flash_size,
                                                           &image_header, &image_load_size);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Image header validation failed\n");
        return backend_err;
    }

    mcuboot_riv_err = mcuboot_riv_backend_hal_get_image_config_from_uuid(uuid, &image_config);
    if (mcuboot_riv_err != MCUBOOT_RIV_BACKEND_HAL_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Backend get config failed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_UNKNOWN_UUID;
    }

    /* Match the BL2 measured-boot path: metadata.version stores the formatted
     * version string, not the raw image_version struct from the image header.
     * Format it once per image load and reuse it for each verification chain.
     */
    version_size = format_version_string(
        version, sizeof(version), image_header.ih_ver.iv_major, image_header.ih_ver.iv_minor,
        image_header.ih_ver.iv_revision, image_header.ih_ver.iv_build_num);
    if (version_size >= sizeof(version)) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INSUFFICIENT_SPACE;
    }

    backend_err = verify_load_address(image_config, image_header.ih_load_addr, image_load_size);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Verifcation of load address failed\n");
        return backend_err;
    }

    /* Load whole image from flash into SRAM */
    flash_bytes_read =
        FLASH_DEV_NAME.ReadData(flash_offset, (void *)image_header.ih_load_addr, image_load_size);
    if (flash_bytes_read != image_load_size) {
        VERBOSE_UNPRIV("[RBS] Loading image from flash failed\n");
        backend_err = RSE_BOOTLOADER_BACKEND_ERROR_FLASH_LOAD_FAILED;
        goto cleanup_erase_image;
    }

    image_verify_size = image_header.ih_hdr_size + image_header.ih_img_size +
                        image_header.ih_protect_tlv_size;

#ifdef RBS_MCUBOOT_RIV_BACKEND_SUPPORT_ENCRYPTED_IMAGES
    if (IS_ENCRYPTED(&image_header)) {
#ifdef RBS_MCUBOOT_RIV_BACKEND_SUPPORT_IMAGE_BINDING
        bool authenticated = false;

        backend_err = mcuboot_riv_image_binding_post_ramload_decrypt(uuid, image_config->nv_counter,
                                                                     &image_header, &authenticated);
        if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
            VERBOSE_UNPRIV("[RBS] Image binding failed: %x\n", backend_err);
            return backend_err;
        }

        if (authenticated) {
            VERBOSE_UNPRIV("[RBS] Image binding already authenticated\n");
            return populate_submit_boot_measurement_for_binding(
                (uint8_t *)image_header.ih_load_addr, image_verify_size, image_config,
                &image_header, boot_measurement, boot_measurement_len, boot_measurement_size);
        }
#endif /* RBS_MCUBOOT_RIV_BACKEND_SUPPORT_IMAGE_BINDING */

        backend_err = mcuboot_riv_decrypt_image(&image_header, (uint8_t *)image_header.ih_load_addr,
                                                image_load_size, image_config);
        if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
            VERBOSE_UNPRIV("[RBS] Decrypt image failed: %x\n", backend_err);
            return backend_err;
        }
    }
#else  /* !RBS_MCUBOOT_RIV_BACKEND_SUPPORT_ENCRYPTED_IMAGES */
#ifdef RBS_MCUBOOT_RIV_BACKEND_SUPPORT_IMAGE_BINDING
    {
        bool verified = false;

        backend_err = mcuboot_riv_image_binding_post_ramload_verify(uuid, image_config->nv_counter,
                                                                    &image_header, &verified);
        if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
            VERBOSE_UNPRIV("[RBS] Image binding failed: %x\n", backend_err);
            return backend_err;
        }

        if (verified) {
            VERBOSE_UNPRIV("[RBS] Image binding already verified\n");
            return populate_submit_boot_measurement_for_binding(
                (uint8_t *)image_header.ih_load_addr, image_verify_size, image_config,
                &image_header, boot_measurement, boot_measurement_len, boot_measurement_size);
        }
    }
#endif /* RBS_MCUBOOT_RIV_BACKEND_SUPPORT_IMAGE_BINDING */
#endif /* RBS_MCUBOOT_RIV_BACKEND_SUPPORT_ENCRYPTED_IMAGES */

    backend_err = setup_verification_chains(
        (uint8_t *)image_header.ih_load_addr, verification_data,
        RBS_MCUBOOT_RIV_BACKEND_NUMBER_VERIFICATION_CHAINS, image_config,
        RBS_MCUBOOT_RIV_BACKEND_ALGORITHM, RBS_MCUBOOT_RIV_BACKEND_SIGNATURE_SIZE,
        RBS_MCUBOOT_RIV_BACKEND_NV_COUNTER_FORMAT, image_verification_boot_measurement,
        sizeof(image_verification_boot_measurement), boot_measurement, boot_measurement_len,
        version, version_size);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Setup verification chain failed: %x\n", backend_err);
        goto cleanup_erase_image;
    }

    verification_data_length = sizeof(struct rse_image_verification_data_t) +
                               (verification_data->chains_amount * VERIFICATION_CHAIN_SIZE);

    verification_err = rse_verify_and_load_image(
        (const uint8_t *)image_header.ih_load_addr, image_verify_size, verification_data,
        verification_data_length, image_verification_boot_measurement,
        verification_data->chains_amount * sizeof(struct rse_image_verification_boot_measurement_t),
        &image_verification_measurement_size, (uint8_t *)image_header.ih_load_addr, flash_size);
    if (verification_err != RSE_VERIFICATION_SERVICE_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Verify and load image failed: %d\n", verification_err);
        backend_err = RSE_BOOTLOADER_BACKEND_ERROR_VERIFICATION_FAILED;
        goto cleanup_erase_image;
    }

#ifdef RBS_MCUBOOT_RIV_BACKEND_SUPPORT_IMAGE_BINDING
    backend_err = mcuboot_riv_image_binding_post_validation(uuid, &FLASH_DEV_NAME, flash_offset,
                                                            flash_size, &image_header);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Image binding post validation failed: %x\n", backend_err);
        return backend_err;
    }
#endif /* RBS_MCUBOOT_RIV_BACKEND_SUPPORT_IMAGE_BINDING */

    backend_err = extract_final_boot_measurement(
        image_verification_boot_measurement, image_verification_measurement_size, boot_measurement,
        boot_measurement_len, boot_measurement_size);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Extract final boot measurement failed: %x\n", backend_err);
        goto cleanup_erase_image;
    }

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;

cleanup_erase_image:
    memset((void *)image_header.ih_load_addr, 0, image_load_size);
    return backend_err;
}

enum rse_bootloader_backend_error_t
rse_bootloader_backend_load_image_from_buffer(const uint8_t *image, uint32_t image_len, uuid_t uuid,
                                              struct rse_boot_measurement_t *boot_measurement,
                                              uint32_t boot_measurement_len,
                                              uint32_t *boot_measurement_size)
{
    /* Initially unsupported */
    return RSE_BOOTLOADER_BACKEND_ERROR_UNSUPPORTED;
}
