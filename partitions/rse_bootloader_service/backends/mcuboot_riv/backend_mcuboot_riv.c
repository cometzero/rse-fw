/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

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

static const struct mcuboot_riv_backend_hal_key_config_t *
find_root_key_by_id(const struct mcuboot_riv_backend_hal_image_config_t *image_config,
                    psa_key_id_t key_id)
{
    for (size_t i = 0; i < image_config->num_keys; i++) {
        if (image_config->key_configs[i].key == key_id) {
            return &image_config->key_configs[i];
        }
    }

    return NULL;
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
setup_verification_chains(uint8_t *image, struct rse_image_verification_data_t *verification_data,
                          size_t num_verification_data_chains,
                          const struct mcuboot_riv_backend_hal_image_config_t *image_config,
                          psa_algorithm_t image_sig_verify_alg, size_t image_sig_size,
                          enum nv_counter_format_t nv_counter_format,
                          struct rse_image_verification_boot_measurement_t *riv_boot_measurement,
                          size_t riv_boot_measurement_num_elements)
{
    int ret;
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

    /* Require RIV measurement for each key */
    if (riv_boot_measurement_num_elements < image_config->num_keys) {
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
            const struct mcuboot_riv_backend_hal_key_config_t *found_root_key;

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
            found_root_key = find_root_key_by_id(image_config, chain->root_key_id);
            if (found_root_key == NULL) {
                VERBOSE_UNPRIV("[RBS] Found Key ID TLV but key unknown\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
            }

            chain->signing_policy = found_root_key->signing_policy;
            riv_boot_measurement[verification_data->chains_amount]
                .measurement_slot = found_root_key->boot_measurement_slot;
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

            parse_signature_from_rfc5480_encoding((const uint8_t *)((uint32_t)image + offset),
                                                  length, chain->first_signature, image_sig_size);
            chain->first_signature_size = image_sig_size;

            /* By the time we get to this TLV, we should have found the public key,
             * and optionally the PSA key ID and NV counter
             */
            if (!found_pubkey) {
                VERBOSE_UNPRIV("[RBS] Found signature without public key\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
            }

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
                riv_boot_measurement[verification_data->chains_amount]
                    .measurement_slot = image_config->key_configs[verification_data->chains_amount]
                                            .boot_measurement_slot;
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
setup_boot_measurement(struct rse_image_verification_boot_measurement_t *riv_measurement,
                       size_t riv_measurement_num_elements, size_t num_verification_data_chains,
                       struct rse_boot_measurement_t *boot_measurement, size_t boot_measurement_len,
                       uint32_t *riv_measurement_len_arg)
{
    /* boot_mesurement can only be NULL if no chains */
    if ((num_verification_data_chains > 0) && (boot_measurement == NULL)) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INVALID_ARG;
    }

    if (boot_measurement_len < (sizeof(*boot_measurement) * num_verification_data_chains)) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INVALID_ARG;
    }

    if (riv_measurement_num_elements < num_verification_data_chains) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INVALID_ARG;
    }

    for (size_t i = 0; i < num_verification_data_chains; i++) {
        struct rse_image_verification_boot_measurement_t *riv_element = &riv_measurement[i];

        memcpy(&riv_element->measurement, &boot_measurement[i], sizeof(*boot_measurement));
        riv_element->record_measurement = true;
    }

    *riv_measurement_len_arg = num_verification_data_chains *
                               sizeof(struct rse_image_verification_boot_measurement_t);

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

static enum rse_bootloader_backend_error_t
extract_final_boot_measurement(struct rse_image_verification_boot_measurement_t *riv_measurement,
                               size_t num_verification_data_chains, size_t riv_measurement_size,
                               struct rse_boot_measurement_t *boot_measurement,
                               size_t boot_measurement_len, uint32_t *boot_measurement_size)
{
    /* Ensure returned RIV measurement size is large enough to
     * contain a boot measuremenet for each chain
     */
    if (riv_measurement_size < (sizeof(*boot_measurement) * num_verification_data_chains)) {
        return RSE_BOOTLOADER_BACKEND_ERROR_VERIFICATION_FAILED;
    }

    for (size_t i = 0; i < num_verification_data_chains; i++) {
        memcpy(&boot_measurement[i], &riv_measurement[i].measurement, sizeof(*boot_measurement));
    }

    *boot_measurement_size = num_verification_data_chains * sizeof(*boot_measurement);

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

static enum rse_bootloader_backend_error_t
read_image_size(uint32_t flash_offset, struct image_header *header, size_t *size)
{
    int32_t flash_bytes_read;
    struct image_tlv_info tlv_info;
    uint32_t tlv_offset;
    size_t protected_tlv_size;

    tlv_offset = header->ih_hdr_size + header->ih_img_size;

    flash_bytes_read =
        FLASH_DEV_NAME.ReadData(flash_offset + tlv_offset, &tlv_info, sizeof(tlv_info));
    if (flash_bytes_read != sizeof(tlv_info)) {
        VERBOSE_UNPRIV("[RBS] Reading TLV info from flash failed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_FLASH_LOAD_FAILED;
    }

    protected_tlv_size = header->ih_protect_tlv_size;
    if (tlv_info.it_magic == IMAGE_TLV_PROT_INFO_MAGIC) {
        if (protected_tlv_size != tlv_info.it_tlv_tot) {
            VERBOSE_UNPRIV("[RBS] Protected TLV size invalid\n");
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

    if (tlv_info.it_magic != IMAGE_TLV_INFO_MAGIC) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    *size = tlv_offset + protected_tlv_size + tlv_info.it_tlv_tot;
    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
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
    uint32_t image_verification_measurement_len;
    size_t image_verify_size;
    size_t image_load_size;
    struct rse_image_verification_data_t *verification_data =
        (struct rse_image_verification_data_t *)image_verification_data_buf;
    const struct mcuboot_riv_backend_hal_image_config_t *image_config;
    uint32_t verification_data_length;

    if (flash_size < sizeof(struct image_header)) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_TOO_SMALL;
    }

    /* Load image header to determine load address */
    flash_bytes_read = FLASH_DEV_NAME.ReadData(flash_offset, &image_header, sizeof(image_header));
    if (flash_bytes_read != sizeof(image_header)) {
        VERBOSE_UNPRIV("[RBS] Reading image header from flash failed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_FLASH_LOAD_FAILED;
    }

    backend_err = read_image_size(flash_offset, &image_header, &image_load_size);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Failed to get image load size\n");
        return backend_err;
    }

    mcuboot_riv_err = mcuboot_riv_backend_hal_get_image_config_from_uuid(uuid, &image_config);
    if (mcuboot_riv_err != MCUBOOT_RIV_BACKEND_HAL_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Backend get config failed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_UNKNOWN_UUID;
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
        return RSE_BOOTLOADER_BACKEND_ERROR_FLASH_LOAD_FAILED;
    }

    backend_err = setup_verification_chains(
        (uint8_t *)image_header.ih_load_addr, verification_data,
        RBS_MCUBOOT_RIV_BACKEND_NUMBER_VERIFICATION_CHAINS, image_config,
        RBS_MCUBOOT_RIV_BACKEND_ALGORITHM, RBS_MCUBOOT_RIV_BACKEND_SIGNATURE_SIZE,
        RBS_MCUBOOT_RIV_BACKEND_NV_COUNTER_FORMAT, image_verification_boot_measurement,
        ARRAY_SIZE(image_verification_boot_measurement));
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Setup verification chain failed: %x\n", backend_err);
        return backend_err;
    }

    backend_err = setup_boot_measurement(image_verification_boot_measurement,
                                         ARRAY_SIZE(image_verification_boot_measurement),
                                         verification_data->chains_amount, boot_measurement,
                                         boot_measurement_len, &image_verification_measurement_len);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Setup boot measurement failed: %x\n", backend_err);
        return backend_err;
    }

    image_verify_size =
        image_header.ih_hdr_size + image_header.ih_img_size + image_header.ih_protect_tlv_size;
    verification_data_length = sizeof(struct rse_image_verification_data_t) +
                               (verification_data->chains_amount * VERIFICATION_CHAIN_SIZE);

    verification_err = rse_verify_and_load_image(
        (const uint8_t *)image_header.ih_load_addr, image_verify_size, verification_data,
        verification_data_length, image_verification_boot_measurement,
        image_verification_measurement_len, &image_verification_measurement_size,
        (uint8_t *)image_header.ih_load_addr, flash_size);
    if (verification_err != RSE_VERIFICATION_SERVICE_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Verify and load image failed: %d\n", verification_err);
        return RSE_BOOTLOADER_BACKEND_ERROR_VERIFICATION_FAILED;
    }

    backend_err = extract_final_boot_measurement(
        image_verification_boot_measurement, verification_data->chains_amount,
        image_verification_measurement_size, boot_measurement, boot_measurement_len,
        boot_measurement_size);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Extract final boot measurement failed: %x\n", backend_err);
        return backend_err;
    }

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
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
