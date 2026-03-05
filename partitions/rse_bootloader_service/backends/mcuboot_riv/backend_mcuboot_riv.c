/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <string.h>

#include "tfm_log_unpriv.h"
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

static __ALIGNED(4) uint8_t
    image_verification_data_buf[sizeof(struct rse_image_verification_data_t) +
                                sizeof(struct rse_image_verification_chain_t) +
                                sizeof(struct rse_image_verification_chain_link_t) +
                                RBS_MCUBOOT_RIV_BACKEND_PUBLIC_KEY_DER_SIZE];
static struct rse_image_verification_boot_measurement_t image_verification_boot_measurement;

static enum rse_bootloader_backend_error_t setup_verification_chain(
    uint8_t *image, size_t image_size, struct rse_image_verification_chain_t *chain,
    enum image_verification_signing_policy_t signing_policy, psa_key_id_t root_key_id,
    psa_algorithm_t image_sig_verify_alg, size_t image_sig_size,
    enum nv_counter_format_t nv_counter_format, uint32_t nv_counter_id)
{
    int ret;
    struct rse_image_verification_chain_link_t *link;
    struct image_tlv_iter tlv_iter;
    bool found_cntr = false, found_sig = false, found_pubkey = false;

    chain->signing_policy = signing_policy;
    chain->root_key_id = root_key_id;
    link = chain->chain_links;

    /* Link NV counter not used */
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
            chain->nv_counter.id = nv_counter_id;
            found_cntr = true;
            break;
        case IMAGE_TLV_ECDSA_SIG:
            if (found_sig) {
                VERBOSE_UNPRIV("[RBS] Invalid additional signature\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
            }

            if (image_sig_size > sizeof(chain->first_signature)) {
                VERBOSE_UNPRIV("[RBS] Insufficient space for signature in chain\n");
                return RSE_BOOTLOADER_BACKEND_ERROR_SIG_SIZE_INAVLID;
            }

            parse_signature_from_rfc5480_encoding((const uint8_t *)((uint32_t)image + offset),
                                                  length, chain->first_signature, image_sig_size);
            chain->first_signature_size = image_sig_size;
            found_sig = true;
            break;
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
        default:
            VERBOSE_UNPRIV("[RBS] Unrecognised tag: %x\n", type);
        }
    }

    if (!found_sig || !found_pubkey) {
        VERBOSE_UNPRIV("[RBS] Image metadata missing/invalid\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    if (!found_cntr) {
#if RBS_MCUBOOT_RIV_BACKEND_NV_COUNTER_REQUIRED == 1
        VERBOSE_UNPRIV("[RBS] Image NV counter missing/invalid\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
#else
        chain->nv_counter.size = 0;
#endif
    }

    chain->chain_size =
        sizeof(*chain) + sizeof(*link) + link->chain_signature_size + link->chain_data_size;

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

static enum rse_bootloader_backend_error_t
setup_boot_measurement(struct rse_image_verification_boot_measurement_t *riv_measurement,
                       struct rse_boot_measurement_t *boot_measurement, size_t boot_measurement_len,
                       uint32_t measurement_slot)
{
    /* Currently require at least one chain so boot_measurement cannot be NULL */
    if (boot_measurement == NULL) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INVALID_ARG;
    }

    if (boot_measurement_len < sizeof(*boot_measurement)) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INVALID_ARG;
    }

    memcpy(&riv_measurement->measurement, boot_measurement, sizeof(*boot_measurement));
    riv_measurement->measurement_slot = measurement_slot;
    riv_measurement->record_measurement = true;

    return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
}

static enum rse_bootloader_backend_error_t
extract_final_boot_measurement(struct rse_image_verification_boot_measurement_t *riv_measurement,
                               size_t riv_measurement_size,
                               struct rse_boot_measurement_t *boot_measurement,
                               size_t boot_measurement_len, uint32_t *boot_measurement_size)
{
    const size_t riv_boot_measurement_size =
        riv_measurement_size - (sizeof(struct rse_image_verification_boot_measurement_t) -
                                sizeof(struct rse_boot_measurement_t));

    if (riv_boot_measurement_size > boot_measurement_len) {
        return RSE_BOOTLOADER_BACKEND_ERROR_INVALID_ARG;
    }

    memcpy(boot_measurement, &riv_measurement->measurement, riv_boot_measurement_size);
    *boot_measurement_size = riv_boot_measurement_size;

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
verify_load_address(uuid_t uuid, uint32_t image_load_addr, size_t image_load_size)
{
    enum mcuboot_riv_backend_hal_err_t mcuboot_riv_err;
    uint32_t exec_ram_start, exec_ram_size;
    uint32_t image_end_addr;

    mcuboot_riv_err = mcuboot_riv_backend_hal_get_exec_info(uuid, &exec_ram_start, &exec_ram_size);
    if (mcuboot_riv_err != MCUBOOT_RIV_BACKEND_HAL_ERROR_SUCCESS) {
        return RSE_BOOTLOADER_BACKEND_ERROR_UNKNOWN_UUID;
    }

    if (image_load_addr < exec_ram_start) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    if (image_load_addr > UINT32_MAX - image_load_size) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    image_end_addr = image_load_addr + image_load_size;

    if (image_end_addr > (exec_ram_start + exec_ram_size)) {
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
    psa_key_id_t psa_key;
    uint32_t nv_counter;
    uint32_t boot_measurement_slot;
    uint32_t image_verification_measurement_size;
    size_t image_verify_size;
    size_t image_load_size;
    struct rse_image_verification_data_t *verification_data =
        (struct rse_image_verification_data_t *)image_verification_data_buf;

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

    backend_err = verify_load_address(uuid, image_header.ih_load_addr, image_load_size);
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

    mcuboot_riv_err = mcuboot_riv_backend_hal_get_config_from_uuid(uuid, &psa_key, &nv_counter,
                                                                   &boot_measurement_slot);
    if (mcuboot_riv_err != MCUBOOT_RIV_BACKEND_HAL_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Backend get config failed\n");
        return RSE_BOOTLOADER_BACKEND_ERROR_UNKNOWN_UUID;
    }

    verification_data->chains_amount = 1;
    backend_err = setup_verification_chain((uint8_t *)image_header.ih_load_addr, flash_size,
                                           verification_data->chains,
                                           RBS_MCUBOOT_RIV_BACKEND_SIGNING_POLICY, psa_key,
                                           RBS_MCUBOOT_RIV_BACKEND_ALGORITHM,
                                           RBS_MCUBOOT_RIV_BACKEND_SIGNATURE_SIZE,
                                           RBS_MCUBOOT_RIV_BACKEND_NV_COUNTER_FORMAT, nv_counter);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Setup verification chain failed: %x\n", backend_err);
        return backend_err;
    }

    backend_err = setup_boot_measurement(&image_verification_boot_measurement, boot_measurement,
                                         boot_measurement_len, boot_measurement_slot);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Setup boot measurement failed: %x\n", backend_err);
        return backend_err;
    }

    image_verify_size =
        image_header.ih_hdr_size + image_header.ih_img_size + image_header.ih_protect_tlv_size;

    verification_err = rse_verify_and_load_image(
        (const uint8_t *)image_header.ih_load_addr, image_verify_size, verification_data,
        sizeof(image_verification_data_buf), &image_verification_boot_measurement,
        sizeof(image_verification_boot_measurement), &image_verification_measurement_size,
        (uint8_t *)image_header.ih_load_addr, flash_size);
    if (verification_err != RSE_VERIFICATION_SERVICE_SUCCESS) {
        VERBOSE_UNPRIV("[RBS] Verify and load image failed: %d\n", verification_err);
        return RSE_BOOTLOADER_BACKEND_ERROR_VERIFICATION_FAILED;
    }

    backend_err = extract_final_boot_measurement(&image_verification_boot_measurement,
                                                 image_verification_measurement_size,
                                                 boot_measurement, boot_measurement_len,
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
