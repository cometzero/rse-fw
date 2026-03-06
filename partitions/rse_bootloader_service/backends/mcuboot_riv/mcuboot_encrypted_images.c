/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "mcuboot_encrypted_images.h"
#include "mcuboot_tlv_parser.h"
#include <psa/crypto.h>

#define AES_CTR_BLOCK_SIZE (16)

static enum rse_bootloader_backend_error_t unwrap_key(const uint8_t *wrapped_key,
                                                      uint8_t *encryption_key, psa_key_id_t key_id)
{
    psa_key_attributes_t attributes;
    psa_key_id_t output_key_id = PSA_KEY_ID_NULL;
    psa_status_t status;
    size_t output_key_len = 0;
    enum rse_bootloader_backend_error_t
        backend_err = RSE_BOOTLOADER_BACKEND_ERROR_UNWRAP_ENCRYPTION_KEY_FAILED;

    attributes = psa_key_attributes_init();

    psa_set_key_algorithm(&attributes, PSA_ALG_CTR);
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_usage_flags(&attributes,
                            PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT | PSA_KEY_USAGE_EXPORT);

    status = psa_unwrap_key(&attributes, key_id, PSA_ALG_ECB_NO_PADDING, wrapped_key,
                            BOOT_ENC_TLV_SIZE, &output_key_id);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    status = psa_export_key(output_key_id, encryption_key, BOOT_ENC_KEY_SIZE, &output_key_len);
    if (status != PSA_SUCCESS || output_key_len != BOOT_ENC_KEY_SIZE) {
        goto exit;
    }

    backend_err = RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;

exit:
    if (output_key_id != PSA_KEY_ID_NULL) {
        (void)psa_destroy_key(output_key_id);
    }

    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        memset(encryption_key, 0, BOOT_ENC_KEY_SIZE);
    }

    return backend_err;
}

static enum rse_bootloader_backend_error_t
find_and_unwrap_encryption_key(const struct image_header *header, uint8_t *image, size_t image_size,
                               const struct mcuboot_riv_backend_hal_image_config_t *image_config,
                               uint8_t *encryption_key)
{
    int ret;
    struct image_tlv_iter tlv_iter;
    uint32_t tlv_offset;
    uint16_t tlv_length;
    uint8_t key_tlv_buf[BOOT_ENC_TLV_SIZE];

    ret = mcuboot_riv_backend_tlv_iter_begin(&tlv_iter, header, BOOT_ENC_TLV, false);
    if (ret != 0) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    ret = mcuboot_riv_backend_tlv_iter_next(&tlv_iter, &tlv_offset, &tlv_length, NULL);
    if (ret != 0) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    if (tlv_length != BOOT_ENC_TLV_SIZE) {
        return RSE_BOOTLOADER_BACKEND_ERROR_ENCRYPTION_KEY_INVALID;
    }

    if ((size_t)tlv_offset + tlv_length > image_size) {
        return RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
    }

    memcpy(key_tlv_buf, image + tlv_offset, tlv_length);

    return unwrap_key(key_tlv_buf, encryption_key, image_config->encryption_wrapping_key);
}

static enum rse_bootloader_backend_error_t decrypt_block(uint8_t *encryption_key, uint32_t offset,
                                                         uint32_t size, uint8_t *buf)
{
    uint8_t nonce[16];
    psa_key_attributes_t key_attributes = psa_key_attributes_init();
    psa_key_usage_t usage = (PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_status_t status;
    size_t output_length = 0;
    psa_cipher_operation_t operation = psa_cipher_operation_init();
    psa_key_id_t imported_key = PSA_KEY_ID_NULL;
    enum rse_bootloader_backend_error_t
        backend_err = RSE_BOOTLOADER_BACKEND_ERROR_DECRYPT_IMAGE_FAILED;

    if (size == 0) {
        return RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;
    }

    memset(nonce, 0, 12);
    offset >>= 4;
    nonce[12] = (uint8_t)(offset >> 24);
    nonce[13] = (uint8_t)(offset >> 16);
    nonce[14] = (uint8_t)(offset >> 8);
    nonce[15] = (uint8_t)offset;

    /* Setup the key policy */
    psa_set_key_usage_flags(&key_attributes, usage);
    psa_set_key_algorithm(&key_attributes, PSA_ALG_CTR);
    psa_set_key_type(&key_attributes, PSA_KEY_TYPE_AES);

    /* Import a key */
    status = psa_import_key(&key_attributes, encryption_key, BOOT_ENC_KEY_SIZE, &imported_key);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    status = psa_cipher_encrypt_setup(&operation, imported_key, PSA_ALG_CTR);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    status = psa_cipher_set_iv(&operation, nonce, sizeof(nonce));
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    if (!(size % AES_CTR_BLOCK_SIZE)) {
        status = psa_cipher_update(&operation, buf, size, buf, size, &output_length);
        if (status != PSA_SUCCESS) {
            goto exit;
        }
    } else {
        /* Partial blocks and overlapping input/outputs might lead to unexpected
         * failures in mbed TLS, so treat them separately. Details available at
         * https://github.com/Mbed-TLS/mbedtls/issues/3266
         */
        size_t len_aligned = (size / AES_CTR_BLOCK_SIZE) * AES_CTR_BLOCK_SIZE;
        status = psa_cipher_update(&operation, buf, len_aligned, buf, size, &output_length);
        if (status != PSA_SUCCESS) {
            goto exit;
        }
        size_t remaining_items = size % 16;
        uint8_t last_output[AES_CTR_BLOCK_SIZE];
        size_t last_output_length = 0;
        status = psa_cipher_update(&operation, &buf[len_aligned], remaining_items, last_output,
                                   sizeof(last_output), &last_output_length);
        if (status != PSA_SUCCESS) {
            goto exit;
        }
        memcpy(&buf[len_aligned], last_output, remaining_items);
        output_length += last_output_length;
    }

    backend_err = RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;

exit:
    (void)psa_cipher_abort(&operation);
    if (imported_key != PSA_KEY_ID_NULL) {
        (void)psa_destroy_key(imported_key);
    }

    return backend_err;
}

enum rse_bootloader_backend_error_t
mcuboot_riv_decrypt_image(const struct image_header *header, uint8_t *image, size_t image_size,
                          const struct mcuboot_riv_backend_hal_image_config_t *image_config)
{
    enum rse_bootloader_backend_error_t backend_err;
    uint32_t bytes_copied = header->ih_hdr_size;
    uint32_t tlv_area_offset = header->ih_hdr_size + header->ih_img_size;
    uint8_t encryption_key[BOOT_ENC_KEY_SIZE];
    uint32_t max_size = 1024;
    uint32_t chunk_size;
    uint8_t *cur_dst;
    uint32_t blk_size;

    backend_err = find_and_unwrap_encryption_key(header, image, image_size, image_config,
                                                 encryption_key);
    if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
        goto exit;
    }

    if (tlv_area_offset > image_size || image_size < header->ih_hdr_size) {
        backend_err = RSE_BOOTLOADER_BACKEND_ERROR_IMAGE_INVALID;
        goto exit;
    }

    /* Starting at the end of the header as the header section is not encrypted */
    while (bytes_copied < tlv_area_offset) { /* TLV section copied previously */
        if (image_size - bytes_copied > max_size) {
            chunk_size = max_size;
        } else {
            chunk_size = image_size - bytes_copied;
        }

        cur_dst = image + bytes_copied;
        blk_size = chunk_size;
        if (bytes_copied + chunk_size > tlv_area_offset) {
            /* Going over TLV section
             * Part of the chunk is encrypted payload */
            blk_size = tlv_area_offset - bytes_copied;
        }
        backend_err = decrypt_block(encryption_key, bytes_copied - header->ih_hdr_size, blk_size,
                                    cur_dst);
        if (backend_err != RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS) {
            goto exit;
        }
        bytes_copied += chunk_size;
    }

    backend_err = RSE_BOOTLOADER_BACKEND_ERROR_SUCCESS;

exit:
    memset(encryption_key, 0, sizeof(encryption_key));
    return backend_err;
}
