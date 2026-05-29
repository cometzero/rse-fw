/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "bl1_main_image_binding.h"
#include "bl1_crypto.h"
#include "fatal_error.h"
#include "tfm_builtin_key_ids.h"
#include "psa/crypto.h"
#include "image.h"
#include "tfm_log.h"
#include "tfm_plat_otp.h"
#include "rse_kmu_slot_ids.h"
#include "cc3xx_opaque_keys.h"
#include "psa/crypto.h"

static inline psa_status_t get_binding_key(psa_key_id_t *key_id)
{
    return cc3xx_get_opaque_key(RSE_KMU_SLOT_SECURE_BINDING_KEY, key_id);
}

int is_binding_tag_present(const struct bl1_main_image_t *image)
{
    static const uint8_t zero_tag[16] = {0};
    int rc;

    rc = memcmp(image->header.binding_tag, zero_tag, sizeof(zero_tag));
    if (rc == 0) {
        /* Tag is all-zero, so not present */
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_TAG_NOT_PRESENT);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_TAG_NOT_PRESENT;
    } else {
        /* Tag is non-zero, so is present */
        return 0;
    }
}

#ifndef TFM_BL1_MAIN_IMAGE_ENCRYPTION
static int store_binding_tag(struct bl1_main_image_t *image, uint8_t tag[16], uint32_t image_id)
{
    /* Update the RAM copy header */
    memcpy(image->header.binding_tag, tag, sizeof(image->header.binding_tag));

    return bl1_main_store_image_binding_tag(image_id, image, tag);
}

static psa_status_t compute_binding_tag(const struct bl1_main_image_t *image, uint8_t out_tag[16])
{
    uint8_t hash[32];
    size_t hash_len;
    size_t mac_len;
    psa_status_t st;

    st = psa_hash_compute((psa_algorithm_t)PSA_ALG_SHA_256,
                           (uint8_t *)&image->protected_values,
                           sizeof(image->protected_values),
                           hash, sizeof(hash), &hash_len);
    if (st != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_HASH_COMPUTE_FAILED);
        ERROR("Hash function failure\n");
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_HASH_COMPUTE_FAILED;
    }

    psa_mac_operation_t mac_op = PSA_MAC_OPERATION_INIT;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;

    st = get_binding_key(&key_id);
    if (st != PSA_SUCCESS) {
        ERROR("Failed to get binding key\n");
        memset(hash, 0, sizeof(hash));
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_TAG_GET_KEY_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_TAG_GET_KEY_FAILED;
    }

    /* Setup CMAC (AES-CMAC) */
    st = psa_mac_sign_setup(&mac_op, key_id, PSA_ALG_CMAC);
    if (st != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_MAC_SIGN_SETUP_FAILED);
        memset(hash, 0, sizeof(hash));
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_MAC_SIGN_SETUP_FAILED;
    }

    /* Feed the hash as “authenticated data” (CMAC input) */
    st = psa_mac_update(&mac_op, (const uint8_t *)hash, sizeof(hash));
    memset(hash, 0, sizeof(hash));
    if (st != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_MAC_UPDATE_FAILED);
        psa_mac_abort(&mac_op);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_MAC_UPDATE_FAILED;
    }

    /* Finish CMAC and get the tag (16 bytes for AES) */
    st = psa_mac_sign_finish(&mac_op,
                             (uint8_t *)out_tag,
                             16,        /* requested tag size */
                             &mac_len);
    if (st != PSA_SUCCESS || mac_len != 16) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_MAC_SIGN_FINISH_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_MAC_SIGN_FINISH_FAILED;
    }

    return PSA_SUCCESS;
}

int bl1_main_do_image_binding(struct bl1_main_image_t *image, uint32_t image_id)
{
    uint8_t out_tag[16];
    int rc;

    /* Compute image binding tag */
    rc = (int)compute_binding_tag(image, out_tag);
    if (rc != 0) {
        return rc;
    }

    /* Store calculated binding tag */
    return store_binding_tag(image, out_tag, image_id);
}

int bl1_main_validate_image_binding(struct bl1_main_image_t *image)
{
    uint8_t computed[16];
    int rc;

    rc = (int)compute_binding_tag(image, computed);
    if (rc != 0) {
        return rc;
    }

    /* Compare computed vs stored tag from image header */
    rc = memcmp(computed, image->header.binding_tag, sizeof(computed));
    if (rc != 0) {
        memset(computed, 0, sizeof(computed));
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_TAG_MISMATCH);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_TAG_MISMATCH;
    }

    memset(computed, 0, sizeof(computed));
    return 0;
}

#else
/* Encryption and binding; AEAD - CCM */
#define BL1_MAIN_BIND_BLOCK_SIZE (FLASH_PAGE_SIZE)
#define CCM_NONCE_LEN 12   /* CCM L=3 → max payload len ~ 16MB */

static inline const uint8_t *pv_start(struct bl1_main_image_t *image)
{
    return (const uint8_t *)&image->protected_values;
}

static inline size_t pv_len(const struct bl1_main_image_t *image)
{
    return sizeof(image->protected_values);
}

int bl1_main_do_image_binding(struct bl1_main_image_t *image, uint32_t image_id)
{
    int rc;
    uint8_t nonce[CCM_NONCE_LEN];
    uint32_t local_tag[16 / sizeof(uint32_t)];
    size_t off, block_size;
    uint8_t out_buf[BL1_MAIN_BIND_BLOCK_SIZE];
    uint8_t sector_buf[FLASH_SECTOR_SIZE];
    size_t out_len, tag_len;
    psa_key_id_t key_id = PSA_KEY_ID_NULL;
    psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;
    psa_status_t st;

    /* Encrypt entire protected region which include payload, counter and version */
    const uint8_t *plaintext  = pv_start(image);
    size_t pv_size = pv_len(image);

    /* Map image_id -> absolute flash offset */
    const uint32_t img_off = bl1_image_get_flash_offset(image_id);
    const uintptr_t pv_base = (uintptr_t)img_off +
                              offsetof(struct bl1_main_image_t, protected_values);

    uint32_t q = 15 - CCM_NONCE_LEN;
    if ((pv_size >> (8u * q)) != 0) {
        ERROR("CCM payload too large for nonce_len=%u (q=%u)\n", CCM_NONCE_LEN, q);
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_PAYLOAD_TOO_LARGE);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_PAYLOAD_TOO_LARGE;
    }
    memcpy(nonce, image->protected_values.ctr_iv, CCM_NONCE_LEN);

    st = get_binding_key(&key_id);
    if (st != PSA_SUCCESS) {
        ERROR("Failed to get binding key\n");
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_GET_KEY_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_GET_KEY_FAILED;
    }

    st = psa_aead_encrypt_setup(&op, key_id, PSA_ALG_CCM);
    if (st != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_SETUP_FAILED);
        ERROR("BL1 main binding: CCM setup failed (%d)", (int)st);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_SETUP_FAILED;
    }

    st = psa_aead_set_lengths(&op, 0, pv_size);
    if (st != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_SET_LENGTHS_FAILED);
        ERROR("BL1 main binding: CCM set_lengths failed (%d)", (int)st);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_SET_LENGTHS_FAILED;
    }

    st = psa_aead_set_nonce(&op, nonce, CCM_NONCE_LEN);
    memset(nonce, 0, sizeof(nonce));
    if (st != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_SET_NONCE_FAILED);
        ERROR("BL1 main binding: CCM set_nonce failed (%d)", (int)st);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_SET_NONCE_FAILED;
    }

    bl1_main_image_flash_bind_ctx_t fw;
    rc = bl1_main_image_flash_bind_begin(&fw, pv_base, pv_size, sector_buf, sizeof(sector_buf));
    if (rc) {
        ERROR("Failed to begin flash binding write\n");
        psa_aead_abort(&op);
        return rc;
    }

    off = 0;
    while (off < pv_size) {
        block_size = BL1_MAIN_BIND_BLOCK_SIZE;
        if (block_size > pv_size - off) {
            block_size = pv_size - off;
        }

        /* AEAD update: plaintext -> ciphertext */
        st = psa_aead_update(&op,plaintext + off, block_size, out_buf, sizeof(out_buf), &out_len);
        if (st != PSA_SUCCESS) {
            rc = TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_UPDATE_FAILED;
            FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_UPDATE_FAILED);
            ERROR("psa_aead_update() failed for binding: %d\n", (int)st);
            goto fail;
        }

        /* PSA may output less than block_size; write the produced bytes */
        if (out_len > 0) {
            rc = bl1_main_image_flash_bind_write(&fw, out_buf, out_len);
            if (rc) {
                ERROR("Failed to write encrypted block to flash at offset 0x%08X\n", (unsigned)(pv_base + off));
                goto fail;
            }
        }
        off += block_size;
    }

    /* Finish: may output final ciphertext + tag */
    st = psa_aead_finish(&op, out_buf, sizeof(out_buf), &out_len, (uint8_t *)local_tag, sizeof(local_tag), &tag_len);
    if (st != PSA_SUCCESS) {
        rc = TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_FINISH_FAILED;
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_FINISH_FAILED);
        ERROR("psa_aead_finish() failed: %d\n", (int)st);
        memset(local_tag, 0, sizeof(local_tag));
        goto fail;
    }

    /* Write any remaining ciphertext tail */
    if (out_len > 0) {
        rc = bl1_main_image_flash_bind_write(&fw, out_buf, out_len);
        if (rc) {
            ERROR("Failed to write final encrypted bytes to flash\n");
            memset(local_tag, 0, sizeof(local_tag));
            goto fail;
        }
    }
    memset(out_buf, 0, sizeof(out_buf));
    if (tag_len != 16) {
        ERROR("Unexpected CCM tag length %u (expected 16)\n", (unsigned)tag_len);
        memset(local_tag, 0, sizeof(local_tag));
        rc = TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_INVALID_TAG_LEN;
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_ENCRYPT_INVALID_TAG_LEN);
        goto fail;
    }

    memcpy(image->header.binding_tag, local_tag, 16);

    /* Write tag to flash */
    rc = bl1_main_store_image_binding_tag(image_id, image,
                                          (const uint8_t *)local_tag);
    if (rc != 0) {
        ERROR("Failed to store binding tag to flash\n");
        return rc;
    }
    memset(local_tag, 0, sizeof(local_tag));

    return 0;

fail:
    memset(out_buf, 0, sizeof(out_buf));
    psa_aead_abort(&op);
    return rc;
}

int bl1_main_validate_image_binding(struct bl1_main_image_t *image)
{
    enum tfm_plat_err_t err = TFM_PLAT_ERR_SUCCESS;
    uint8_t       nonce[CCM_NONCE_LEN];
    const uint8_t *ct;
    size_t        total, chunk, in_off, out_off, out_len;
    uint8_t       *dst;
    uint8_t tmp[BL1_MAIN_BIND_BLOCK_SIZE];
    psa_status_t          st;
    psa_key_id_t          key_id = PSA_KEY_ID_NULL;
    psa_aead_operation_t  op  = PSA_AEAD_OPERATION_INIT;

    dst     = (uint8_t *)&image->protected_values;
    /* Ciphertext lives in the RAM copy of protected_values */
    ct    = (const uint8_t *)&image->protected_values;
    total = sizeof(image->protected_values);

    /* Derive AEAD key (same as bind-time) */
    st = get_binding_key(&key_id);
    if (st != PSA_SUCCESS) {
        ERROR("Failed to get binding key\n");
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_GET_KEY_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_GET_KEY_FAILED;
    }
    uint32_t q = 15 - CCM_NONCE_LEN;
    if ((total >> (8u * q)) != 0) {
        ERROR("CCM payload too large for nonce_len=%u (q=%u)\n", CCM_NONCE_LEN, q);
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_PAYLOAD_TOO_LARGE);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_PAYLOAD_TOO_LARGE;
    }
    memcpy(nonce, image->protected_values.ctr_iv, CCM_NONCE_LEN);


    /* Init CCM (decrypt) */
    st = psa_aead_decrypt_setup(&op, key_id, PSA_ALG_CCM);
    if (st != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_SETUP_FAILED);
        ERROR("BL1 main binding: CCM setup failed (%d)", (int)st);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_SETUP_FAILED;
    }

    st = psa_aead_set_lengths(&op, 0, total);
    if (st != PSA_SUCCESS) {
        err = TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_SET_LENGTHS_FAILED;
        FATAL_ERR(err);
        ERROR("psa_aead_set_lengths() failed: %d\n", (int)st);
        memset(nonce, 0, sizeof(nonce));
        goto fail;
    }

    /* Set the nonce (IV) */
    st = psa_aead_set_nonce(&op, nonce, CCM_NONCE_LEN);
    memset(nonce, 0, sizeof(nonce));
    if (st != PSA_SUCCESS) {
        err = TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_SET_NONCE_FAILED;
        FATAL_ERR(err);
        ERROR("psa_aead_set_nonce() failed: %d\n", (int)st);
        goto fail;
    }

    /* Stream CT -> dst (SRAM for BL2) */
    in_off  = 0;
    out_off = 0;
    while (in_off < total) {
        chunk = BL1_MAIN_BIND_BLOCK_SIZE;
        if (chunk > (total - in_off)) {
            chunk = total - in_off;
        }

        st = psa_aead_update(&op, ct + in_off, chunk, tmp, sizeof(tmp), &out_len);
        if (st != PSA_SUCCESS) {
            err = TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_UPDATE_FAILED;
            FATAL_ERR(err);
            ERROR("psa_aead_update() failed at offset %u: %d\n", in_off, (int)st);
            memset(dst, 0, out_off);
            goto fail;
        }
        if (out_len > 0) {
            if (out_off + out_len > total) {
                ERROR("AEAD produced more plaintext than expected\n");
                memset(dst, 0, total);
                err = TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_PLAINTEXT_TOO_LARGE;
                NONFATAL_ERR(err);
                goto fail;
            }
            memcpy(dst + out_off, tmp, out_len);
            out_off += out_len;
        }
        in_off += chunk;
    }

    /* Finalize decryption and verify tag against header.binding_tag */
    st = psa_aead_verify(&op, tmp, sizeof(tmp), &out_len, image->header.binding_tag, 16);
    if (st != PSA_SUCCESS) {
        if (st == PSA_ERROR_INVALID_SIGNATURE) {
            err = TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_INVALID_TAG;
            /* Tag verification failure is non-fatal: bl1_main_validate_image()
             * in bl1/bl1_main/main.c can escalate the failure to rollback/recovery mode.
             */
            NONFATAL_ERR(err);
        } else {
            err = TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_VERIFY_FAILED;
            FATAL_ERR(err);
        }
        ERROR("psa_aead_verify_finish() failed (bad tag or error): %d\n", (int)st);
        memset(dst, 0, total);
        goto fail;
    }

    if (out_len > 0) {
        if (out_off + out_len > total) {
            ERROR("AEAD finish produced more plaintext than expected\n");
            memset(dst, 0, total);
            err = TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_PLAINTEXT_TOO_LARGE;
            NONFATAL_ERR(err);
            goto fail;
        }
        memcpy(dst + out_off, tmp, out_len);
        out_off += out_len;
    }

    if (out_off != total) {
        ERROR("Plaintext length mismatch: got %u, expected %u\n", out_off, total);
        memset(dst, 0, total);
        err = TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_PLAINTEXT_LEN_MISMATCH;
        NONFATAL_ERR(err);
        goto fail;
    }

    return 0;

fail:
    psa_aead_abort(&op);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
    NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_PLAINTEXT_LEN_MISMATCH);
    return TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_PLAINTEXT_LEN_MISMATCH;
}
#endif /* TFM_BL1_MAIN_IMAGE_ENCRYPTION */
