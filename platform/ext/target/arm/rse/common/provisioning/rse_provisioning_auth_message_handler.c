/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <assert.h>

#include "device_definition.h"
#include "tfm_log.h"
#include "region_defs.h"
#include "fatal_error.h"
#include "tfm_hal_platform.h"
#include "bl1_crypto.h"
#include "tfm_plat_otp.h"
#include "rse_otp_dev.h"
#include "rse_provisioning_comms.h"
#include "rse_provisioning_message.h"
#include "rse_provisioning_config.h"
#include "rse_provisioning_message_handler.h"
#include "rse_provisioning_auth_message_handler.h"
#include "rse_provisioning_plain_data_handler.h"
#include "rse_provisioning_rotpk.h"
#include "rse_security_state.h"
#include "psa/crypto.h"
#include "rse_provisioning_tci_key.h"
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
#include "mldsa_crypto_psa.h"
#include "fips202/fips202.h"
#endif

#include <string.h>

#ifdef TEST_BL1_MAIN
#define TEST_STATIC
#define TEST_STATIC_INLINE
#else
#define TEST_STATIC static
#define TEST_STATIC_INLINE static inline
#endif /* TEST_BL1_MAIN */

#define AES_IV_LEN 16
#define AES_TAG_MAX_LEN 16

static enum tfm_plat_err_t is_message_valid_for_lcs(const struct rse_provisioning_authentication_header_t *header,
                                                    enum lcm_lcs_t lcs)
{
    uint32_t purpose_mask = 0;

    switch(lcs) {
    case LCM_LCS_CM:
       purpose_mask = RSE_PROVISIONING_AUTH_MSG_VALID_IN_CM_LCS
                      << RSE_PROVISIONING_AUTH_MSG_PURPOSE_LCS_MASK_OFFSET;
       break;
    case LCM_LCS_DM:
       purpose_mask = RSE_PROVISIONING_AUTH_MSG_VALID_IN_DM_LCS
                      << RSE_PROVISIONING_AUTH_MSG_PURPOSE_LCS_MASK_OFFSET;
       break;
    case LCM_LCS_SE:
       purpose_mask = RSE_PROVISIONING_AUTH_MSG_VALID_IN_SE_LCS
                      << RSE_PROVISIONING_AUTH_MSG_PURPOSE_LCS_MASK_OFFSET;
       break;
    case LCM_LCS_RMA:
       purpose_mask = RSE_PROVISIONING_AUTH_MSG_VALID_IN_RMA_LCS
                      << RSE_PROVISIONING_AUTH_MSG_PURPOSE_LCS_MASK_OFFSET;
       break;
    default:
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_LCS);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_LCS;
    }

    if (header->purpose & purpose_mask) {
        return TFM_PLAT_ERR_SUCCESS;
    }

    FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_PURPOSE);
    return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_PURPOSE;
}

static enum tfm_plat_err_t get_tp_mode_for_message(const struct rse_provisioning_authentication_header_t *header,
                                                   enum lcm_tp_mode_t *tp_mode)
{
    enum rse_provisioning_auth_msg_required_tp_mode_config_t tp_mode_config;

    tp_mode_config = (header->purpose >> RSE_PROVISIONING_AUTH_MSG_PURPOSE_TP_MODE_OFFSET) &
                     RSE_PROVISIONING_AUTH_MSG_PURPOSE_TP_MODE_MASK;
    switch(tp_mode_config) {
    case RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_VIRGIN:
        *tp_mode = LCM_TP_MODE_VIRGIN;
        return TFM_PLAT_ERR_SUCCESS;
    case RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_PCI:
        *tp_mode = LCM_TP_MODE_PCI;
        return TFM_PLAT_ERR_SUCCESS;
    case RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_TCI:
        *tp_mode = LCM_TP_MODE_TCI;
        return TFM_PLAT_ERR_SUCCESS;
    default:
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_TP_MODE);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_TP_MODE;
    }
}

static bool is_sp_mode_required_for_message(const struct rse_provisioning_authentication_header_t *header)
{
    return (((header->purpose >> RSE_PROVISIONING_AUTH_MSG_PURPOSE_SP_MODE_OFFSET) &
             RSE_PROVISIONING_AUTH_MSG_PURPOSE_SP_MODE_MASK) ==
            RSE_PROVISIONING_AUTH_MSG_REQUIRES_SP_MODE_ENABLED);
}

static bool is_message_chainloaded(const struct rse_provisioning_authentication_header_t *header)
{
    return (((header->purpose >> RSE_PROVISIONING_AUTH_MSG_PURPOSE_SEQUENCING_OFFSET) &
             RSE_PROVISIONING_AUTH_MSG_PURPOSE_SEQUENCING_MASK) ==
            RSE_PROVISIONING_AUTH_MSG_CHAINED);
}

static inline bool is_message_personalized(const struct rse_provisioning_authentication_header_t *header)
{
    return (((header->metadata >> RSE_PROVISIONING_AUTH_MSG_DETAILS_PERSONALIZATION_OFFSET) &
             RSE_PROVISIONING_AUTH_MSG_DETAILS_PERSONALIZATION_MASK) ==
            RSE_PROVISIONING_AUTH_MSG_TYPE_PERSONALIZED);
}

TEST_STATIC_INLINE bool
message_needs_code_data_decryption(const struct rse_provisioning_authentication_header_t *header)
{
    enum rse_provisioning_auth_msg_code_and_data_decryption_config_t decryption_config =
        (header->metadata >> RSE_PROVISIONING_AUTH_MSG_DETAILS_CODE_DATA_DECRYPTION_OFFSET) &
        RSE_PROVISIONING_AUTH_MSG_DETAILS_CODE_DATA_DECRYPTION_MASK;

    return (decryption_config == RSE_PROVISIONING_AUTH_MSG_CODE_DATA_DECRYPTION_AES);
}

TEST_STATIC_INLINE bool
message_needs_secret_decryption(const struct rse_provisioning_authentication_header_t *header)
{
    enum rse_provisioning_auth_msg_secret_values_decryption_config_t decryption_config =
        (header->metadata >> RSE_PROVISIONING_AUTH_MSG_DETAILS_SECRET_VALUES_DECRYPTION_OFFSET) &
        RSE_PROVISIONING_AUTH_MSG_DETAILS_SECRET_VALUES_DECRYPTION_MASK;

    return decryption_config == RSE_PROVISIONING_AUTH_MSG_SECRET_VALUES_DECRYPTION_AES;
}

static psa_status_t copy_auth_code(psa_aead_operation_t *operation,
                                   psa_algorithm_t alg,
                                   const struct rse_provisioning_authentication_header_t *header,
                                   const uint8_t *code_and_data_and_secret_values,
                                   void *code_output)
{
    psa_status_t status;

    memcpy(code_output, code_and_data_and_secret_values, header->code_size);

    if (alg == PSA_ALG_CCM) {
        status = psa_aead_update_ad(operation, code_output, header->code_size);
        if (status != PSA_SUCCESS) {
            FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_COPY_CODE_AD_UPDATE_FAILED);
            return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_COPY_CODE_AD_UPDATE_FAILED;
        }
    }

    /*
     * Explicitly clean and flush the DCache after copying the provisioning code.
     * If copied provides in cachable SRAM (VM's) then this is required to ensure
     * data coherency and correct instruction fetches from SRAM as M55 use Havard
     * Architecture with seperate buses and caches for instructions and data
     * respectively.
     */
    SCB_CleanDCache_by_Addr(code_output, header->code_size);

    return PSA_SUCCESS;
}

static psa_status_t copy_auth_data(psa_aead_operation_t *operation,
                                   psa_algorithm_t alg,
                                   const struct rse_provisioning_authentication_header_t *header,
                                   const uint8_t *code_and_data_and_secret_values,
                                   void *data_output)
{
    psa_status_t status;

    if (header->data_size == 0) {
        return PSA_SUCCESS;
    }

    memcpy(data_output,
           code_and_data_and_secret_values + header->code_size,
           header->data_size);

    if (alg == PSA_ALG_CCM) {
        status = psa_aead_update_ad(operation, data_output, header->data_size);
        if (status != PSA_SUCCESS) {
            FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_COPY_DATA_AD_UPDATE_FAILED);
            return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_COPY_DATA_AD_UPDATE_FAILED;
        }
    }

    /*
     * Explicitly clean and flush the DCache after copying the provisioning code.
     * If copied provides in cachable SRAM (VM's) then this is required to ensure
     * data coherency and correct instruction fetches from SRAM as M55 use Havard
     * Architecture with seperate buses and caches for instructions and data
     * respectively.
     */
    SCB_CleanDCache_by_Addr(data_output, header->data_size);

    return PSA_SUCCESS;
}

static psa_status_t decrypt_code(psa_aead_operation_t *operation,
                                 const struct rse_provisioning_authentication_header_t *header,
                                 const uint8_t *code_and_data_and_secret_values,
                                 void *code_output,
                                 size_t code_output_size)
{
    size_t output_length = 0;
    psa_status_t status;

    status = psa_aead_update(operation,
                             code_and_data_and_secret_values,
                             header->code_size,
                             code_output,
                             code_output_size,
                             &output_length);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_DECRYPT_CODE_UPDATE_FAILED);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_DECRYPT_CODE_UPDATE_FAILED;
    } else if (output_length != header->code_size) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    return PSA_SUCCESS;
}

static psa_status_t decrypt_data(psa_aead_operation_t *operation,
                                 const struct rse_provisioning_authentication_header_t *header,
                                 const uint8_t *code_and_data_and_secret_values,
                                 void *data_output,
                                 size_t data_output_size)
{
    size_t output_length = 0;
    psa_status_t status;

    if (header->data_size == 0) {
        return PSA_SUCCESS;
    }

    status = psa_aead_update(operation,
                             code_and_data_and_secret_values + header->code_size,
                             header->data_size,
                             data_output,
                             data_output_size,
                             &output_length);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_DECRYPT_DATA_UPDATE_FAILED);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_DECRYPT_DATA_UPDATE_FAILED;
    } else if (output_length != header->data_size) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    return PSA_SUCCESS;
}

static psa_status_t copy_auth_secret_values(psa_aead_operation_t *operation, psa_algorithm_t alg,
                                            const struct rse_provisioning_authentication_header_t *header,
                                            const uint8_t *code_and_data_and_secret_values,
                                            void *values_output, size_t values_output_size)
{
    psa_status_t status;

    memcpy(values_output,
           code_and_data_and_secret_values + header->code_size + header->data_size,
           header->secret_values_size);

    if (alg == PSA_ALG_CCM) {
        status = psa_aead_update_ad(operation, values_output, header->secret_values_size);
        if (status != PSA_SUCCESS) {
            FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_COPY_VALUES_AD_UPDATE_FAILED);
            return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_COPY_VALUES_AD_UPDATE_FAILED;
        }
    }

    SCB_CleanDCache_by_Addr(values_output, header->secret_values_size);

    return PSA_SUCCESS;
}

static psa_status_t decrypt_secret_values(psa_aead_operation_t *operation,
                                          const struct rse_provisioning_authentication_header_t *header,
                                          const uint8_t *code_and_data_and_secret_values,
                                          void *values_output, size_t values_output_size)
{
    psa_status_t status;
    size_t output_length = 0;

    status = psa_aead_update(
        operation,
        code_and_data_and_secret_values + header->code_size + header->data_size,
        header->secret_values_size, values_output, values_output_size, &output_length);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_DECRYPT_VALUES_UPDATE_FAILED);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_DECRYPT_VALUES_UPDATE_FAILED;
    } else if (output_length != header->secret_values_size) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    return PSA_SUCCESS;
}

static enum tfm_plat_err_t aes_generic_message_operation(psa_algorithm_t alg,
                                                         const struct rse_provisioning_authentication_header_t *header,
                                                         const uint8_t *code_and_data_and_secret_values,
                                                         uint8_t *iv, size_t iv_len,
                                                         void *code_output, size_t code_output_size,
                                                         void *data_output, size_t data_output_size,
                                                         void *values_output, size_t values_output_size,
                                                         setup_aes_key_func_t setup_aes_key)
{
    psa_status_t status;
    enum tfm_plat_err_t err = TFM_PLAT_ERR_SUCCESS;
    size_t actual_blob_size = sizeof(*header) + header->code_size + header->data_size +
                              header->secret_values_size;
    size_t data_size_to_decrypt = 0;
    size_t data_size_to_auth = 0;
    uint32_t authed_header_offset =
        offsetof(struct rse_provisioning_authentication_header_t, metadata);
    size_t authed_header_size = sizeof(*header) - authed_header_offset;
    enum kmu_hardware_keyslot_t kmu_slot;
    psa_aead_operation_t operation = psa_aead_operation_init();

    if (header->signature_size < AES_TAG_MAX_LEN) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_TAG_LEN);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_TAG_LEN;
    }

    if (header->code_size > code_output_size) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_CODE_SIZE);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_CODE_SIZE;
    }

    if (header->data_size > data_output_size) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_DATA_SIZE);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_DATA_SIZE;
    }

    if (header->secret_values_size > values_output_size) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_VALUES_SIZE);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_VALUES_SIZE;
    }

    if (message_needs_code_data_decryption(header)) {
        data_size_to_decrypt += header->code_size;
        data_size_to_decrypt += header->data_size;
    }

    if (message_needs_secret_decryption(header)) {
        data_size_to_decrypt += header->secret_values_size;
    }

    /* If the values are decrypted by the blob but the code is decrypted here,
     * then the ordering would have changed so that we don't have an
     * _update_auth_data operation after an _update operation. Instead, this is
     * an invalid configuration.
     */
    if (!message_needs_secret_decryption(header) &&
        message_needs_code_data_decryption(header)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_DECRYPTION_CONFIG);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_DECRYPTION_CONFIG;
    }

    data_size_to_auth = actual_blob_size - data_size_to_decrypt - authed_header_offset;

    if ((alg == PSA_ALG_CCM) || (data_size_to_decrypt != 0)) {
        psa_key_id_t psa_key_id;

        err = setup_aes_key(header, (uint32_t *)&kmu_slot);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            ERROR("Provisioning key setup failed\r\n");
            return err;
        }

        status = cc3xx_get_opaque_key(kmu_slot, &psa_key_id);
        if (status != PSA_SUCCESS) {
            ERROR("Invalid key\r\n");
            goto psa_abort;
        }

        status = psa_aead_decrypt_setup(&operation, psa_key_id, alg);
        if (status != PSA_SUCCESS) {
            err = TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_AEAD_DECRYPT_SETUP_FAILED;
            FATAL_ERR(err);
            ERROR("AEAD setup failed\r\n");
            goto psa_abort;
        }

        status = psa_aead_set_lengths(&operation, data_size_to_auth, data_size_to_decrypt);
        if (status != PSA_SUCCESS) {
            err = TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_AEAD_SET_LENGTHS_FAILED;
            FATAL_ERR(err);
            ERROR("PSA AEAD set lengths failed\r\n");
            goto psa_abort;
        }

        status = psa_aead_set_nonce(&operation, iv, iv_len);
        if (status != PSA_SUCCESS) {
            err = TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_AEAD_SET_NONCE_FAILED;
            FATAL_ERR(err);
            ERROR("PSA AEAD set nonce failed\r\n");
            goto psa_abort;
        }

        status = psa_aead_update_ad(&operation,
                                    ((uint8_t *)header) + authed_header_offset,
                                    authed_header_size);
        if (status != PSA_SUCCESS) {
            err = TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_AEAD_UPDATE_HEADER_AD_FAILED;
            FATAL_ERR(err);
            ERROR("PSA AEAD error updating authed header\r\n");
            goto psa_abort;
        }
    }

    if (message_needs_code_data_decryption(header)) {
        status = decrypt_code(&operation,
                               header,
                               code_and_data_and_secret_values,
                               code_output,
                               code_output_size);
        if (status != PSA_SUCCESS) {
            ERROR("Error decrypting code\r\n");
            goto psa_abort;
        }
        status = decrypt_data(&operation,
                               header,
                               code_and_data_and_secret_values,
                               data_output,
                               data_output_size);
    } else {
        status = copy_auth_code(&operation,
                                alg,
                                header,
                                code_and_data_and_secret_values,
                                code_output);
        if (status != PSA_SUCCESS) {
            ERROR("Error copying/decrypting code\r\n");
            goto psa_abort;
        }
        status = copy_auth_data(&operation,
                                alg,
                                header,
                                code_and_data_and_secret_values,
                                data_output);
    }
    if (status != PSA_SUCCESS) {
        ERROR("Error decrypting or authenticating data\r\n");
        goto psa_abort;
    }

    if (header->secret_values_size > 0) {
        if (message_needs_secret_decryption(header)) {
            status = decrypt_secret_values(&operation,
                                           header,
                                           code_and_data_and_secret_values,
                                           values_output, values_output_size);
        } else {
            status = copy_auth_secret_values(&operation, alg,
                                             header,
                                             code_and_data_and_secret_values,
                                             values_output, values_output_size);
        }
        if (status != PSA_SUCCESS) {
            ERROR("Error decrypting or authenticating secret_values\r\n");
            goto psa_abort;
        }
    }

    if (alg == PSA_ALG_CCM) {
        size_t dummy = 0;

        status = psa_aead_verify(&operation, NULL, dummy, &dummy, (uint8_t *)header->signature,
                                 AES_TAG_MAX_LEN);
        if (status != PSA_SUCCESS) {
            err = TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_AEAD_VERIFY_FAILED;
            FATAL_ERR(err);
            ERROR("Tag verification failed!\r\n");
            goto psa_abort;
        }
    } else if (data_size_to_decrypt != 0) {
        size_t dummy = 0;

        status = psa_aead_finish(&operation,
                                 NULL,
                                 dummy,
                                 &dummy,
                                 (uint8_t*)&dummy,
                                 dummy,
                                 &dummy);
        if (status != PSA_SUCCESS) {
            err = TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_AEAD_FINISH_FAILED;
            FATAL_ERR(err);
            ERROR("Bundle decryption failed!\r\n");
            goto psa_abort;
        }
    }

    return TFM_PLAT_ERR_SUCCESS;

psa_abort:
    ERROR("Aborting %s due to %d error\r\n", __func__, status);
    psa_aead_abort(&operation);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
    return (enum tfm_plat_err_t)status;
}

#ifdef RSE_PROVISIONING_ENABLE_AES_SIGNATURES
static int aes_validate_and_unpack_message(const struct rse_provisioning_authentication_header_t *header,
                                           const uint8_t *code_and_data_and_secret_values,
                                           void *code_output, size_t code_output_size,
                                           void *data_output, size_t data_output_size,
                                           void *values_output, size_t values_output_size,
                                           setup_aes_key_func_t setup_aes_key)
{
    enum tfm_plat_err_t err;

    uint8_t iv[AES_IV_LEN] = {0};

    memcpy(iv, (uint8_t *)header->iv, sizeof(header->iv));

    err = aes_generic_message_operation(PSA_ALG_CCM, header,
                                        code_and_data_and_secret_values,
                                        iv, 8,
                                        code_output, code_output_size,
                                        data_output, data_output_size,
                                        values_output, values_output_size,
                                        setup_aes_key);

    return err;
}
#endif /* RSE_PROVISIONING_ENABLE_AES_SIGNATURES */

#if defined(RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES) || defined(RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES)
static int aes_decrypt_and_unpack_message(const struct rse_provisioning_authentication_header_t *header,
                                          const uint8_t *code_and_data_and_secret_values,
                                          void *code_output, size_t code_output_size,
                                          void *data_output, size_t data_output_size,
                                          void *values_output, size_t values_output_size,
                                          setup_aes_key_func_t setup_aes_key)
{
    enum tfm_plat_err_t err;

    uint8_t iv[AES_IV_LEN] = {0};

    memcpy(iv, (uint8_t *)header->iv, sizeof(header->iv));

    err = aes_generic_message_operation(PSA_ALG_CTR, header,
                                        code_and_data_and_secret_values,
                                        iv, AES_IV_LEN,
                                        code_output, code_output_size,
                                        data_output, data_output_size,
                                        values_output, values_output_size,
                                        setup_aes_key);

    return err;
}
#endif /* RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES || RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES */

#ifdef RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES
static enum tfm_plat_err_t hash_message(const struct rse_provisioning_authentication_header_t *header,
                                        const void *code_and_data_and_secret_values,
                                        size_t code_and_data_and_secret_values_size,
                                        uint8_t *hash, size_t hash_len, size_t *hash_size)
{
    psa_status_t status;
    const uint32_t authed_header_offset =
        offsetof(struct rse_provisioning_authentication_header_t, metadata);
    const size_t authed_header_size =
        sizeof(*header) - authed_header_offset;
    psa_hash_operation_t hash_op = psa_hash_operation_init();

    status = psa_hash_setup(&hash_op, (psa_algorithm_t)RSE_PROVISIONING_HASH_ALG);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_HASH_SETUP_FAILED);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_HASH_SETUP_FAILED;
    }

    status = psa_hash_update(&hash_op, ((uint8_t *)header) + authed_header_offset,
                             authed_header_size);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_HASH_HEADER_UPDATE_FAILED);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_HASH_HEADER_UPDATE_FAILED;
    }

    status = psa_hash_update(&hash_op, code_and_data_and_secret_values,
                             code_and_data_and_secret_values_size);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_HASH_PAYLOAD_UPDATE_FAILED);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_HASH_PAYLOAD_UPDATE_FAILED;
    }

    status = psa_hash_finish(&hash_op, hash, hash_len, hash_size);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_HASH_FINISH_FAILED);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_HASH_FINISH_FAILED;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static int ecdsa_validate_and_unpack_message(const struct rse_provisioning_authentication_header_t *header,
                                             const uint8_t *code_and_data_and_secret_values,
                                             void *code_output, size_t code_output_size,
                                             void *data_output, size_t data_output_size,
                                             void *values_output, size_t values_output_size,
                                             setup_aes_key_func_t setup_aes_key,
                                             get_rotpk_func_t get_rotpk)
{
    int rc;
    enum tfm_plat_err_t err;
    uint32_t blob_hash[RSE_PROVISIONING_HASH_SIZE / sizeof(uint32_t)];
    struct rse_provisioning_public_key_t public_key;
    bool used_zero_security_rotpk = false;
    size_t sig_point_len = header->signature_size / 2;
    size_t hash_size;
    size_t code_and_data_secret_values_size = header->code_size +
                                              header->data_size +
                                              header->secret_values_size;

    err = hash_message(header,
                       code_and_data_and_secret_values, code_and_data_secret_values_size,
                       (uint8_t *)blob_hash, sizeof(blob_hash), &hash_size);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = get_rotpk(header, &public_key, &used_zero_security_rotpk);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    rc = bl1_internal_ecdsa_verify(RSE_PROVISIONING_CURVE, public_key.public_key_x,
                                   public_key.public_key_x_size, public_key.public_key_y,
                                   public_key.public_key_y_size, blob_hash, hash_size,
                                   (uint32_t *)header->signature, sig_point_len,
                                   (uint32_t *)(header->signature + sig_point_len),
                                   sig_point_len);
    if (rc != 0) {
        return rc;
    }

    if (used_zero_security_rotpk) {
        err = rse_enter_insecure_state();
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return (int)err;
        }
    }

    /* FixMe: Check the usage of AES in the ECDSA signed blob */
    return aes_decrypt_and_unpack_message(header, code_and_data_and_secret_values,
                                          code_output, code_output_size,
                                          data_output, data_output_size,
                                          values_output, values_output_size,
                                          setup_aes_key);
}
#endif /* RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES */

#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
static enum tfm_plat_err_t mldsa_hash_blob(
          const struct rse_provisioning_authentication_header_t *header,
          const uint8_t *code_and_data_and_secret_values,
          size_t code_and_data_and_secret_values_size,
          const uint8_t *public_key,
          uint8_t *hash, size_t hash_len, size_t *hash_size)
{
     const uint32_t authed_header_offset =
          offsetof(struct rse_provisioning_authentication_header_t, metadata);
      const size_t authed_header_size = sizeof(*header) - authed_header_offset;
      static const uint8_t ctx[2] = {0, 0};
      mld_shake256ctx state;

      mld_shake256_init(&state);
      mld_shake256_absorb(&state, public_key, MLDSA_PUBLIC_KEY_SIZE);
      mld_shake256_finalize(&state);
      mld_shake256_squeeze(hash, 64, &state);
      mld_shake256_release(&state);

      mld_shake256_init(&state);
      mld_shake256_absorb(&state, hash, 64);
      mld_shake256_absorb(&state, ctx, sizeof(ctx));
      mld_shake256_absorb(&state,
                          ((const uint8_t *)header) + authed_header_offset,
                          authed_header_size);
      mld_shake256_absorb(&state,
                          code_and_data_and_secret_values,
                          code_and_data_and_secret_values_size);
      mld_shake256_finalize(&state);
      mld_shake256_squeeze(hash, 64, &state);
      mld_shake256_release(&state);

      *hash_size = 64;
      return TFM_PLAT_ERR_SUCCESS;
}

static int mldsa_validate_and_unpack_message(const struct rse_provisioning_authentication_header_t *header,
                                             const uint8_t *code_and_data_and_secret_values,
                                             void *code_output, size_t code_output_size,
                                             void *data_output, size_t data_output_size,
                                             void *values_output, size_t values_output_size,
                                             setup_aes_key_func_t setup_aes_key,
                                             get_rotpk_func_t get_rotpk)
{
    int rc;
    enum tfm_plat_err_t err;
    uint8_t blob_hash[64];
    struct rse_provisioning_public_key_t public_key;
    bool used_zero_security_rotpk = false;
    size_t hash_size;
    size_t code_and_data_secret_values_size = header->code_size +
                                              header->data_size +
                                              header->secret_values_size;


    INFO("Validating blob with MLDSA\n");

    err = get_rotpk(header, &public_key, &used_zero_security_rotpk);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = mldsa_hash_blob(header,
                          code_and_data_and_secret_values,
                          code_and_data_secret_values_size,
                          (uint8_t *)public_key.public_key,
                          blob_hash, sizeof(blob_hash), &hash_size);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    rc = mldsa_crypto_verify((uint8_t *)public_key.public_key, (uint8_t *)header->signature,
                             header->signature_size, blob_hash, hash_size, 1);
    if (rc != 0) {
        return rc;
    }

    if (used_zero_security_rotpk) {
        err = rse_enter_insecure_state();
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return (int)err;
        }
    }

    /* FixMe: Check the usage of AES in the MLDSA signed blob */
    return aes_decrypt_and_unpack_message(header, code_and_data_and_secret_values,
                                          code_output, code_output_size,
                                          data_output, data_output_size,
                                          values_output, values_output_size,
                                          setup_aes_key);
}
#endif /* RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES */

TEST_STATIC int
validate_and_unpack_message(const struct rse_provisioning_authentication_header_t *header,
                            const uint8_t *code_and_data_and_secret_values, size_t msg_size,
                            void *code_output, size_t code_output_size, void *data_output,
                            size_t data_output_size, void *values_output, size_t values_output_size,
                            setup_aes_key_func_t setup_aes_key, get_rotpk_func_t get_rotpk)
{
    enum rse_provisioning_auth_msg_signature_config_t sig_config;

    /* Perform the size check stepwise in order to avoid the risk of underflowing
     * and check that msg_size is the sum of code, data, secret_values sizes + header size
     */
    if (msg_size < sizeof(*header) || header->code_size > msg_size - sizeof(*header) ||
        header->data_size > (msg_size - sizeof(*header) - header->code_size) ||
        header->secret_values_size !=
            (msg_size - sizeof(*header) - header->code_size - header->data_size)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_SIZE;
    }

    sig_config = (header->metadata >> RSE_PROVISIONING_AUTH_MSG_DETAILS_SIGNATURE_OFFSET) &
                 RSE_PROVISIONING_AUTH_MSG_DETAILS_SIGNATURE_MASK;
    switch(sig_config) {
#ifdef RSE_PROVISIONING_ENABLE_AES_SIGNATURES
    case RSE_PROVISIONING_AUTH_MSG_SIGNATURE_KRTL_DERIVATIVE:
        return aes_validate_and_unpack_message(header, code_and_data_and_secret_values,
                                               code_output, code_output_size,
                                               data_output, data_output_size,
                                               values_output, values_output_size,
                                               setup_aes_key);
#endif
#ifdef RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES
    case RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_IN_ROM:
    case RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM:
        return ecdsa_validate_and_unpack_message(header, code_and_data_and_secret_values,
                                                 code_output, code_output_size,
                                                 data_output, data_output_size,
                                                 values_output, values_output_size,
                                                 setup_aes_key, get_rotpk);
#endif
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
    case RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_IN_ROM:
    case RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM:
        return mldsa_validate_and_unpack_message(header, code_and_data_and_secret_values,
                                                 code_output, code_output_size,
                                                 data_output, data_output_size,
                                                 values_output, values_output_size,
                                                 setup_aes_key, get_rotpk);
#endif
    default:
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_SIGNATURE_TYPE_NOT_SUPPORTED);
        return TFM_PLAT_ERR_PROVISIONING_SIGNATURE_TYPE_NOT_SUPPORTED;
    }
}

static enum tfm_plat_err_t run_blob(void *code_ptr, uint32_t code_size)
{
    enum tfm_plat_err_t err;

    SCB_InvalidateICache_by_Addr(code_ptr, code_size);

    INFO("Running blob\n");

    err = ((enum tfm_plat_err_t (*)(void))((uintptr_t)code_ptr | 0b1))();
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

#if defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
static bool blob_soc_uid_matches(const uint8_t *blob_soc_uid, size_t blob_soc_uid_size)
{
    const uint32_t *p_blob = (const uint32_t *)blob_soc_uid;
    const uintptr_t otp_soc_uid_addr = (const uintptr_t)P_RSE_OTP_SOC_ID->unique_id;
    const uint32_t *p_otp = (const uint32_t *)otp_soc_uid_addr;
    bool matches = true;

    assert(blob_soc_uid_size == sizeof(P_RSE_OTP_SOC_ID->unique_id));

    for (size_t i = 0; i < sizeof(P_RSE_OTP_SOC_ID->unique_id) / sizeof(uint32_t); i++) {
        if (p_blob[i] != p_otp[i]) {
            matches = false;
        }
    }

    return matches;
}
#endif /* RSE_OTP_HAS_SOC_AREA || RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER */

enum tfm_plat_err_t default_blob_handler(const struct rse_provisioning_message_blob_t *blob,
                                         size_t msg_size, const void *ctx)
{
    enum tfm_plat_err_t err;
    enum lcm_lcs_t lcs;
    enum lcm_tp_mode_t tp_mode;
    enum lcm_tp_mode_t blob_tp_mode;
    enum lcm_error_t lcm_err;
    enum lcm_bool_t sp_mode_enabled;

    struct default_blob_authenticated_data_handler_ctx_t *blob_ctx = (struct default_blob_authenticated_data_handler_ctx_t *)ctx;

    lcm_err = lcm_get_tp_mode(&LCM_DEV_S, &tp_mode);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    err = get_tp_mode_for_message(&blob->header, &blob_tp_mode);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (blob_tp_mode != tp_mode) {
        if (tp_mode == LCM_TP_MODE_VIRGIN && blob_tp_mode == LCM_TP_MODE_PCI) {
            lcm_err = lcm_set_tp_mode(&LCM_DEV_S, LCM_TP_MODE_PCI);
            if (lcm_err != LCM_ERROR_NONE) {
                message_handling_status_report_error(PROVISIONING_REPORT_STEP_SET_TP_MODE_PCI,
                                                  lcm_err);
                return (enum tfm_plat_err_t)lcm_err;
            }
            message_handling_status_report_continue(PROVISIONING_REPORT_STEP_SET_TP_MODE_PCI);
#ifdef RSE_PROVISIONING_ISSUE_SELF_RESET
            tfm_hal_system_reset(TFM_PLAT_SWSYN_DEFAULT);
#endif
        }

#if !(defined(RSE_PROVISIONING_CM_DEBUG_CLOSED) && defined(RSE_PROVISIONING_REQUIRE_AUTHENTICATION_FOR_TCI))
        if (tp_mode == LCM_TP_MODE_VIRGIN && blob_tp_mode == LCM_TP_MODE_TCI) {
            lcm_err = lcm_set_tp_mode(&LCM_DEV_S, LCM_TP_MODE_TCI);
            if (lcm_err != LCM_ERROR_NONE) {
                message_handling_status_report_error(PROVISIONING_REPORT_STEP_SET_TP_MODE_TCI,
                                                  lcm_err);
                return (enum tfm_plat_err_t)lcm_err;
            }
            message_handling_status_report_continue(PROVISIONING_REPORT_STEP_SET_TP_MODE_TCI);
#ifdef RSE_PROVISIONING_ISSUE_SELF_RESET
            tfm_hal_system_reset(TFM_PLAT_SWSYN_DEFAULT);
#endif
        }
#endif

        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_INVALID_TP_MODE);
        return TFM_PLAT_ERR_PROVISIONING_INVALID_TP_MODE;
    }

    err = is_message_valid_for_lcs(&blob->header, lcs);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    lcm_err = lcm_get_sp_enabled(&LCM_DEV_S, &sp_mode_enabled);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    if (is_sp_mode_required_for_message(&blob->header)) {
        if (sp_mode_enabled == LCM_FALSE) {
            err = tfm_plat_otp_secure_provisioning_start();
            if (err != TFM_PLAT_ERR_SUCCESS) {
                return err;
            }

            /* This function returning (and not resetting) is an error */
            FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_DEBUG_DISABLE_FAILED);
            return TFM_PLAT_ERR_PROVISIONING_DEBUG_DISABLE_FAILED;
        }
    } else if (sp_mode_enabled == LCM_TRUE) {
        /*
         * Initiate system reset to disable secure provisioning state.
         * SP state may be left over from a previous blob in which case it
         * could be dangerous to run in secure provisioning state.
         */
        tfm_hal_system_reset(TFM_PLAT_SWSYN_DEFAULT);

        /* This function returning (and not resetting) is an error */
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_DEBUG_DISABLE_FAILED);
        return TFM_PLAT_ERR_PROVISIONING_DEBUG_DISABLE_FAILED;
    }

    lcm_err = lcm_get_sp_enabled(&LCM_DEV_S, &sp_mode_enabled);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    if (is_sp_mode_required_for_message(&blob->header) != (sp_mode_enabled == LCM_TRUE)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_INVALID_SP_MODE);
        return TFM_PLAT_ERR_PROVISIONING_INVALID_SP_MODE;
    }

    if (is_message_chainloaded(&blob->header) != blob_ctx->message_is_chainloaded) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_INVALID_MESSAGE_SEQUENCING);
        return TFM_PLAT_ERR_PROVISIONING_INVALID_MESSAGE_SEQUENCING;
    }

    if (is_message_personalized(&blob->header)) {
#if defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
        if (!blob_soc_uid_matches(blob->header.soc_uid, sizeof(blob->header.soc_uid))) {
            FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_INVALID_BLOB_PERSONALIZATION);
            return TFM_PLAT_ERR_PROVISIONING_INVALID_BLOB_PERSONALIZATION;
        }
#else
        /* Cannot accept personalized blobs for OTP without SoC Area*/
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_INVALID_BLOB_PERSONALIZATION);
        return TFM_PLAT_ERR_PROVISIONING_INVALID_BLOB_PERSONALIZATION;
#endif /* RSE_OTP_HAS_SOC_AREA || RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER */

    } else {
#if RSE_CM_REQUIRES_PERSONALIZED_BLOBS
        if (lcs == LCM_LCS_CM) {
            FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_DERIVATION_CM_NOT_PERSONALIZED);
            return TFM_PLAT_ERR_PROVISIONING_DERIVATION_CM_NOT_PERSONALIZED;
        }
#endif
#ifdef RSE_DM_REQUIRES_PERSONALIZED_BLOBS
        if (lcs == LCM_LCS_DM) {
            FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_DERIVATION_DM_NOT_PERSONALIZED);
            return TFM_PLAT_ERR_PROVISIONING_DERIVATION_DM_NOT_PERSONALIZED;
        }
#endif
    }

    if (blob->header.code_size == 0) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_ZERO_CODE_SIZE);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_ZERO_CODE_SIZE;
    }

    if (provisioning_rotpk_is_non_rom(&blob->header) &&
        (provisioning_rotpk_get_non_rom_rotpk_config(&blob->header) ==
         RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_DM_ROTPK)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_BLOB_INVALID_DM_ROTPK_SIGNATURE);
        return TFM_PLAT_ERR_PROVISIONING_BLOB_INVALID_DM_ROTPK_SIGNATURE;
    }

    err = (enum tfm_plat_err_t)validate_and_unpack_message(&blob->header,
                                                           blob->code_and_data_and_secret_values,
                                                           msg_size,
                                                           (void *)PROVISIONING_BUNDLE_CODE_START,
                                                           PROVISIONING_BUNDLE_CODE_SIZE,
                                                           (void *)PROVISIONING_BUNDLE_DATA_START,
                                                           PROVISIONING_BUNDLE_DATA_SIZE,
                                                           (void *)PROVISIONING_BUNDLE_VALUES_START,
                                                           PROVISIONING_BUNDLE_VALUES_SIZE,
                                                           blob_ctx->setup_aes_key,
                                                           blob_ctx->get_rotpk);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        message_handling_status_report_error(PROVISIONING_REPORT_STEP_VALIDATE_BLOB, err);
        return err;
    }

    message_handling_status_report_continue(PROVISIONING_REPORT_STEP_VALIDATE_BLOB);

    err = run_blob((void *)PROVISIONING_BUNDLE_CODE_START, PROVISIONING_BUNDLE_CODE_SIZE);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t default_authenticated_plain_data_handler(const struct rse_provisioning_message_authenticated_plain_t *auth_plain,
                                                            size_t msg_size, const void *ctx)
{
    enum tfm_plat_err_t err;
    enum lcm_lcs_t lcs;
    enum lcm_error_t lcm_err;
    struct default_plain_data_handler_ctx_s plain_data_handler_ctx;
    enum rse_provisioning_auth_msg_non_rom_pk_type_config_t non_rom_config;

    struct default_blob_authenticated_data_handler_ctx_t *auth_plain_ctx =
        (struct default_blob_authenticated_data_handler_ctx_t *)ctx;

    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    err = is_message_valid_for_lcs(&auth_plain->header, lcs);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (is_message_chainloaded(&auth_plain->header) != auth_plain_ctx->message_is_chainloaded) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_INVALID_MESSAGE_SEQUENCING);
        return TFM_PLAT_ERR_PROVISIONING_INVALID_MESSAGE_SEQUENCING;
    }

    if ((auth_plain->header.code_size != 0) || (auth_plain->header.secret_values_size != 0)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_PLAIN_DATA_INVALID_SIZE);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_PLAIN_DATA_INVALID_SIZE;
    }

    if (!provisioning_rotpk_is_non_rom(&auth_plain->header)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_PLAIN_DATA_INVALID_ROTPK);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_PLAIN_DATA_INVALID_ROTPK;
    }

    non_rom_config = provisioning_rotpk_get_non_rom_rotpk_config(&auth_plain->header);
    if ((non_rom_config != RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_CM_ROTPK) &&
        (non_rom_config != RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_DM_ROTPK)) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_PLAIN_DATA_INVALID_NON_ROM_ROTPK);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_PLAIN_DATA_INVALID_NON_ROM_ROTPK;
    }

    err = (enum tfm_plat_err_t)validate_and_unpack_message(&auth_plain->header,
                                                           (uint8_t *)&auth_plain->plain_data,
                                                           msg_size,
                                                           NULL,
                                                           0,
                                                           (void *)PROVISIONING_BUNDLE_DATA_START,
                                                           PROVISIONING_BUNDLE_DATA_SIZE,
                                                           NULL,
                                                           0,
                                                           auth_plain_ctx->setup_aes_key,
                                                           auth_plain_ctx->get_rotpk);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        message_handling_status_report_error(PROVISIONING_REPORT_STEP_VALIDATE_AUTH_PLAIN_MESSAGE,
                                             err);
        return err;
    }

    message_handling_status_report_continue(PROVISIONING_REPORT_STEP_VALIDATE_AUTH_PLAIN_MESSAGE);

    /* Message has been successfully validated, we can now pass the (unpacked)
     * payload through to the default_plain_data_handler
     */
    plain_data_handler_ctx = (struct default_plain_data_handler_ctx_s) {
        .rotpk_revocation_ctx = {
            .authentication = (non_rom_config == RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_CM_ROTPK) ?
                              ROTPK_REVOCATION_AUTHENTICATION_CM_ROTPK : ROTPK_REVOCATION_AUTHENTICATION_DM_ROTPK,
        }
    };

    return default_plain_data_handler(
            (const struct rse_provisioning_message_plain_t *)PROVISIONING_BUNDLE_DATA_START,
            msg_size - sizeof(auth_plain->header), &plain_data_handler_ctx);
}
