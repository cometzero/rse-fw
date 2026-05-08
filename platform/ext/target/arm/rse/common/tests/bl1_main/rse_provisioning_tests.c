/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */


#include "rse_provisioning_tests.h"

#include <assert.h>
#include <string.h>

#include "test_framework_helpers.h"
#include "tfm_plat_defs.h"
#include "region_defs.h"
#include "rse_provisioning_message.h"
#include "rse_provisioning_message_handler.h"
#include "rse_provisioning_auth_message_handler.h"
#include "rse_provisioning_plain_data_handler.h"
#include "rse_provisioning_values.h"
#include "rse_provisioning_rotpk.h"
#include "rse_rotpk_policy.h"
#include "rse_otp_layout.h"
#include "rse_otp_dev.h"
#include "rse_kmu_keys.h"
#include "cc3xx_aes.h"
#include "cc3xx_opaque_keys.h"
#include "device_definition.h"
#include "tfm_plat_provisioning.h"
#include "bl1_crypto.h"
#include "cc3xx_drv.h"
#include "lcm_drv.h"
#include "psa/crypto.h"
#include "tfm_plat_nv_counters.h"
#include "tfm_utils.h"
#include "mldsa_crypto_psa.h"
#include "tfm_log.h"

#define TEST_ASSERT(cond, msg) \
    if (!(cond)) { \
        TEST_FAIL(msg); \
        return; \
    }

#define TEST_SETUP(x) TEST_ASSERT((x) == 0, "Test setup failed")
#define TEST_TEARDOWN(x) TEST_ASSERT((x) == 0, "Test teardown failed")

/* Arbitrary IV value */
#define IV_RANDOM_BYTES "\xDE\xAD\xBE\xEF\xEF\xBE\xAD\xDE"

/* Arbitrary distinct values for code, data and values */
#define CODE_RANDOM_BYTES "\x6D\xFF\x9A\x63\x16\x42\x78\xAC\x5E\xD1"
#define DATA_RANDOM_BYTES "\x56\xB6\x03\xD7\xD2\x8F\xA1\x4C\x37\x92"
#define VALUES_RANDOM_BYTES "\xF8\x0C\x28\x38\x38\xDD\x7A\x65\x9B\xC4"

/* Must fit the bytes and be multiple of 16 */
#define CODE_SIZE (32)
#define DATA_SIZE (32)
#define SECRET_VALUES_SIZE (32)
#define CODE_DATA_SECRET_VALUES_SIZE (CODE_SIZE + DATA_SIZE + SECRET_VALUES_SIZE)

/* Allocate enough size in the authenticated plain data test buffer to allow it
 * to be populated with the ROTPK revocation messages */
#define AUTH_PLAIN_MAX_DATA_SIZE (400)

static uint32_t blob_code_buffer[CODE_SIZE / sizeof(uint32_t)];
static uint32_t blob_data_buffer[DATA_SIZE / sizeof(uint32_t)];
static uint32_t blob_secret_values_buffer[SECRET_VALUES_SIZE / sizeof(uint32_t)];

/* These functions are part of the provisioning code. They are usually static
 * functions, but enabling the provisioning tests makes them non-static. Because
 * they're usually static, they are not included in any header, so in order to
 * have the definitions we need to manually define them here.
 */
bool message_needs_code_data_decryption(
    const struct rse_provisioning_authentication_header_t *header);
bool message_needs_secret_decryption(const struct rse_provisioning_authentication_header_t *header);
cc3xx_ec_curve_id_t bl1_curve_to_cc3xx_curve(enum tfm_bl1_ecdsa_curve_t bl1_curve);

int validate_and_unpack_message(const struct rse_provisioning_authentication_header_t *header,
                                const uint8_t *code_and_data_and_secret_values, size_t msg_size,
                                void *code_output, size_t code_output_size, void *data_output,
                                size_t data_output_size, void *values_output,
                                size_t values_output_size, setup_aes_key_func_t setup_aes_key,
                                get_rotpk_func_t get_rotpk);

enum tfm_plat_err_t get_asn1_from_raw_ec(const uint8_t *x, size_t x_size, const uint8_t *y,
                                         size_t y_size, enum tfm_bl1_ecdsa_curve_t curve_id,
                                         uint8_t *asn1_key, size_t asn1_key_size, size_t *len);

struct rse_provisioning_message_blob_with_data_t {
    struct rse_provisioning_message_blob_t blob;
    uint8_t __data[CODE_DATA_SECRET_VALUES_SIZE];
};

/* Make sure the compiler uses an expected alignment for the entire test blob */
static struct rse_provisioning_message_blob_with_data_t __test_blob_with_data __attribute__((aligned(4)));
static struct rse_provisioning_message_blob_t *const test_blob = &__test_blob_with_data.blob;

static struct rse_provisioning_gen_key_data_t public_key_data;


extern const struct rse_provisioning_gen_key_data_t cm_key_in_blob_data;
extern const struct rse_provisioning_gen_key_data_t dm_key_in_blob_data;

static struct kmu_key_export_config_t aes_key0_export_config = {
    .export_address = CC3XX_BASE_S + 0x400, /* CC3XX AES_KEY_0 register */
    .destination_port_write_delay = 0, /* No delay */
    .destination_port_address_increment = 0x01, /* Increment by 4 bytes with each write */
    .destination_port_data_width_code = KMU_DESTINATION_PORT_WIDTH_32_BITS, /* Write 32 bits with each write */
    .destination_port_data_writes_code = KMU_DESTINATION_PORT_WIDTH_8_WRITES, /* Perform 8 writes (total 256 bits) */
    .new_mask_for_next_key_writes = true,  /* refresh the masking */
    .write_mask_disable = false, /* Don't disable the masking */
};

static struct kmu_key_export_config_t aes_key1_export_config = {
    .export_address = CC3XX_BASE_S + 0x420, /* CC3XX AES_KEY_1 register */
    .destination_port_write_delay = 0, /* No delay */
    .destination_port_address_increment = 0x01, /* Increment by 4 bytes with each write */
    .destination_port_data_width_code = KMU_DESTINATION_PORT_WIDTH_32_BITS, /* Write 32 bits with each write */
    .destination_port_data_writes_code = KMU_DESTINATION_PORT_WIDTH_8_WRITES, /* Perform 8 writes (total 256 bits) */
    .new_mask_for_next_key_writes = true,  /* refresh the masking */
    .write_mask_disable = false, /* Don't disable the masking */
};

static struct kmu_key_export_config_t aes_128_key0_export_config = {
    .export_address = CC3XX_BASE_S + 0x400, /* CC3XX AES_KEY_0 register */
    .destination_port_write_delay = 0, /* No delay */
    .destination_port_address_increment = 0x01, /* Increment by 4 bytes with each write */
    .destination_port_data_width_code = KMU_DESTINATION_PORT_WIDTH_32_BITS, /* Write 32 bits with each write */
    .destination_port_data_writes_code = KMU_DESTINATION_PORT_WIDTH_4_WRITES, /* Perform 8 writes (total 256 bits) */
    .new_mask_for_next_key_writes = true,  /* refresh the masking */
    .write_mask_disable = false, /* Don't disable the masking */
};

extern const struct rse_provisioning_gen_key_data_t rom_private_key;

static const struct rse_provisioning_gen_key_data_t invalid_key = {0};

static union {
    struct rse_provisioning_message_authenticated_plain_t auth_plain;
    uint8_t
        __data[sizeof(struct rse_provisioning_authentication_header_t) + AUTH_PLAIN_MAX_DATA_SIZE];
} __auth_plain_with_data;

static struct rse_provisioning_message_authenticated_plain_t *const test_auth_plain =
    &__auth_plain_with_data.auth_plain;

static inline size_t get_blob_size(struct rse_provisioning_message_blob_t *blob)
{
    return sizeof(*blob) + blob->header.code_size + blob->header.data_size +
           blob->header.secret_values_size;
}

static inline size_t
get_auth_plain_size(struct rse_provisioning_message_authenticated_plain_t *auth_plain)
{
    return sizeof(auth_plain->header) + auth_plain->header.data_size;
}

static enum tfm_plat_err_t setup_random_key(enum rse_kmu_slot_id_t key)
{
    enum tfm_plat_err_t plat_err;
    enum kmu_error_t kmu_err;

    plat_err = setup_key_from_rng(key, &aes_key0_export_config, &aes_key1_export_config, true);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    kmu_err = kmu_set_key_locked(&KMU_DEV_S, key);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }

    kmu_err = kmu_set_key_locked(&KMU_DEV_S, key + 1);
    if (kmu_err != KMU_ERROR_NONE) {
        return (enum tfm_plat_err_t)kmu_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t set_tp_mode(void)
{
    volatile enum lcm_tp_mode_t tp_mode = LCM_TP_MODE_VIRGIN;
    enum lcm_error_t lcm_err;

    tp_mode = RSE_TP_MODE;

    lcm_err = lcm_set_tp_mode(&LCM_DEV_S, tp_mode);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t setup_correct_key(bool is_cm)
{
    static bool master_key_is_setup = false;
    enum tfm_plat_err_t err;
    uint8_t *label;
    uint8_t label_len;
    uint8_t context = 0;

    if (!master_key_is_setup) {
        if (is_cm) {
            label = (uint8_t *)"KMASTER_CM";
            label_len = sizeof("KMASTER_CM");
        } else {
            label = (uint8_t *)"KMASTER_DM";
            label_len = sizeof("KMASTER_DM");
        }

        err = rse_setup_master_key(label, label_len, &context, sizeof(context));
        if (err != TFM_PLAT_ERR_SUCCESS) {
            return err;
        }

        master_key_is_setup = true;
    }

    if (is_cm) {
        label = (uint8_t *)"KPROV_CM";
        label_len = sizeof("KPROV_CM");
    } else {
        label = (uint8_t *)"KPROV_DM";
        label_len = sizeof("KPROV_DM");
    }

    return rse_setup_provisioning_key(label, label_len, NULL, 0);
}

static enum tfm_plat_err_t aes_encrypt_sign_test_image(psa_algorithm_t alg,
                                                       enum rse_kmu_slot_id_t key,
                                                       struct rse_provisioning_message_blob_t *blob)
{
    size_t data_size_to_encrypt = 0;
    size_t data_size_to_auth = 0;
    uint8_t iv[AES_IV_LEN] = { 0 };
    const uint32_t authed_header_offset =
        offsetof(struct rse_provisioning_message_blob_t, header.metadata);
    const size_t authed_header_size =
        offsetof(struct rse_provisioning_message_blob_t, code_and_data_and_secret_values) -
        authed_header_offset;
    const size_t actual_blob_size = get_blob_size(blob);
    bool encrypt_code_data = false, encrypt_secret = false;
    psa_status_t status;
    psa_key_id_t psa_key_id;
    psa_aead_operation_t operation = psa_aead_operation_init();

    /* All sizes must be multiples of 16 bytes */
    assert(((blob->header.code_size % 16) == 0) && ((blob->header.data_size % 16) == 0) &&
           ((blob->header.secret_values_size % 16) == 0));

    memcpy(iv, (uint8_t *)blob->header.iv, sizeof(blob->header.iv));

    if (message_needs_code_data_decryption(&blob->header)) {
        data_size_to_encrypt += blob->header.code_size;
        data_size_to_encrypt += blob->header.data_size;
        encrypt_code_data = true;
    }

    if (message_needs_secret_decryption(&blob->header)) {
        data_size_to_encrypt += blob->header.secret_values_size;
        encrypt_secret = true;
    }

    if (encrypt_code_data && !encrypt_secret) {
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_DECRYPTION_CONFIG;
    }

    data_size_to_auth = actual_blob_size - data_size_to_encrypt - authed_header_offset;

    if ((alg == PSA_ALG_CCM) || (data_size_to_encrypt != 0)) {
        status = cc3xx_get_opaque_key(key, &psa_key_id);
        if (status != PSA_SUCCESS) {
            return (enum tfm_plat_err_t)status;
        }

        status = psa_aead_encrypt_setup(&operation, psa_key_id, alg);
        if (status != PSA_SUCCESS) {
            goto psa_abort;
        }

        status = psa_aead_set_lengths(&operation, data_size_to_auth, data_size_to_encrypt);
        if (status != PSA_SUCCESS) {
            goto psa_abort;
        }

        status = psa_aead_set_nonce(&operation, iv,
                                    (alg == PSA_ALG_CCM) ? 8 : AES_IV_LEN);
        if (status != PSA_SUCCESS) {
            goto psa_abort;
        }

        status = psa_aead_update_ad(&operation, ((uint8_t *)blob) + authed_header_offset,
                                    authed_header_size);
        if (status != PSA_SUCCESS) {
            goto psa_abort;
        }
    }

    if (encrypt_code_data && encrypt_secret) {
        size_t plaintext_size = blob->header.code_size + blob->header.data_size +
                                blob->header.secret_values_size;
        size_t output_length = 0;

        status = psa_aead_update(&operation, blob->code_and_data_and_secret_values,
                                 plaintext_size, blob->code_and_data_and_secret_values,
                                 plaintext_size, &output_length);
        if (status != PSA_SUCCESS) {
            goto psa_abort;
        }

        (void)output_length;
    } else if (!encrypt_code_data && encrypt_secret) {
        uint8_t *secret_values = blob->code_and_data_and_secret_values + blob->header.code_size +
                                 blob->header.data_size;
        size_t output_length = 0;

        status = psa_aead_update_ad(&operation, blob->code_and_data_and_secret_values,
                                    blob->header.code_size + blob->header.data_size);
        if (status != PSA_SUCCESS) {
            goto psa_abort;
        }

        status = psa_aead_update(&operation, secret_values, blob->header.secret_values_size,
                                 secret_values, blob->header.secret_values_size,
                                 &output_length);
        if (status != PSA_SUCCESS) {
            goto psa_abort;
        }

        (void)output_length;
    } else if (!encrypt_code_data && !encrypt_secret) {
        if (alg == PSA_ALG_CCM) {
            status = psa_aead_update_ad(&operation, blob->code_and_data_and_secret_values,
                                        blob->header.code_size + blob->header.data_size +
                                        blob->header.secret_values_size);
            if (status != PSA_SUCCESS) {
                goto psa_abort;
            }
        }
    }

    if ((alg == PSA_ALG_CCM) || (data_size_to_encrypt != 0)) {
        size_t dummy = 0;
        size_t tag_length = 0;

        status = psa_aead_finish(&operation, NULL, 0, &dummy,
                                 blob->header.signature, sizeof(blob->header.signature),
                                 &tag_length);
        if (status != PSA_SUCCESS) {
            goto psa_abort;
        }

        if (alg == PSA_ALG_CCM) {
            if (tag_length != AES_TAG_MAX_LEN) {
                return TFM_PLAT_ERR_SYSTEM_ERR;
            }

            blob->header.signature_size = tag_length;
        }
    }

    return TFM_PLAT_ERR_SUCCESS;

psa_abort:
    (void)psa_aead_abort(&operation);
    return (enum tfm_plat_err_t)status;
}

#ifdef RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES
static enum tfm_plat_err_t hash_test_image(struct rse_provisioning_authentication_header_t *header,
                                           uint8_t *hash, size_t *hash_size)
{
    const uint32_t authed_header_offset =
        offsetof(struct rse_provisioning_message_blob_t, header.metadata);
    const size_t authed_header_size =
        offsetof(struct rse_provisioning_message_blob_t, code_and_data_and_secret_values) -
        authed_header_offset;
    psa_status_t status;

    status = psa_hash_compute(
        (psa_algorithm_t)RSE_PROVISIONING_HASH_ALG, (uint8_t *)header + authed_header_offset,
        authed_header_size + header->code_size + header->data_size + header->secret_values_size,
        hash, RSE_PROVISIONING_HASH_SIZE, hash_size);
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }

    return TFM_PLAT_ERR_SUCCESS;
}
#endif

static enum tfm_plat_err_t
sign_test_image(struct rse_provisioning_authentication_header_t *header,
                      const uint32_t *private_key, size_t private_key_size)
{
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
    const uint32_t authed_header_offset =
        offsetof(struct rse_provisioning_message_blob_t, header.metadata);
    const size_t authed_header_size =
        offsetof(struct rse_provisioning_message_blob_t, code_and_data_and_secret_values) -
        authed_header_offset;
    int rc;
    size_t signature_size = header->signature_size;

    rc = mldsa_crypto_sign((const uint8_t *)private_key,
                           (uint8_t *)header + authed_header_offset,
                           authed_header_size + header->code_size + header->data_size +
                               header->secret_values_size,
                           header->signature, (size_t *)&signature_size);
    header->signature_size = signature_size;
    if (rc != 0) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }
    return TFM_PLAT_ERR_SUCCESS;
#else
   enum tfm_plat_err_t err;
    cc3xx_err_t cc_err;
    uint32_t hash[RSE_PROVISIONING_HASH_SIZE / sizeof(uint32_t)];
    size_t hash_size, point_size, r_size, s_size;

    err = hash_test_image(header, (uint8_t *)hash, &hash_size);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    point_size = cc3xx_lowlevel_ec_get_modulus_size_from_curve(bl1_curve_to_cc3xx_curve(RSE_PROVISIONING_CURVE));
    header->signature_size = point_size * 2;

    cc_err = cc3xx_lowlevel_ecdsa_sign(bl1_curve_to_cc3xx_curve(RSE_PROVISIONING_CURVE),
                                       private_key, private_key_size, hash, hash_size,
                                       (uint32_t *)header->signature, point_size, &r_size,
                                       (uint32_t *)(header->signature + point_size), point_size,
                                       &s_size);
    if (cc_err != CC3XX_ERR_SUCCESS) {
        return (enum tfm_plat_err_t)cc_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
#endif

}

#ifdef RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES
static enum tfm_plat_err_t ecdsa_generate_public_private_key_pair(
    uint32_t *private_key, size_t private_key_len, size_t *private_key_size, uint32_t *public_key_x,
    size_t public_key_x_len, size_t *public_key_x_size, uint32_t *public_key_y,
    size_t public_key_y_len, size_t *public_key_y_size)
{
    cc3xx_err_t cc_err;

    cc_err = cc3xx_lowlevel_ecdsa_genkey(bl1_curve_to_cc3xx_curve(RSE_PROVISIONING_CURVE),
                                         private_key, private_key_len, private_key_size);
    if (cc_err != CC3XX_ERR_SUCCESS) {
        return (enum tfm_plat_err_t)cc_err;
    }

    cc_err = cc3xx_lowlevel_ecdsa_getpub(bl1_curve_to_cc3xx_curve(RSE_PROVISIONING_CURVE),
                                         private_key, private_key_len,
                                         public_key_x, public_key_x_len, public_key_x_size,
                                         public_key_y, public_key_y_len, public_key_y_size);
    if (cc_err != CC3XX_ERR_SUCCESS) {
        return (enum tfm_plat_err_t)cc_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}
#endif

static enum tfm_plat_err_t
initialise_key_data(struct rse_provisioning_gen_key_data_t *data)
{
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
    int rc;

    rc = mldsa_generate_keypair(data->public_key_bytes, data->private_key_bytes);
    if (rc != 0) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    data->public_key_len = RSE_PROVISIONING_PUB_KEY_MAX_SIZE;
    data->private_key_len = RSE_PROVISIONING_PRIV_KEY_MAX_SIZE;

    return TFM_PLAT_ERR_SUCCESS;
#else
return ecdsa_generate_public_private_key_pair(
        data->private_key, sizeof(data->private_key), &data->private_key_len, data->public_key_x,
        sizeof(data->public_key_x), &data->public_key_x_len, data->public_key_y,
        sizeof(data->public_key_y), &data->public_key_y_len);
#endif
}

static enum tfm_plat_err_t
encrypt_then_sign_test_image(const uint32_t *private_key, size_t private_key_len,
                                   enum rse_kmu_slot_id_t key,
                                   struct rse_provisioning_message_blob_t *blob)
{
    enum tfm_plat_err_t err;

    err = aes_encrypt_sign_test_image(PSA_ALG_CTR, key, blob);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    return sign_test_image(&blob->header, private_key, private_key_len);
}

static void
__init_test_image(struct rse_provisioning_authentication_header_t *header,
                  enum rse_provisioning_auth_msg_signature_config_t signature_config,
                  enum rse_provisioning_auth_msg_non_rom_pk_type_config_t non_rom_pk_config,
                  size_t code_size, size_t data_size, size_t secret_size, bool encrypt_code_data,
                  bool encrypt_secret)
{
    enum rse_provisioning_auth_msg_code_and_data_decryption_config_t code_data_encrypt_config;
    enum rse_provisioning_auth_msg_secret_values_decryption_config_t secret_encrypt_config;

    header->metadata = 0;

    code_data_encrypt_config = encrypt_code_data ? RSE_PROVISIONING_AUTH_MSG_CODE_DATA_DECRYPTION_AES :
                                                   RSE_PROVISIONING_AUTH_MSG_CODE_DATA_DECRYPTION_NONE;
    header->metadata |=
        (code_data_encrypt_config & RSE_PROVISIONING_AUTH_MSG_DETAILS_CODE_DATA_DECRYPTION_MASK)
        << RSE_PROVISIONING_AUTH_MSG_DETAILS_CODE_DATA_DECRYPTION_OFFSET;
    secret_encrypt_config = encrypt_secret ? RSE_PROVISIONING_AUTH_MSG_SECRET_VALUES_DECRYPTION_AES :
                                             RSE_PROVISIONING_AUTH_MSG_SECRET_VALUES_DECRYPTION_BY_MESSAGE;
    header->metadata |=
        (secret_encrypt_config & RSE_PROVISIONING_AUTH_MSG_DETAILS_SECRET_VALUES_DECRYPTION_MASK)
        << RSE_PROVISIONING_AUTH_MSG_DETAILS_SECRET_VALUES_DECRYPTION_OFFSET;

    header->metadata |= (signature_config & RSE_PROVISIONING_AUTH_MSG_DETAILS_SIGNATURE_MASK)
                        << RSE_PROVISIONING_AUTH_MSG_DETAILS_SIGNATURE_OFFSET;

    if (signature_config == RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM) {
        /* No need to set ROTPK_NUMBER as always assume we are using 0 */
        header->metadata |=
            (non_rom_pk_config & RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_MASK)
            << RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_OFFSET;
    }

    header->code_size = code_size;
    header->data_size = data_size;
    header->secret_values_size = secret_size;

    memcpy(header->iv, IV_RANDOM_BYTES, sizeof(header->iv));
}

static void init_test_image(struct rse_provisioning_message_blob_t *blob,
                            enum rse_provisioning_auth_msg_signature_config_t signature_config,
                            size_t code_size, size_t data_size, size_t secret_size,
                            bool encrypt_code_data, bool encrypt_secret)
{
    return __init_test_image(&blob->header, signature_config,
                             RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_CM_ROTPK, code_size,
                             data_size, secret_size, encrypt_code_data, encrypt_secret);
}

#ifdef RSE_ROTPK_REVOCATION
static void
init_test_auth_plain(struct rse_provisioning_message_authenticated_plain_t *auth_plain,
                     enum rse_provisioning_auth_msg_signature_config_t signature_config,
                     enum rse_provisioning_auth_msg_non_rom_pk_type_config_t non_rom_pk_config,
                     size_t data_size)
{
    return __init_test_image(&auth_plain->header, signature_config, non_rom_pk_config, 0, data_size,
                             0, false, false);
}
#endif /* RSE_ROTPK_REVOCATION */

static enum tfm_plat_err_t test_teardown(enum rse_kmu_slot_id_t key, void *test_buffer)
{
    enum kmu_error_t kmu_err;

    if (test_buffer == test_blob) {
        memset(test_buffer, 0, sizeof(__test_blob_with_data));
    } else if (test_buffer == test_auth_plain) {
        memset(test_buffer, 0, sizeof(__auth_plain_with_data));
    } else {
        assert(test_buffer == NULL);
    }

    if (key != 0) {
        kmu_err = kmu_set_slot_invalid(&KMU_DEV_S, key);
        if (kmu_err != KMU_ERROR_NONE) {
            return (enum tfm_plat_err_t)kmu_err;
        }

        kmu_err = kmu_set_slot_invalid(&KMU_DEV_S, key + 1);
        if (kmu_err != KMU_ERROR_NONE) {
            return (enum tfm_plat_err_t)kmu_err;
        }
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t
setup_provisioning_aes_key(const struct rse_provisioning_authentication_header_t *header,
                           uint32_t *key_id)
{
    /* Key setup in setup_random_key */
    *key_id = RSE_KMU_SLOT_PROVISIONING_KEY;

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t
get_global_public_key(const struct rse_provisioning_authentication_header_t *header,
                      struct rse_provisioning_public_key_t *public_key,
                      bool *used_zero_security_rotpk)
{
    (void)header;
    *used_zero_security_rotpk = false;
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
    public_key->public_key = public_key_data.public_key;
    public_key->public_key_size = public_key_data.public_key_len;
#else
    public_key->public_key_x = public_key_data.public_key_x;
    public_key->public_key_x_size = public_key_data.public_key_x_len;
    public_key->public_key_y = public_key_data.public_key_y;
    public_key->public_key_y_size = public_key_data.public_key_y_len;
#endif
    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t
init_test_image_sign_random_key(struct rse_provisioning_message_blob_t *blob,
                                struct rse_provisioning_gen_key_data_t *key_data,
                                enum rse_provisioning_auth_msg_signature_config_t signature_config,
                                size_t code_size, size_t data_size, size_t secret_size,
                                bool encrypt_code_data, bool encrypt_secret)
{
    enum tfm_plat_err_t err;

    init_test_image(blob, signature_config, code_size, data_size, secret_size, encrypt_code_data,
                    encrypt_secret);

    memcpy(blob->code_and_data_and_secret_values, CODE_RANDOM_BYTES, sizeof(CODE_RANDOM_BYTES) - 1);
    memcpy(blob->code_and_data_and_secret_values + blob->header.code_size, DATA_RANDOM_BYTES,
           sizeof(DATA_RANDOM_BYTES) - 1);
    memcpy(blob->code_and_data_and_secret_values + blob->header.code_size + blob->header.data_size,
           VALUES_RANDOM_BYTES, sizeof(VALUES_RANDOM_BYTES) - 1);

    err = setup_random_key(RSE_KMU_SLOT_PROVISIONING_KEY);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    switch (signature_config) {
    case RSE_PROVISIONING_AUTH_MSG_SIGNATURE_KRTL_DERIVATIVE:
        return aes_encrypt_sign_test_image(PSA_ALG_CCM, RSE_KMU_SLOT_PROVISIONING_KEY, blob);
    case RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_IN_ROM:
    case RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM:
        return encrypt_then_sign_test_image(key_data->private_key,
                                            key_data->private_key_len,
                                            RSE_KMU_SLOT_PROVISIONING_KEY, blob);
    default:
        return TFM_PLAT_ERR_PROVISIONING_SIGNATURE_TYPE_NOT_SUPPORTED;
    }
}

void rse_bl1_provisioning_test_0001(struct test_result_t *ret)
{
    enum tfm_plat_err_t plat_err;
    bool code_data_encrypted[] = { false, true };

    enum rse_provisioning_auth_msg_signature_config_t signature_config[] = {
        RSE_PROVISIONING_AUTH_MSG_SIGNATURE_KRTL_DERIVATIVE,
        RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_IN_ROM,
    };

    TEST_SETUP(initialise_key_data(&public_key_data));

    for (int encryption_idx = 0; encryption_idx < ARRAY_SIZE(code_data_encrypted);
         encryption_idx++) {
        for (int signature_idx = 0; signature_idx < ARRAY_SIZE(signature_config); signature_idx++) {
            TEST_LOG(" > signature validation test %s %s:\r\n",
                     signature_config[signature_idx] ==
                             RSE_PROVISIONING_AUTH_MSG_SIGNATURE_KRTL_DERIVATIVE ? "AES" : SIGNATURE_ALGO_STR,
                     code_data_encrypted[encryption_idx] ? "encrypted" : "not encrypted");
            TEST_SETUP(init_test_image_sign_random_key(test_blob, &public_key_data,
                                                       signature_config[signature_idx], CODE_SIZE, DATA_SIZE, SECRET_VALUES_SIZE,
                                                       code_data_encrypted[encryption_idx], true));
            plat_err = validate_and_unpack_message(&test_blob->header,
                     test_blob->code_and_data_and_secret_values, get_blob_size(test_blob),
                     (void *)blob_code_buffer, sizeof(blob_code_buffer),
                     (void *)blob_data_buffer, sizeof(blob_data_buffer),
                     (void *)blob_secret_values_buffer, sizeof(blob_secret_values_buffer),
                     setup_provisioning_aes_key, get_global_public_key);

            TEST_ASSERT(plat_err == 0, "Signature validation failed\r\n");

            TEST_TEARDOWN(test_teardown(RSE_KMU_SLOT_PROVISIONING_KEY, test_blob));
        }
    }

    ret->val = TEST_PASSED;
    return;
}

void rse_bl1_provisioning_test_0002(struct test_result_t *ret)
{
    enum tfm_plat_err_t plat_err;
    uint8_t *corruption_ptrs[] = {
        (uint8_t *)&test_blob->header.metadata,
        (uint8_t *)&test_blob->header.purpose,
        (uint8_t *)&test_blob->header.version,
        (uint8_t *)&test_blob->header.iv,
        (uint8_t *)&test_blob->header.code_size,
        (uint8_t *)&test_blob->header.data_size,
        (uint8_t *)&test_blob->header.secret_values_size,
        (uint8_t *)test_blob->code_and_data_and_secret_values,
        (uint8_t *)(test_blob->code_and_data_and_secret_values + CODE_SIZE),
        (uint8_t *)(test_blob->code_and_data_and_secret_values + CODE_SIZE + DATA_SIZE),
    };

    enum rse_provisioning_auth_msg_signature_config_t signature_config[] = {
        RSE_PROVISIONING_AUTH_MSG_SIGNATURE_KRTL_DERIVATIVE,
        RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_IN_ROM,
    };

    TEST_SETUP(initialise_key_data(&public_key_data));

    for (int idx = 0; idx < ARRAY_SIZE(corruption_ptrs); idx++) {
        for (int signature_idx = 0; signature_idx < ARRAY_SIZE(signature_config); signature_idx++) {
            size_t original_msg_size;

            TEST_SETUP(init_test_image_sign_random_key(test_blob, &public_key_data,
                                                       signature_config[signature_idx], CODE_SIZE,
                                                       DATA_SIZE, SECRET_VALUES_SIZE, false, true));

            original_msg_size = get_blob_size(test_blob);

            *(uint32_t *)corruption_ptrs[idx] ^= 0xDEADBEEF;

            TEST_LOG(" > %s signature: testing corruption at offset %d (%d of %d):\r\n",
                     signature_config[signature_idx] ==
                             RSE_PROVISIONING_AUTH_MSG_SIGNATURE_KRTL_DERIVATIVE ? "AES" : SIGNATURE_ALGO_STR,
                     (uintptr_t)corruption_ptrs[idx] - (uintptr_t)&test_blob, idx + 1,
                     ARRAY_SIZE(corruption_ptrs));

            plat_err = validate_and_unpack_message(&test_blob->header,
                                                   test_blob->code_and_data_and_secret_values,
                                                   original_msg_size,
                                                   (void *)blob_code_buffer, sizeof(blob_code_buffer),
                                                   (void *)blob_data_buffer, sizeof(blob_data_buffer),
                                                   (void *)blob_secret_values_buffer,
                                                   sizeof(blob_secret_values_buffer),
                                                   setup_provisioning_aes_key,
                                                   get_global_public_key);

            TEST_ASSERT(plat_err != 0,
                        "Signature validation succeeded when it should have failed\r\n");

            TEST_TEARDOWN(test_teardown(RSE_KMU_SLOT_PROVISIONING_KEY, test_blob));
        }
    }

    ret->val = TEST_PASSED;
    return;
}

static const enum rse_kmu_slot_id_t invalid_kmu_keys[] = {
    26, /* Size mismatch */
    28, /* Not locked */
    _RSE_KMU_AEAD_RESERVED_SLOT_PROVISIONING_KEY, /* No valid AEAD key in next slot */
    (enum rse_kmu_slot_id_t)KMU_HW_SLOT_GUK, /* Can't use HW keys for AEAD */
    30, /* Not set up at all */
};

static enum tfm_plat_err_t
setup_invalid_aes_key(const struct rse_provisioning_authentication_header_t *blob, uint32_t *key_id)
{
    static size_t counter;

    *key_id = invalid_kmu_keys[counter++];

    return TFM_PLAT_ERR_SUCCESS;
}

void rse_bl1_provisioning_test_0003(struct test_result_t *ret)
{
    volatile uint32_t *slot_ptr;
    size_t slot_size;

    TEST_SETUP(setup_key_from_rng(invalid_kmu_keys[0], &aes_128_key0_export_config,
                                  &aes_key1_export_config, true));
    TEST_SETUP(kmu_get_key_buffer_ptr(&KMU_DEV_S, invalid_kmu_keys[0], &slot_ptr, &slot_size));
    for (int idx = slot_size / sizeof(uint32_t); idx < 8; idx++) {
        slot_ptr[idx] = 0xDEADBEEF;
    }

    TEST_SETUP(setup_key_from_rng(invalid_kmu_keys[1], &aes_key0_export_config,
                                  &aes_key1_export_config, true));
    TEST_SETUP(kmu_set_key_locked(&KMU_DEV_S, invalid_kmu_keys[1]));

    TEST_SETUP(init_test_image_sign_random_key(
        test_blob, NULL, RSE_PROVISIONING_AUTH_MSG_SIGNATURE_KRTL_DERIVATIVE, CODE_SIZE, DATA_SIZE, SECRET_VALUES_SIZE, false, true));

    for (int idx = 0; idx < ARRAY_SIZE(invalid_kmu_keys); idx++) {
        psa_status_t status;
        int rc;

        TEST_LOG(" > testing invalid key %d (%d of %d):\r\n", invalid_kmu_keys[idx], idx + 1,
                 ARRAY_SIZE(invalid_kmu_keys));

        rc = validate_and_unpack_message(&test_blob->header,
                                         test_blob->code_and_data_and_secret_values,
                                         get_blob_size(test_blob),
                                         (void *)blob_code_buffer, sizeof(blob_code_buffer),
                                         (void *)blob_data_buffer, sizeof(blob_data_buffer),
                                         (void *)blob_secret_values_buffer,
                                         sizeof(blob_secret_values_buffer),
                                         setup_invalid_aes_key, NULL);

        status = (psa_status_t)rc;
        TEST_ASSERT(((status == PSA_ERROR_INVALID_ARGUMENT) ||
                     (status == TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_AEAD_UPDATE_HEADER_AD_FAILED) ||
                     (status == TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_AEAD_VERIFY_FAILED)),
                    "Key loading succeeded when it should have failed\r\n");

        TEST_TEARDOWN(test_teardown(invalid_kmu_keys[idx], NULL));
    }

    TEST_TEARDOWN(test_teardown(RSE_KMU_SLOT_PROVISIONING_KEY, test_blob));

    ret->val = TEST_PASSED;
    return;
}

static const struct rse_provisioning_gen_key_data_t *invalid_keys[2];


enum tfm_plat_err_t
get_invalid_public_key(const struct rse_provisioning_authentication_header_t *blob,
                       struct rse_provisioning_public_key_t *public_key,
                       bool *used_zero_security_rotpk)
{
    static size_t counter;
    struct rse_provisioning_gen_key_data_t *key_data =
        (struct rse_provisioning_gen_key_data_t *)invalid_keys[counter++];

    (void)blob;
    *used_zero_security_rotpk = false;
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
    public_key->public_key = key_data->public_key;
    public_key->public_key_size = key_data->public_key_len;
#else
    public_key->public_key_x = key_data->public_key_x;
    public_key->public_key_x_size = key_data->public_key_x_len;
    public_key->public_key_y = key_data->public_key_y;
    public_key->public_key_y_size = key_data->public_key_y_len;
#endif

    return TFM_PLAT_ERR_SUCCESS;
}

void rse_bl1_provisioning_test_0004(struct test_result_t *ret)
{
    enum tfm_plat_err_t plat_err;

    /* Not setup at all */
    invalid_keys[0] = &invalid_key;
    /* Setup to valid but different key */
    invalid_keys[1] = &cm_key_in_blob_data;

    TEST_SETUP(initialise_key_data(&public_key_data));

    TEST_SETUP(init_test_image_sign_random_key(test_blob, &public_key_data,
                                               RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_IN_ROM, CODE_SIZE, DATA_SIZE,
                                               SECRET_VALUES_SIZE, false, true));

    for (int idx = 0; idx < ARRAY_SIZE(invalid_keys); idx++) {
        TEST_LOG(" > testing invalid key %d (%d of %d):\r\n", invalid_keys[idx], idx + 1,
                 ARRAY_SIZE(invalid_keys));
        plat_err = validate_and_unpack_message(&test_blob->header,
                 test_blob->code_and_data_and_secret_values, get_blob_size(test_blob),
                 (void *)blob_code_buffer, sizeof(blob_code_buffer),
                 (void *)blob_data_buffer, sizeof(blob_data_buffer),
                 (void *)blob_secret_values_buffer, sizeof(blob_secret_values_buffer),
                 setup_provisioning_aes_key, get_invalid_public_key);

        TEST_ASSERT(plat_err != TFM_PLAT_ERR_SUCCESS,
                    "Signature check succeeded when it should have failed\r\n");
    }

    TEST_TEARDOWN(test_teardown(RSE_KMU_SLOT_PROVISIONING_KEY, test_blob));

    ret->val = TEST_PASSED;
    return;
}

void rse_bl1_provisioning_test_0005(struct test_result_t *ret)
{
    bool provisioning_is_required_expected;
    enum lcm_lcs_t lcs;
    bool provisioning_required;
    enum tfm_plat_err_t err;

    TEST_SETUP(lcm_get_lcs(&LCM_DEV_S, &lcs));

    switch(lcs) {
        case LCM_LCS_CM:
            provisioning_is_required_expected = true;
            break;
        case LCM_LCS_DM:
            provisioning_is_required_expected = true;
            break;
        case LCM_LCS_SE:
            provisioning_is_required_expected = false;
            break;
        case LCM_LCS_RMA:
            provisioning_is_required_expected = false;
            break;
        case LCM_LCS_INVALID:
            provisioning_is_required_expected = false;
            break;
        default:
            TEST_FAIL("Invalid LCS");
            return;
    }

    err = tfm_plat_provisioning_is_required(&provisioning_required);

    TEST_ASSERT(err == TFM_PLAT_ERR_SUCCESS,
                "Failed to request if provisioning is required");

    TEST_ASSERT(provisioning_required == provisioning_is_required_expected,
                "Provisioning requirements check failed");

    ret->val = TEST_PASSED;
    return;
}

void rse_bl1_provisioning_test_0101(struct test_result_t *ret)
{
    TEST_ASSERT(set_tp_mode() != TFM_PLAT_ERR_SUCCESS,
                "TP mode set should fail when not in CM");

    ret->val = TEST_PASSED;
    return;
}

void rse_bl1_provisioning_test_0201(struct test_result_t *ret)
{
    TEST_ASSERT(setup_correct_key(true) == TFM_PLAT_ERR_SUCCESS,
                "CM Key derivation should work in secure provisioning mode");
    TEST_TEARDOWN(test_teardown(RSE_KMU_SLOT_PROVISIONING_KEY, NULL));

    TEST_ASSERT(setup_correct_key(false) == TFM_PLAT_ERR_SUCCESS,
                "DM Key derivation should work in secure provisioning mode");
    TEST_TEARDOWN(test_teardown(RSE_KMU_SLOT_PROVISIONING_KEY, NULL));

    ret->val = TEST_PASSED;
    return;
}

void rse_bl1_provisioning_test_0202(struct test_result_t *ret)
{
    TEST_ASSERT(setup_correct_key(true) != TFM_PLAT_ERR_SUCCESS,
                "CM Key derivation should not be possible outside of secure provisioning mode");

    TEST_ASSERT(setup_correct_key(false) != TFM_PLAT_ERR_SUCCESS,
                "DM Key derivation should not be possible outside of secure provisioning mode");

    ret->val = TEST_PASSED;
    return;
}

static void
__setup_message_with_provisioning_config(struct rse_provisioning_authentication_header_t *header,
                                         enum lcm_tp_mode_t tp_mode, enum lcm_lcs_t *valid_lcs,
                                         size_t num_lcs, bool sp_required)
{
    enum rse_provisioning_auth_msg_required_tp_mode_config_t tp_mode_config;
    enum rse_provisioning_auth_msg_valid_lcs_mask_t lcs_mask = 0;
    enum rse_provisioning_auth_msg_required_sp_mode_config_t sp_mode_config;

    header->purpose = 0;

    switch (tp_mode) {
    case LCM_TP_MODE_VIRGIN:
        tp_mode_config = RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_VIRGIN;
        break;
    case LCM_TP_MODE_PCI:
        tp_mode_config = RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_PCI;
        break;
    case LCM_TP_MODE_TCI:
        tp_mode_config = RSE_PROVISIONING_AUTH_MSG_REQUIRES_TP_MODE_TCI;
        break;
    default:
        tp_mode_config = 0;
        break;
    }

    header->purpose |= (tp_mode_config & RSE_PROVISIONING_AUTH_MSG_PURPOSE_TP_MODE_MASK)
                       << RSE_PROVISIONING_AUTH_MSG_PURPOSE_TP_MODE_OFFSET;

    for (unsigned i = 0; i < num_lcs; i++) {
        switch (valid_lcs[i]) {
        case LCM_LCS_CM:
            lcs_mask |= RSE_PROVISIONING_AUTH_MSG_VALID_IN_CM_LCS;
            break;
        case LCM_LCS_DM:
            lcs_mask |= RSE_PROVISIONING_AUTH_MSG_VALID_IN_DM_LCS;
            break;
        case LCM_LCS_SE:
            lcs_mask |= RSE_PROVISIONING_AUTH_MSG_VALID_IN_SE_LCS;
            break;
        case LCM_LCS_RMA:
            lcs_mask |= RSE_PROVISIONING_AUTH_MSG_VALID_IN_RMA_LCS;
            break;
        default:
            break;
        }
    }

    header->purpose |= (lcs_mask & RSE_PROVISIONING_AUTH_MSG_PURPOSE_LCS_MASK_MASK)
                       << RSE_PROVISIONING_AUTH_MSG_PURPOSE_LCS_MASK_OFFSET;

    sp_mode_config = sp_required ? RSE_PROVISIONING_AUTH_MSG_REQUIRES_SP_MODE_ENABLED :
                                   RSE_PROVISIONING_AUTH_MSG_REQUIRES_SP_MODE_DISABLED;
    header->purpose |= (sp_mode_config & RSE_PROVISIONING_AUTH_MSG_PURPOSE_SP_MODE_MASK)
                       << RSE_PROVISIONING_AUTH_MSG_PURPOSE_SP_MODE_OFFSET;
}

static void setup_auth_message_with_provisioning_config(
    struct rse_provisioning_message_authenticated_plain_t *auth_message, enum lcm_lcs_t *valid_lcs,
    size_t num_lcs)
{
    return __setup_message_with_provisioning_config(&auth_message->header, 0, valid_lcs, num_lcs,
                                                    false);
}

static void setup_blob_with_provisioning_config(struct rse_provisioning_message_blob_t *blob,
                                                enum lcm_tp_mode_t tp_mode,
                                                enum lcm_lcs_t *valid_lcs, size_t num_lcs,
                                                bool sp_required)
{
    return __setup_message_with_provisioning_config(&blob->header, tp_mode, valid_lcs, num_lcs,
                                                    sp_required);
}

static enum tfm_plat_err_t
provision_auth_plain_data(struct rse_provisioning_message_authenticated_plain_t *auth_plain)
{
    size_t auth_plain_size;
    static union {
        struct rse_provisioning_message_t message;
        uint8_t __data[sizeof(struct rse_provisioning_message_t) -
                       sizeof(struct rse_provisioning_message_plain_t) + AUTH_PLAIN_MAX_DATA_SIZE];
    } message_with_data;
    struct default_blob_authenticated_data_handler_ctx_t ctx;
    struct provisioning_message_handler_config config;
    struct rse_provisioning_message_t *message = &message_with_data.message;

    auth_plain_size = get_auth_plain_size(auth_plain);

    message->header.type = RSE_PROVISIONING_MESSAGE_TYPE_AUTHENTICATED_PLAIN_DATA;
    message->header.data_length = auth_plain_size;
    memcpy(&message->authenticated_plain, auth_plain, auth_plain_size);

    ctx.message_is_chainloaded = false;
    ctx.setup_aes_key = setup_provisioning_aes_key;
    ctx.get_rotpk = provisioning_rotpk_get;

    config.authenticated_plain_data_handler = default_authenticated_plain_data_handler;

    return handle_provisioning_message(message, sizeof(message->header) + auth_plain_size, &config,
                                       &ctx);
}

static enum tfm_plat_err_t provision_blob(struct rse_provisioning_message_blob_t *blob)
{
    size_t blob_size;
    static struct {
        struct rse_provisioning_message_t message;
        uint8_t __data[CODE_DATA_SECRET_VALUES_SIZE];
    } message_with_data;
    struct default_blob_authenticated_data_handler_ctx_t ctx;
    struct provisioning_message_handler_config config;
    struct rse_provisioning_message_t *message = &message_with_data.message;

    blob_size = get_blob_size(blob);

    message->header.type = RSE_PROVISIONING_MESSAGE_TYPE_BLOB;
    message->header.data_length = blob_size;
    memcpy(&message->blob, blob, blob_size);

    ctx.message_is_chainloaded = false;
    ctx.setup_aes_key = setup_provisioning_aes_key;
    ctx.get_rotpk = provisioning_rotpk_get;

    config.blob_handler = default_blob_handler;

    return handle_provisioning_message(message, sizeof(message->header) + blob_size, &config, &ctx);
}

static void provisioning_test_invalid_lcs(struct test_result_t *ret, enum lcm_lcs_t lcs)
{
    enum tfm_plat_err_t plat_err;

    setup_blob_with_provisioning_config(test_blob, LCM_TP_MODE_PCI, &lcs, 1, true);
    plat_err = provision_blob(test_blob);
    if (plat_err != TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_PURPOSE) {
        TEST_FAIL("PCI blob provisioning should not be possible with invalid LCS");
        return;
    }
    TEST_TEARDOWN(test_teardown(0, test_blob));

    ret->val = TEST_PASSED;
    return;
}

void rse_bl1_provisioning_test_0301(struct test_result_t *ret)
{
    provisioning_test_invalid_lcs(ret, LCM_LCS_DM);
}

void rse_bl1_provisioning_test_0302(struct test_result_t *ret)
{
    provisioning_test_invalid_lcs(ret, LCM_LCS_CM);
}

static void provisioning_test_invalid_image(struct test_result_t *ret, enum lcm_tp_mode_t tp_mode,
                                            enum lcm_lcs_t *valid_lcs, size_t num_lcs,
                                            bool sp_required)
{
    enum tfm_plat_err_t plat_err;

    setup_blob_with_provisioning_config(test_blob, tp_mode, valid_lcs, num_lcs, sp_required);
    plat_err = provision_blob(test_blob);
    if (plat_err != TFM_PLAT_ERR_PROVISIONING_BLOB_ZERO_CODE_SIZE) {
        TEST_FAIL("Blob provisioning should not be possible with invalid image");
        return;
    }
    TEST_TEARDOWN(test_teardown(0, test_blob));

    ret->val = TEST_PASSED;
    return;
}

void rse_bl1_provisioning_test_0401(struct test_result_t *ret)
{
    enum lcm_lcs_t valid_lcs[] = { LCM_LCS_CM, LCM_LCS_DM, LCM_LCS_SE, LCM_LCS_RMA };

    provisioning_test_invalid_image(ret, LCM_TP_MODE_PCI, valid_lcs, ARRAY_SIZE(valid_lcs), true);
}

void rse_bl1_provisioning_test_0402(struct test_result_t *ret)
{
    enum lcm_lcs_t valid_lcs[] = { LCM_LCS_CM, LCM_LCS_DM, LCM_LCS_SE, LCM_LCS_RMA };

    provisioning_test_invalid_image(ret, LCM_TP_MODE_TCI, valid_lcs, ARRAY_SIZE(valid_lcs), true);
}

static int __attribute__((naked)) return_true(void) {
    __ASM volatile(
#if !defined(__ICCARM__)
        ".syntax unified                               \n"
#endif
        "movs    r0, #0xA                              \n"
        "bx lr                                         \n");
}

static int __attribute__((naked)) return_false(void) {
    __ASM volatile(
#if !defined(__ICCARM__)
        ".syntax unified                               \n"
#endif
        "movs    r0, #0xB                              \n"
        "bx lr                                         \n");
}

static enum tfm_plat_err_t
create_complete_signed_blob(struct rse_provisioning_message_blob_t *blob,
                            const struct rse_provisioning_gen_key_data_t *key_data,
                            uintptr_t func_ptr, enum lcm_tp_mode_t tp_mode,
                            enum lcm_lcs_t *valid_lcs, size_t num_lcs, bool sp_required,
                            enum rse_provisioning_auth_msg_signature_config_t signature_config,
                            bool encrypt_code_data, bool encrypt_secret)
{
    enum tfm_plat_err_t plat_err;
    enum lcm_error_t lcm_err;
    enum lcm_lcs_t lcs;
    const size_t code_size = 16; /* Pad out to 16 bytes */

    setup_blob_with_provisioning_config(blob, tp_mode, valid_lcs, num_lcs, sp_required);

    memcpy(blob->code_and_data_and_secret_values, (void *)(func_ptr & ~0x1),
           sizeof(uint32_t) /* 2 x 2 byte instructions */);

    init_test_image(blob, signature_config, code_size, DATA_SIZE, SECRET_VALUES_SIZE, encrypt_code_data, encrypt_secret);

    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    plat_err = setup_correct_key(lcs == LCM_LCS_CM);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    switch (signature_config) {
    case RSE_PROVISIONING_AUTH_MSG_SIGNATURE_KRTL_DERIVATIVE:
        return aes_encrypt_sign_test_image(PSA_ALG_CCM, RSE_KMU_SLOT_PROVISIONING_KEY, blob);
    case RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM:

#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
        memcpy(blob->header.public_key, key_data->public_key, key_data->public_key_len);
#else
        memcpy(blob->header.public_key, key_data->public_key_x, key_data->public_key_x_len);
        memcpy(blob->header.public_key + key_data->public_key_x_len, key_data->public_key_y,
               key_data->public_key_y_len);
#endif
        return encrypt_then_sign_test_image(key_data->private_key, key_data->private_key_len,
                                            RSE_KMU_SLOT_PROVISIONING_KEY, blob);
    case RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_IN_ROM:
        return encrypt_then_sign_test_image(key_data->private_key,
                                            key_data->private_key_len,
                                            RSE_KMU_SLOT_PROVISIONING_KEY, blob);
    default:
        return TFM_PLAT_ERR_PROVISIONING_SIGNATURE_TYPE_NOT_SUPPORTED;
    }
}

#ifdef RSE_ROTPK_REVOCATION
static enum tfm_plat_err_t create_complete_signed_auth_message(
    struct rse_provisioning_message_authenticated_plain_t *auth_plain, size_t data_size,
    enum lcm_lcs_t *valid_lcs, size_t num_lcs,
    enum rse_provisioning_auth_msg_non_rom_pk_type_config_t non_rom_pk_config,
    const struct rse_provisioning_gen_key_data_t *key_data)
{
    setup_auth_message_with_provisioning_config(auth_plain, valid_lcs, num_lcs);

    init_test_auth_plain(auth_plain, RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM,
                         non_rom_pk_config, data_size);
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
    memcpy(auth_plain->header.public_key, key_data->public_key, key_data->public_key_len);
#else
    memcpy(auth_plain->header.public_key, key_data->public_key_x, key_data->public_key_x_len);
    memcpy(auth_plain->header.public_key + key_data->public_key_x_len, key_data->public_key_y,
           key_data->public_key_y_len);
#endif
    return sign_test_image(&auth_plain->header, key_data->private_key,
                                 key_data->private_key_len);
}
#endif /* RSE_ROTPK_REVOCATION */

static void provisioning_test_complete_valid_blob(
    struct test_result_t *ret, enum lcm_tp_mode_t tp_mode,
    const struct rse_provisioning_gen_key_data_t *key_data,
    enum rse_provisioning_auth_msg_signature_config_t *signature_config, size_t signature_config_size)
{
    enum tfm_plat_err_t plat_err;

    uintptr_t test_payload_pointers[] = {
        (uintptr_t)return_true,
        (uintptr_t)return_false
    };

    int test_payload_return_values[] = { 0xA, 0xB };

    bool code_data_encrypted[] = { false, true };

    enum lcm_lcs_t valid_lcs[] = { LCM_LCS_CM, LCM_LCS_DM, LCM_LCS_SE, LCM_LCS_RMA };

    for (int test_payload_idx = 0; test_payload_idx < ARRAY_SIZE(test_payload_pointers);
         test_payload_idx++) {
        for (int encryption_idx = 0; encryption_idx < ARRAY_SIZE(code_data_encrypted);
             encryption_idx++) {
            for (int signature_idx = 0; signature_idx < signature_config_size; signature_idx++) {
                TEST_LOG(" > provisioning blob test %s %s %s payload 0x%x:\r\n",
                         signature_config[signature_idx] ==
                                 RSE_PROVISIONING_AUTH_MSG_SIGNATURE_KRTL_DERIVATIVE ? "AES" : SIGNATURE_ALGO_STR,
                         signature_config[signature_idx] ==
                                 RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM ? "in blob" : "",
                         code_data_encrypted[encryption_idx] ? "encrypted" : "not encrypted",
                         test_payload_return_values[test_payload_idx]);

                TEST_SETUP(create_complete_signed_blob(
                    test_blob, key_data, test_payload_pointers[test_payload_idx], tp_mode,
                    valid_lcs, ARRAY_SIZE(valid_lcs), true, signature_config[signature_idx],
                    code_data_encrypted[encryption_idx], true));

                plat_err = provision_blob(test_blob);

                TEST_ASSERT((plat_err == test_payload_return_values[test_payload_idx]) ||
                            (plat_err == test_payload_return_values[test_payload_idx]),
                            "Provisioning should return with the value the blob returns\r\n");

                TEST_TEARDOWN(test_teardown(RSE_KMU_SLOT_PROVISIONING_KEY, test_blob));
            }
        }
    }

    ret->val = TEST_PASSED;
    return;
}

static void provisioning_test_public_key_not_in_blob(struct test_result_t *ret,
                                                     enum lcm_tp_mode_t tp_mode)
{
    enum rse_provisioning_auth_msg_signature_config_t signature_config[] = {
        RSE_PROVISIONING_AUTH_MSG_SIGNATURE_KRTL_DERIVATIVE,
        RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_IN_ROM,
    };

    provisioning_test_complete_valid_blob(ret, tp_mode, &rom_private_key, signature_config,
                                          ARRAY_SIZE(signature_config));
}

void rse_bl1_provisioning_test_0403(struct test_result_t *ret)
{
    provisioning_test_public_key_not_in_blob(ret, LCM_TP_MODE_PCI);
}

void rse_bl1_provisioning_test_0404(struct test_result_t *ret)
{
    provisioning_test_public_key_not_in_blob(ret, LCM_TP_MODE_TCI);
}

#define DM_SIGN_KEY_CM_ROTPK_HASH_SIZE \
    (RSE_ROTPK_SIZE_FROM_ALG(RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_HASH_ALG))
#define DM_SIGN_KEY_CM_ROTPK_BL1_HASH_ALG                                          \
    (RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_HASH_ALG == RSE_ROTPK_HASH_ALG_SHA256 ? \
         TFM_BL1_HASH_ALG_SHA256 :                                                 \
     RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_HASH_ALG == RSE_ROTPK_HASH_ALG_SHA384 ? \
         TFM_BL1_HASH_ALG_SHA384 :                                                 \
         0)
#define DM_ROTPK_BL1_HASH_ALG                                                        \
    (MCUBOOT_ROTPK_HASH_ALG == RSE_ROTPK_HASH_ALG_SHA256 ? TFM_BL1_HASH_ALG_SHA256 : \
     MCUBOOT_ROTPK_HASH_ALG == RSE_ROTPK_HASH_ALG_SHA384 ? TFM_BL1_HASH_ALG_SHA384 : \
                                                           0)

static enum tfm_plat_err_t
ecdsa_key_write_otp(const struct rse_provisioning_gen_key_data_t *data, uint32_t rotpk_idx,
                    bool cm)
{
#ifdef RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES
    enum tfm_plat_err_t plat_err;
    static uint8_t asn1_key[120];
    size_t asn1_key_len;
#endif
    enum lcm_error_t lcm_err;
    static uint8_t key_hash[48];
    size_t key_hash_size;
    static union {
        struct rse_otp_cm_rotpk_area_t cm;
        struct rse_otp_dm_rotpk_area_t dm;
    } cm_dm_rotpk_area;
    uint32_t offset;
    uint32_t rotpk_policies;
    psa_status_t status;
    size_t rotpk_area_size;
    size_t rotpk_size;
    psa_algorithm_t psa_hash_alg;
    enum rse_rotpk_hash_alg rotpk_hash_alg;

    if (cm) {
        rotpk_hash_alg = RSE_PROVISIONING_DM_SIGN_KEY_CM_ROTPK_HASH_ALG;
        psa_hash_alg = DM_SIGN_KEY_CM_ROTPK_BL1_HASH_ALG;
        rotpk_size = DM_SIGN_KEY_CM_ROTPK_HASH_SIZE;
        offset =
            sizeof(struct rse_otp_header_area_t) + offsetof(struct rse_otp_cm_area_t, rotpk_areas);
        rotpk_area_size = sizeof(cm_dm_rotpk_area.cm);
    } else {
        rotpk_hash_alg = MCUBOOT_ROTPK_HASH_ALG;
        psa_hash_alg = DM_ROTPK_BL1_HASH_ALG;
        rotpk_size = RSE_OTP_DM_ROTPK_SIZE;
        offset = dm_area_info.offset + offsetof(struct rse_otp_dm_area_t, rotpk_areas);
        rotpk_area_size = sizeof(cm_dm_rotpk_area.dm);
    }
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
    rotpk_policies = ((RSE_ROTPK_TYPE_MLDSA & 0b11) << (2 * rotpk_idx)) |
                     ((RSE_ROTPK_POLICY_SIG_REQUIRED & 0b1) << (18 + rotpk_idx)) |
                     ((rotpk_hash_alg & 0b1) << (12 + rotpk_idx));
#else
    rotpk_policies = ((RSE_ROTPK_TYPE_ECDSA & 0b11) << (2 * rotpk_idx)) |
                     ((RSE_ROTPK_POLICY_SIG_REQUIRED & 0b1) << (18 + rotpk_idx)) |
                     ((rotpk_hash_alg & 0b1) << (12 + rotpk_idx));
#endif

    /* No need to write if already written to OTP */
    lcm_err = lcm_otp_read(&LCM_DEV_S, offset, rotpk_area_size, (uint8_t *)&cm_dm_rotpk_area);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
    if ((cm && cm_dm_rotpk_area.cm.cm_rotpk_policies == rotpk_policies) ||
        (!cm && cm_dm_rotpk_area.dm.dm_rotpk_policies == rotpk_policies)) {
        if (cm) {
            memcpy(&RSE_PERSISTENT_DATA->rotpk_data.cm_rotpk_area, &cm_dm_rotpk_area.cm,
                   sizeof(RSE_PERSISTENT_DATA->rotpk_data.cm_rotpk_area));
        } else {
            memcpy(&RSE_PERSISTENT_DATA->rotpk_data.dm_rotpk_area, &cm_dm_rotpk_area.dm,
                   sizeof(RSE_PERSISTENT_DATA->rotpk_data.dm_rotpk_area));
        }

        return TFM_PLAT_ERR_SUCCESS;
    }
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
    status = psa_hash_compute(psa_hash_alg, data->public_key_bytes, data->public_key_len, key_hash, sizeof(key_hash),
                              &key_hash_size);
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }
#else
    plat_err = get_asn1_from_raw_ec((const uint8_t *)data->public_key_x, data->public_key_x_len,
                                    (const uint8_t *)data->public_key_y, data->public_key_y_len,
                                    RSE_PROVISIONING_CURVE, asn1_key,
                                    sizeof(asn1_key), &asn1_key_len);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    status = psa_hash_compute(psa_hash_alg, asn1_key, asn1_key_len, key_hash, sizeof(key_hash),
                              &key_hash_size);
    if (status != PSA_SUCCESS) {
        return (enum tfm_plat_err_t)status;
    }
#endif
    assert(key_hash_size == rotpk_size);
    (void)rotpk_size;

    if (cm) {
        memcpy(cm_dm_rotpk_area.cm.rotpk[rotpk_idx], key_hash, key_hash_size);
        cm_dm_rotpk_area.cm.cm_rotpk_policies = rotpk_policies;
    } else {
        memcpy(cm_dm_rotpk_area.dm.rotpk[rotpk_idx], key_hash, key_hash_size);
        cm_dm_rotpk_area.dm.dm_rotpk_policies = rotpk_policies;
    }

    lcm_err = lcm_otp_write(&LCM_DEV_S, offset, rotpk_area_size, (uint8_t *)&cm_dm_rotpk_area);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    if (cm) {
        memcpy(&RSE_PERSISTENT_DATA->rotpk_data.cm_rotpk_area, &cm_dm_rotpk_area.cm,
               sizeof(RSE_PERSISTENT_DATA->rotpk_data.cm_rotpk_area));
    } else {
        memcpy(&RSE_PERSISTENT_DATA->rotpk_data.dm_rotpk_area, &cm_dm_rotpk_area.dm,
               sizeof(RSE_PERSISTENT_DATA->rotpk_data.dm_rotpk_area));
    }

    return TFM_PLAT_ERR_SUCCESS;
}

void rse_bl1_provisioning_test_0405(struct test_result_t *ret)
{
    /* Setup for public key in blob test by writing a generated
     * public key into the OTP in CM mode */
    TEST_SETUP(ecdsa_key_write_otp(&cm_key_in_blob_data, 0, true));

    ret->val = TEST_PASSED;
    return;
}

void rse_bl1_provisioning_test_0415(struct test_result_t *ret)
{
    /* Setup for public key in blob test by writing a generated
     * public key into the OTP in DM mode */
    TEST_SETUP(ecdsa_key_write_otp(&dm_key_in_blob_data, 0, false));

    ret->val = TEST_PASSED;
    return;
}

#ifdef RSE_NON_ENDORSED_DM_PROVISIONING
static enum tfm_plat_err_t enable_non_endorsed_cm_policy(void)
{
    enum lcm_error_t lcm_err;
    uint32_t offset =
        sizeof(struct rse_otp_header_area_t) + offsetof(struct rse_otp_cm_area_t, cm_policies);
    uint32_t cm_policies;

    lcm_err = lcm_otp_read(&LCM_DEV_S, offset, sizeof(cm_policies), (uint8_t *)&cm_policies);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    cm_policies |= 1 << CM_POLICIES_DM_PROVISIONING_NON_ENDORSED_FLOW;

    lcm_err = lcm_otp_write(&LCM_DEV_S, offset, sizeof(cm_policies), (uint8_t *)&cm_policies);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

void rse_bl1_provisioning_test_0425(struct test_result_t *ret)
{
    /* Configure CM policies to allow non-endorsed DM provisioning */
    TEST_SETUP(enable_non_endorsed_cm_policy());

    ret->val = TEST_PASSED;
    return;
}
#endif

static void provisioning_test_public_key_in_blob(struct test_result_t *ret,
                                                 enum lcm_tp_mode_t tp_mode)
{
    enum rse_provisioning_auth_msg_signature_config_t signature_config[] = {
        RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM,
    };
    TEST_SETUP(ecdsa_key_write_otp(&cm_key_in_blob_data, 0, true));

    provisioning_test_complete_valid_blob(ret, tp_mode, &cm_key_in_blob_data,
                                          signature_config, ARRAY_SIZE(signature_config));
}

void rse_bl1_provisioning_test_0406(struct test_result_t *ret)
{
    provisioning_test_public_key_in_blob(ret, LCM_TP_MODE_PCI);
}

void rse_bl1_provisioning_test_0407(struct test_result_t *ret)
{
    provisioning_test_public_key_in_blob(ret, LCM_TP_MODE_TCI);
}

static void provisioning_test_invalid_public_key_in_blob(struct test_result_t *ret,
                                                         enum lcm_tp_mode_t tp_mode)
{
    enum tfm_plat_err_t plat_err;

    enum lcm_lcs_t valid_lcs[] = { LCM_LCS_CM, LCM_LCS_DM, LCM_LCS_SE, LCM_LCS_RMA };

    TEST_SETUP(ecdsa_key_write_otp(&cm_key_in_blob_data, 0, true));

    /* Use different key from what is written to OTP */
    TEST_SETUP(initialise_key_data(&public_key_data));

    TEST_SETUP(create_complete_signed_blob(
        test_blob, &public_key_data, (uintptr_t)return_true, tp_mode, valid_lcs,
        ARRAY_SIZE(valid_lcs), true, RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM, true, true));

    plat_err = provision_blob(test_blob);

    TEST_ASSERT(plat_err == TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_HASH_VALUE,
                "Provisioning should have failed due to invalid hash value");

    TEST_TEARDOWN(test_teardown(RSE_KMU_SLOT_PROVISIONING_KEY, test_blob));

    ret->val = TEST_PASSED;
    return;
}

void rse_bl1_provisioning_test_0408(struct test_result_t *ret)
{
    provisioning_test_invalid_public_key_in_blob(ret, LCM_TP_MODE_PCI);
}

void rse_bl1_provisioning_test_0409(struct test_result_t *ret)
{
    provisioning_test_invalid_public_key_in_blob(ret, LCM_TP_MODE_TCI);
}

static void provisioning_test_auth_message_invalid_lcs(struct test_result_t *ret,
                                                       enum lcm_lcs_t lcs)
{
    enum tfm_plat_err_t plat_err;

    setup_auth_message_with_provisioning_config(test_auth_plain, &lcs, 1);
    plat_err = provision_auth_plain_data(test_auth_plain);
    if (plat_err != TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_PURPOSE) {
        TEST_FAIL("Auth plain provisioning should not be possible with invalid LCS");
        return;
    }
    TEST_TEARDOWN(test_teardown(0, test_auth_plain));

    ret->val = TEST_PASSED;
    return;
}

void rse_bl1_provisioning_test_0501(struct test_result_t *ret)
{
    provisioning_test_auth_message_invalid_lcs(ret, LCM_LCS_DM);
}

void rse_bl1_provisioning_test_0502(struct test_result_t *ret)
{
    provisioning_test_auth_message_invalid_lcs(ret, LCM_LCS_CM);
}

static void provisioning_test_auth_message_invalid_code_secret_size(struct test_result_t *ret,
                                                                    bool code_size)
{
    enum tfm_plat_err_t plat_err;
    enum lcm_lcs_t valid_lcs[] = { LCM_LCS_CM, LCM_LCS_DM, LCM_LCS_SE, LCM_LCS_RMA };

    setup_auth_message_with_provisioning_config(test_auth_plain, valid_lcs, ARRAY_SIZE(valid_lcs));
    if (code_size) {
        test_auth_plain->header.code_size = 10;
    } else {
        test_auth_plain->header.secret_values_size = 10;
    }

    plat_err = provision_auth_plain_data(test_auth_plain);
    if (plat_err != TFM_PLAT_ERR_PROVISIONING_AUTH_PLAIN_DATA_INVALID_SIZE) {
        TEST_FAIL("Auth plain provisioning should reject non-zero code or secret values size");
        return;
    }
    TEST_TEARDOWN(test_teardown(0, test_auth_plain));

    ret->val = TEST_PASSED;
    return;
}

void rse_bl1_provisioning_test_0510(struct test_result_t *ret)
{
    provisioning_test_auth_message_invalid_code_secret_size(ret, true);
}

void rse_bl1_provisioning_test_0511(struct test_result_t *ret)
{
    provisioning_test_auth_message_invalid_code_secret_size(ret, false);
}

#ifdef RSE_ROTPK_REVOCATION
static void initialise_cm_rotpk_revocation_auth_plain(
    struct rse_provisioning_message_authenticated_plain_t *auth_plain, uint32_t index,
    uint32_t num_rotpks, uint32_t rotpk_revocation_cm_rotpk_policies, const uint8_t *rotpks,
    size_t rotpks_size)
{
    struct rse_rotpk_revocation_cm_provisioning_values_t *cm_revocation =
        (struct rse_rotpk_revocation_cm_provisioning_values_t *)&auth_plain->plain_data.data;

    auth_plain->plain_data.plain_metadata =
        RSE_PROVISIONING_PLAIN_DATA_TYPE_CM_ROTPK_ARRAY_REVOCATION;
    cm_revocation->index = index;
    cm_revocation->num_rotpks = num_rotpks;
    cm_revocation->rotpk_revocation_cm_rotpk_policies = rotpk_revocation_cm_rotpk_policies;
    assert(rotpks_size <= sizeof(cm_revocation->rotpk));
    memcpy(cm_revocation->rotpk, rotpks, rotpks_size);
}

static void initialise_dm_rotpk_revocation_auth_plain(
    struct rse_provisioning_message_authenticated_plain_t *auth_plain, uint32_t index,
    uint32_t num_rotpks, uint32_t rotpk_revocation_dm_rotpk_policies, const uint8_t *rotpks,
    size_t rotpks_size)
{
    struct rse_rotpk_revocation_dm_provisioning_values_t *dm_revocation =
        (struct rse_rotpk_revocation_dm_provisioning_values_t *)&auth_plain->plain_data.data;

    auth_plain->plain_data.plain_metadata =
        RSE_PROVISIONING_PLAIN_DATA_TYPE_DM_ROTPK_ARRAY_REVOCATION;
    dm_revocation->index = index;
    dm_revocation->num_rotpks = num_rotpks;
    dm_revocation->rotpk_revocation_dm_rotpk_policies = rotpk_revocation_dm_rotpk_policies;
    if (rotpks_size != 0) {
        assert(rotpks_size <= sizeof(dm_revocation->rotpk));
        memcpy(dm_revocation->rotpk, rotpks, rotpks_size);
    }
}

static void initialise_provision_rotpk_revocation(
    struct test_result_t *ret, struct rse_provisioning_message_authenticated_plain_t *auth_plain,
    uint32_t index, uint32_t num_rotpks, uint32_t policies, const uint8_t *rotpks,
    size_t rotpks_size, const struct rse_provisioning_gen_key_data_t *key_data,
    enum tfm_plat_err_t expected_plat_err, bool cm)
{
    size_t data_size;
    enum lcm_lcs_t valid_lcs[] = { LCM_LCS_CM, LCM_LCS_DM, LCM_LCS_SE, LCM_LCS_RMA };
    enum rse_provisioning_auth_msg_non_rom_pk_type_config_t non_rom_pk_config;

    if (cm) {
        initialise_cm_rotpk_revocation_auth_plain(auth_plain, index, num_rotpks, policies, rotpks,
                                                  rotpks_size);
        data_size = sizeof(auth_plain->plain_data) +
                    offsetof(struct rse_rotpk_revocation_cm_provisioning_values_t, rotpk) +
                    rotpks_size;
    } else {
        initialise_dm_rotpk_revocation_auth_plain(auth_plain, index, num_rotpks, policies, rotpks,
                                                  rotpks_size);
        data_size = sizeof(auth_plain->plain_data) +
                    offsetof(struct rse_rotpk_revocation_dm_provisioning_values_t, rotpk) +
                    rotpks_size;
    }

    if (key_data == &cm_key_in_blob_data) {
        non_rom_pk_config = RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_CM_ROTPK;
    } else if (key_data == &dm_key_in_blob_data) {
        non_rom_pk_config = RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_DM_ROTPK;
    } else {
        assert(false);
        return;
    }

    TEST_SETUP(ecdsa_key_write_otp(key_data, 0, key_data == &cm_key_in_blob_data));

    TEST_SETUP(create_complete_signed_auth_message(
        auth_plain, data_size, valid_lcs, ARRAY_SIZE(valid_lcs), non_rom_pk_config, key_data));

    TEST_ASSERT(provision_auth_plain_data(auth_plain) == expected_plat_err,
                "Incorrect plat_err returned");

    TEST_TEARDOWN(test_teardown(0, test_auth_plain));

    ret->val = TEST_PASSED;
    return;
}

/* Mock CM ROTPK so that we always have something to provision */
static const uint8_t cm_rotpk[RSE_OTP_CM_ROTPK_AMOUNT * RSE_OTP_CM_ROTPK_SIZE] = {
    [0 ...(RSE_OTP_CM_ROTPK_AMOUNT * RSE_OTP_CM_ROTPK_SIZE) - 1] = 0xAB,
};

static uint8_t dm_rotpk[RSE_OTP_DM_ROTPK_AMOUNT * RSE_OTP_DM_ROTPK_SIZE] = {
    [0 ...(RSE_OTP_DM_ROTPK_AMOUNT * RSE_OTP_DM_ROTPK_SIZE) - 1] = 0xEF,
};

void rse_bl1_provisioning_test_0600(struct test_result_t *ret)
{
    initialise_provision_rotpk_revocation(ret, test_auth_plain, 0, RSE_OTP_CM_ROTPK_AMOUNT, 0,
                                          cm_rotpk, sizeof(cm_rotpk), &dm_key_in_blob_data,
                                          TFM_PLAT_ERR_PROVISIONING_PLAIN_DATA_CM_REVOCATION_INVALID_AUTH, true);
}

void rse_bl1_provisioning_test_0601(struct test_result_t *ret)
{
    initialise_provision_rotpk_revocation(ret, test_auth_plain, 0, RSE_OTP_DM_ROTPK_AMOUNT, 0,
                                          dm_rotpk, sizeof(dm_rotpk), &cm_key_in_blob_data,
                                          TFM_PLAT_ERR_PROVISIONING_PLAIN_DATA_DM_REVOCATION_INVALID_AUTH, false);
}

void rse_bl1_provisioning_test_0602(struct test_result_t *ret)
{
    initialise_provision_rotpk_revocation(ret, test_auth_plain, 7, RSE_OTP_CM_ROTPK_AMOUNT, 0,
                                          cm_rotpk, sizeof(cm_rotpk), &cm_key_in_blob_data,
                                          TFM_PLAT_ERR_ROTPK_REVOCATION_INVALID_INDEX, true);
}

void rse_bl1_provisioning_test_0603(struct test_result_t *ret)
{
    initialise_provision_rotpk_revocation(ret, test_auth_plain, 7, RSE_OTP_DM_ROTPK_AMOUNT, 0,
                                          dm_rotpk, sizeof(dm_rotpk), &dm_key_in_blob_data,
                                          TFM_PLAT_ERR_ROTPK_REVOCATION_INVALID_INDEX, false);
}

void rse_bl1_provisioning_test_0604(struct test_result_t *ret)
{
    initialise_provision_rotpk_revocation(ret, test_auth_plain, 0, RSE_OTP_CM_ROTPK_AMOUNT + 1, 0,
                                          cm_rotpk, sizeof(cm_rotpk), &cm_key_in_blob_data,
                                          TFM_PLAT_ERR_PROVISIONING_PLAIN_DATA_CM_REVOCATION_INVALID_NUM_ROTPKS,
                                          true);
}

void rse_bl1_provisioning_test_0605(struct test_result_t *ret)
{
    initialise_provision_rotpk_revocation(ret, test_auth_plain, 0, RSE_OTP_DM_ROTPK_AMOUNT + 1, 0,
                                          dm_rotpk, sizeof(dm_rotpk), &dm_key_in_blob_data,
                                          TFM_PLAT_ERR_PROVISIONING_PLAIN_DATA_DM_REVOCATION_INVALID_NUM_ROTPKS,
                                          false);
}

void rse_bl1_provisioning_test_0606(struct test_result_t *ret)
{
    initialise_provision_rotpk_revocation(
        ret, test_auth_plain, 0, RSE_OTP_CM_ROTPK_AMOUNT, 0, cm_rotpk, sizeof(cm_rotpk) - 10,
        &cm_key_in_blob_data, TFM_PLAT_ERR_PROVISIONING_PLAIN_DATA_CM_REVOCATION_INVALID_ROTPK_SIZE, true);
}

void rse_bl1_provisioning_test_0607(struct test_result_t *ret)
{
    initialise_provision_rotpk_revocation(
        ret, test_auth_plain, 0, RSE_OTP_DM_ROTPK_AMOUNT, 0, dm_rotpk, sizeof(dm_rotpk) - 10,
        &dm_key_in_blob_data, TFM_PLAT_ERR_PROVISIONING_PLAIN_DATA_DM_REVOCATION_INVALID_ROTPK_SIZE, false);
}

void rse_bl1_provisioning_test_0610(struct test_result_t *ret)
{
    initialise_provision_rotpk_revocation(ret, test_auth_plain, 0, RSE_OTP_CM_ROTPK_AMOUNT, 0,
                                          cm_rotpk, sizeof(cm_rotpk), &cm_key_in_blob_data,
                                          TFM_PLAT_ERR_SUCCESS, true);
}

void rse_bl1_provisioning_test_0611(struct test_result_t *ret)
{
    __ALIGNED(4) uint8_t rotpk[48];

    TEST_SETUP(ecdsa_key_write_otp(&dm_key_in_blob_data, 0, false));

    /* Revoke with the same valid key so that we can use it to sign another
     * authenticated plain data revocation message */
    memcpy(rotpk, (const uint8_t *)P_RSE_OTP_DM_ROTPK->rotpk[0],
           sizeof(rotpk) < RSE_OTP_DM_ROTPK_SIZE ? sizeof(rotpk) : RSE_OTP_DM_ROTPK_SIZE);
    memcpy(dm_rotpk, rotpk, RSE_OTP_DM_ROTPK_SIZE);

    initialise_provision_rotpk_revocation(ret, test_auth_plain, 0, RSE_OTP_DM_ROTPK_AMOUNT, 0,
                                          dm_rotpk, sizeof(dm_rotpk), &dm_key_in_blob_data,
                                          TFM_PLAT_ERR_SUCCESS, false);
}
#endif /* RSE_ROTPK_REVOCATION */

#ifdef RSE_NON_ENDORSED_DM_PROVISIONING
static const uint8_t non_endorsed_dm_rotpk[RSE_OTP_DM_ROTPK_AMOUNT * RSE_OTP_DM_ROTPK_SIZE] = {
    [0 ...(RSE_OTP_DM_ROTPK_AMOUNT * RSE_OTP_DM_ROTPK_SIZE) - 1] = 0x12,
};

static void provision_non_endorsed_plain_data(struct test_result_t *ret, uint32_t index,
                                              uint32_t num_rotpks, uint32_t policies,
                                              const uint8_t *rotpks, size_t rotpks_size,
                                              enum tfm_plat_err_t expected_plat_err)
{
    static __ALIGNED(4)
        uint8_t message_with_data[sizeof(((struct rse_provisioning_message_t *)0)->header) +
                                  sizeof(struct rse_provisioning_message_plain_t) +
                                  sizeof(struct rse_rotpk_revocation_dm_provisioning_values_t)];

    struct default_plain_data_handler_ctx_s plain_data_handler_ctx;
    struct provisioning_message_handler_config config;

    __PACKED_STRUCT {
        enum rse_provisioning_message_type_t type;
        uint32_t data_length;
    } *header = (void *)message_with_data;

    struct rse_provisioning_message_plain_t *plain =
        (struct rse_provisioning_message_plain_t *)(message_with_data + sizeof(*header));

    struct rse_rotpk_revocation_dm_provisioning_values_t *dm_revocation_values =
        (struct rse_rotpk_revocation_dm_provisioning_values_t *)plain->data;

    size_t rotpk_values_size;

    rotpk_values_size =
        sizeof(*dm_revocation_values) - sizeof(dm_revocation_values->rotpk) + rotpks_size;

    TEST_SETUP(ecdsa_key_write_otp(&dm_key_in_blob_data, 0, false));

    header->type = RSE_PROVISIONING_MESSAGE_TYPE_PLAIN_DATA;
    header->data_length =
        sizeof(struct rse_provisioning_message_plain_t) + rotpk_values_size;

    plain->plain_metadata = RSE_PROVISIONING_PLAIN_DATA_TYPE_NON_ENDORSED_DM_ROTPKS;

    dm_revocation_values->num_rotpks = num_rotpks;
    dm_revocation_values->rotpk_revocation_dm_rotpk_policies = policies;
    dm_revocation_values->index = index;

    if (rotpks_size != 0) {
        assert(rotpks_size <= sizeof(dm_revocation_values->rotpk));
        memcpy(dm_revocation_values->rotpk, rotpks, rotpks_size);
    }

    plain_data_handler_ctx.rotpk_revocation_ctx.authentication =
        ROTPK_REVOCATION_AUTHENTICATION_NONE;

    config.plain_data_handler = default_plain_data_handler;

    TEST_ASSERT(handle_provisioning_message(
                    (struct rse_provisioning_message_t *)message_with_data,
                    sizeof(*header) + header->data_length,
                    &config, &plain_data_handler_ctx) == expected_plat_err,
                "Incorrect plat_err returned");

    ret->val = TEST_PASSED;
}

void rse_bl1_provisioning_test_0700(struct test_result_t *ret)
{
    provision_non_endorsed_plain_data(ret, 0, 0, 0, NULL, 0,
                                      TFM_PLAT_ERR_PROVISIONING_PLAIN_DATA_NON_ENDORSED_DM_INVALID_ROTPK_SIZE);
}

void rse_bl1_provisioning_test_0701(struct test_result_t *ret)
{
    provision_non_endorsed_plain_data(ret, 2, RSE_OTP_DM_ROTPK_AMOUNT, 0, non_endorsed_dm_rotpk,
                                      sizeof(non_endorsed_dm_rotpk),
                                      TFM_PLAT_ERR_PROVISIONING_PLAIN_DATA_NON_ENDORSED_DM_INVALID_ROTPK_IDX);
}

void rse_bl1_provisioning_test_0702(struct test_result_t *ret)
{
    /* DM ROTPK provisioned and should not be able to be revoked */
    provision_non_endorsed_plain_data(ret, 0, RSE_OTP_DM_ROTPK_AMOUNT, 0, non_endorsed_dm_rotpk,
                                      sizeof(non_endorsed_dm_rotpk),
                                      TFM_PLAT_ERR_DM_ROTPK_UPDATE_REVOCATION_NOT_PERMITTED);
}

#ifdef RSE_ROTPK_REVOCATION
void rse_bl1_provisioning_test_0703(struct test_result_t *ret)
{
    /* Revoke the current keys which should allow the non-endorsed provisioning to succeed */
    initialise_provision_rotpk_revocation(ret, test_auth_plain, 0, 0, 0, NULL, 0,
                                          &dm_key_in_blob_data, TFM_PLAT_ERR_SUCCESS, false);
}

void rse_bl1_provisioning_test_0704(struct test_result_t *ret)
{
    provision_non_endorsed_plain_data(ret, 0, RSE_OTP_DM_ROTPK_AMOUNT, 0, non_endorsed_dm_rotpk,
                                      sizeof(non_endorsed_dm_rotpk), TFM_PLAT_ERR_SUCCESS);
}
#endif /* RSE_ROTPK_REVOCATION */
#endif /* RSE_NON_ENDORSED_DM_PROVISIONING */
