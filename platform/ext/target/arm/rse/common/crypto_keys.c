/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <string.h>
#include <assert.h>
#include "tfm_plat_crypto_keys.h"
#include "tfm_builtin_key_ids.h"
#include "region_defs.h"
#include "cmsis_compiler.h"
#include "tfm_plat_otp.h"
#include "psa_manifest/pid.h"
#include "tfm_builtin_key_loader.h"
#include "kmu_drv.h"
#include "device_definition.h"
#include "tfm_plat_otp.h"
#include "rse_otp_dev.h"
#include "rse_kmu_slot_ids.h"
#include "rse_rotpk_mapping.h"
#include "cc3xx_opaque_keys.h"
#include "cc3xx_drv.h"

#define NUMBER_OF_ELEMENTS_OF(x) sizeof(x)/sizeof(*x)
#define MAPPED_RSE_MBOX_NS_AGENT_DEFAULT_CLIENT_ID -0x04000000
#define TFM_NS_PARTITION_ID                        MAPPED_RSE_MBOX_NS_AGENT_DEFAULT_CLIENT_ID
#define ENC_KEY_LEN 32

static enum tfm_plat_err_t tfm_plat_get_huk(const void *ctx,
                                            uint8_t *buf, size_t buf_len,
                                            size_t *key_len,
                                            psa_key_bits_t *key_bits,
                                            psa_algorithm_t *algorithm,
                                            psa_key_type_t *type)
{
    enum kmu_error_t kmu_err;

    if (buf_len < 32) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    *key_len = 32;
    *key_bits = 256;
    *algorithm = PSA_ALG_HKDF(PSA_ALG_SHA_256);
    *type = PSA_KEY_TYPE_AES;

    kmu_err = kmu_get_key(&KMU_DEV_S, RSE_KMU_SLOT_VHUK, buf, 32);
    if (kmu_err != KMU_ERROR_NONE) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t tfm_plat_get_iak_seed(const void *ctx,
                                                 uint8_t *buf, size_t buf_len,
                                                 size_t *key_len,
                                                 psa_key_bits_t *key_bits,
                                                 psa_algorithm_t *algorithm,
                                                 psa_key_type_t *type)
{
    if (buf_len < 32) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    *key_len = 32;
    *key_bits = 256;
    *algorithm = PSA_ALG_CMAC;
    *type = PSA_KEY_TYPE_AES;

    *(uint32_t *)buf = RSE_KMU_SLOT_IAK_SEED;

    return TFM_PLAT_ERR_SUCCESS;
}
#ifdef TFM_RUNTIME_DECRYPTION
static enum tfm_plat_err_t tfm_plat_get_kek(const void *ctx,
                                            uint8_t *buf, size_t buf_len,
                                            size_t *key_len,
                                            psa_key_bits_t *key_bits,
                                            psa_algorithm_t *algorithm,
                                            psa_key_type_t *type)
{
    enum kmu_error_t kmu_err;

    (void)ctx;

    if (buf_len < ENC_KEY_LEN) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    *key_len = ENC_KEY_LEN;
    *key_bits = *key_len * 8;
    *type = PSA_KEY_TYPE_AES;
    *algorithm = PSA_ALG_ECB_NO_PADDING;

    kmu_err = kmu_get_key(&KMU_DEV_S, RSE_KMU_SLOT_RUNTIME_KEK,
                          buf, ENC_KEY_LEN);
    if (kmu_err != KMU_ERROR_NONE) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    return TFM_PLAT_ERR_SUCCESS;
}
#endif /* TFM_RUNTIME_DECRYPTION */

static enum tfm_plat_err_t tfm_plat_get_iak(const void *ctx,
                                            uint8_t *buf, size_t buf_len,
                                            size_t *key_len,
                                            psa_key_bits_t *key_bits,
                                            psa_algorithm_t *algorithm,
                                            psa_key_type_t *type)
{
    psa_status_t status;
    mbedtls_svc_key_id_t seed_key = mbedtls_svc_key_id_make(TFM_SP_CRYPTO,
                                                            TFM_BUILTIN_KEY_ID_IAK_SEED);
    psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;
    size_t dummy = 0;
    cc3xx_err_t err;
#if (ATTEST_KEY_BITS == 256) || (ATTEST_KEY_BITS == 384)
    *key_bits = ATTEST_KEY_BITS;
    *key_len = PSA_BITS_TO_BYTES(*key_bits);
    const cc3xx_ec_curve_id_t curve_id = (ATTEST_KEY_BITS == 256) ?
                                        CC3XX_EC_CURVE_SECP_256_R1 : CC3XX_EC_CURVE_SECP_384_R1;
    *algorithm = (ATTEST_KEY_BITS == 256) ? PSA_ALG_ECDSA(PSA_ALG_SHA_256) :
                                            PSA_ALG_ECDSA(PSA_ALG_SHA_384);
    *type = PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1);
#else
#error "Unsupported IAK size"
#endif

    if (buf_len < PSA_KEY_EXPORT_ECC_KEY_PAIR_MAX_SIZE(ATTEST_KEY_BITS)) {
        goto exit;
    }

    status = psa_key_derivation_setup(&op, PSA_ALG_SP800_108_COUNTER_CMAC);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    status = psa_key_derivation_set_capacity(&op, *key_len);
    if (status != PSA_SUCCESS) {
        goto err_release_op;
    }

    status = psa_key_derivation_input_key(&op, PSA_KEY_DERIVATION_INPUT_SECRET,
                                          seed_key);
    if (status != PSA_SUCCESS) {
        goto err_release_op;
    }

    status = psa_key_derivation_input_bytes(&op, PSA_KEY_DERIVATION_INPUT_LABEL,
                                            (const uint8_t *)"RAPK_PRIV", sizeof("RAPK_PRIV"));
    if (status != PSA_SUCCESS) {
        goto err_release_op;
    }

    status = psa_key_derivation_output_bytes(&op, buf, *key_len);
    if (status != PSA_SUCCESS) {
        goto err_release_op;
    }

    status = psa_key_derivation_abort(&op);
    if (status != PSA_SUCCESS) {
        goto exit;
    }

    /* Reduce mod curve order */
    err = cc3xx_lowlevel_ec_scalar_reduce_curve_order(curve_id,
                                                      (const uint32_t *)buf, *key_len,
                                                      (uint32_t *)buf, *key_len,
                                                      &dummy);
    if (err != CC3XX_ERR_SUCCESS) {
        return (enum tfm_plat_err_t)err;
    }

    return TFM_PLAT_ERR_SUCCESS;

err_release_op:
    (void)psa_key_derivation_abort(&op);

exit:
    return TFM_PLAT_ERR_SYSTEM_ERR;
}

#ifdef TFM_PARTITION_DELEGATED_ATTESTATION
static enum tfm_plat_err_t tfm_plat_get_dak_seed(const void *ctx,
                                                 uint8_t *buf, size_t buf_len,
                                                 size_t *key_len,
                                                 psa_key_bits_t *key_bits,
                                                 psa_algorithm_t *algorithm,
                                                 psa_key_type_t *type)
{
    enum kmu_error_t kmu_err;

    if (buf_len < 32) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    *key_len = 32;
    *key_bits = 256;
    *algorithm = PSA_ALG_HKDF(PSA_ALG_SHA_256);
    *type = PSA_KEY_TYPE_DERIVE;

    kmu_err = kmu_get_key(&KMU_DEV_S, RSE_KMU_SLOT_DAK_SEED, buf, 32);
    if (kmu_err != KMU_ERROR_NONE) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    return TFM_PLAT_ERR_SUCCESS;
}
#endif /* TFM_PARTITION_DELEGATED_ATTESTATION */

#ifdef TEST_S_RSE_IMAGE_VERIFICATION
/* This is the hash of the tfm/bl2/ext/mcuboot/root-EC-P256.pem key */
static uint8_t test_key_hash[] = {
    0xe3, 0x04, 0x66, 0xf6, 0xb8, 0x47, 0x0c, 0x1f,
    0x29, 0x07, 0x0b, 0x17, 0xf1, 0xe2, 0xd3, 0xe9,
    0x4d, 0x44, 0x5e, 0x3f, 0x60, 0x80, 0x87, 0xfd,
    0xc7, 0x11, 0xe4, 0x38, 0x2b, 0xb5, 0x38, 0xb6,
};

static enum tfm_plat_err_t tfm_plat_get_riv_test_key(const void *ctx,
                                                uint8_t *buf, size_t buf_len,
                                                size_t *key_len,
                                                psa_key_bits_t *key_bits,
                                                psa_algorithm_t *algorithm,
                                                psa_key_type_t *type)
{
    if (buf_len < 32) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    *key_len = 32;
    *key_bits = 256;
    *type = PSA_KEY_TYPE_RAW_DATA;
    /*
     * This is an unstructured key hash but the algorithm attribute can
     * be used for signaling the hash algorithm that was used for the key.
     */
    *algorithm = PSA_ALG_SHA_256;

    memcpy(buf, test_key_hash, 32);

    return TFM_PLAT_ERR_SUCCESS;
}
#endif /* TEST_S_RSE_IMAGE_VERIFICATION */

#ifdef TFM_PARTITION_DPE
static enum tfm_plat_err_t tfm_plat_get_rot_cdi(const void *ctx,
                                                uint8_t *buf, size_t buf_len,
                                                size_t *key_len,
                                                psa_key_bits_t *key_bits,
                                                psa_algorithm_t *algorithm,
                                                psa_key_type_t *type)
{
    enum kmu_error_t kmu_err;

    if (buf_len < 32) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    *key_len = 32;
    *key_bits = 256;
    *algorithm = PSA_ALG_HKDF(PSA_ALG_SHA_256);
    *type = PSA_KEY_TYPE_DERIVE;

    kmu_err = kmu_get_key(&KMU_DEV_S, RSE_KMU_SLOT_ROT_CDI, buf, 32);
    if (kmu_err != KMU_ERROR_NONE) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    return TFM_PLAT_ERR_SUCCESS;
}
#endif /* TFM_PARTITION_DPE */

static inline psa_algorithm_t get_key_algorithm_from_size(size_t key_size)
{
    switch (key_size) {
    case 64:
        return PSA_ALG_ECDSA(PSA_ALG_SHA_256);
    case 96:
        return PSA_ALG_ECDSA(PSA_ALG_SHA_384);
    case 128:
        return PSA_ALG_ECDSA(PSA_ALG_SHA_512);
    default:
        return PSA_ALG_NONE;
    }
}

#ifdef TFM_PARTITION_RSE_BOOTLOADER_SERVICE
static inline enum tfm_plat_err_t get_load_key_hash_alg(bool is_cm, uint32_t rotpk_idx,
                                                        psa_algorithm_t *alg)
{
    enum tfm_plat_err_t err;
    enum rse_rotpk_hash_alg rotpk_hash_alg;

    err = rse_rotpk_get_hash_alg(is_cm, rotpk_idx, &rotpk_hash_alg);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    switch (rotpk_hash_alg) {
    case RSE_ROTPK_HASH_ALG_SHA256:
        *alg = PSA_ALG_SHA_256;
        break;
    case RSE_ROTPK_HASH_ALG_SHA384:
        *alg = PSA_ALG_SHA_384;
        break;
    default:
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t tfm_plat_get_image_load_key_cm(const void *ctx, uint8_t *buf,
                                                          size_t buf_len, size_t *key_len,
                                                          psa_key_bits_t *key_bits,
                                                          psa_algorithm_t *algorithm,
                                                          psa_key_type_t *type)
{
    /* TODO: Refactor OTP get functions once BL2 has been removed */
    enum rse_rotpk_cm_mapping_t rotpk_idx = rse_cm_get_bl2_rotpk(0);
    size_t key_size = RSE_OTP_CM_ROTPK_SIZE;
    enum tfm_plat_err_t err;

    if (rotpk_idx == CM_ROTPK_INVALID) {
        return TFM_PLAT_ERR_PLAT_OTP_GET_SIZE_INVALID_ID;
    }

    *key_len = key_size;
    *key_bits = key_size * 8;

#ifdef RSE_OTP_CM_ROTPK_IS_HASH_NOT_KEY
    err = get_load_key_hash_alg(true, rotpk_idx, algorithm);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
    *type = PSA_KEY_TYPE_VENDOR_FLAG | PSA_KEY_TYPE_CATEGORY_RAW;
#else
    *algorithm = get_key_algorithm_from_size(key_size);
    if (*algorithm == PSA_ALG_NONE) {
        assert(0);
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    *type = PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1);
#endif

    if (buf_len < key_size) {
        return TFM_PLAT_ERR_IMAGE_LOAD_CM_ROTPK_BUFFER_TOO_SMALL;
    }

    memcpy(buf, (const uint8_t *)P_RSE_OTP_CM_ROTPK->rotpk[rotpk_idx], key_size);
    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t tfm_plat_get_image_load_key_dm(const void *ctx, uint8_t *buf,
                                                          size_t buf_len, size_t *key_len,
                                                          psa_key_bits_t *key_bits,
                                                          psa_algorithm_t *algorithm,
                                                          psa_key_type_t *type)
{
    /* TODO: Refactor OTP get functions once BL2 has been removed */
    enum rse_rotpk_dm_mapping_t rotpk_idx = rse_dm_get_bl2_rotpk(0);
    size_t key_size = RSE_OTP_DM_ROTPK_SIZE;
    enum tfm_plat_err_t err;

    if (rotpk_idx == DM_ROTPK_INVALID) {
        return TFM_PLAT_ERR_PLAT_OTP_GET_SIZE_INVALID_ID;
    }

    *key_len = key_size;
    *key_bits = key_size * 8;

#ifdef RSE_OTP_CM_ROTPK_IS_HASH_NOT_KEY
    err = get_load_key_hash_alg(false, rotpk_idx, algorithm);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
    *type = PSA_KEY_TYPE_VENDOR_FLAG | PSA_KEY_TYPE_CATEGORY_RAW;
#else
    *algorithm = get_key_algorithm_from_size(key_size);
    if (*algorithm == PSA_ALG_NONE) {
        assert(0);
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    *type = PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1);
#endif

    if (buf_len < key_size) {
        return TFM_PLAT_ERR_IMAGE_LOAD_DM_ROTPK_BUFFER_TOO_SMALL;
    }

    memcpy(buf, (const uint8_t *)P_RSE_OTP_DM_ROTPK->rotpk[rotpk_idx], key_size);
    return TFM_PLAT_ERR_SUCCESS;
}
#endif /* TFM_PARTITION_RSE_BOOTLOADER_SERVICE */
static enum tfm_plat_err_t tfm_plat_load_cm_host_key(const void *ctx,
                                                     uint8_t *buf, size_t buf_len,
                                                     size_t *key_len,
                                                     psa_key_bits_t *key_bits,
                                                     psa_algorithm_t *algorithm,
                                                     psa_key_type_t *type)
{
    tfm_plat_builtin_key_descriptor_t *descriptor =
        (tfm_plat_builtin_key_descriptor_t *)ctx;
    enum rse_rotpk_cm_mapping_t rotpk_idx = rse_cm_get_host_rotpk(
        descriptor->key_id - TFM_BUILTIN_KEY_HOST_CM_MIN);
    size_t key_size = RSE_OTP_CM_ROTPK_SIZE;

    if (rotpk_idx == CM_ROTPK_INVALID) {
        return TFM_PLAT_ERR_PLAT_OTP_GET_SIZE_INVALID_ID;
    }

    *key_len = key_size;
    *key_bits = key_size * 8;

#ifdef RSE_OTP_CM_ROTPK_IS_HASH_NOT_KEY
    *algorithm = PSA_ALG_NONE;
    *type = PSA_KEY_TYPE_VENDOR_FLAG | PSA_KEY_TYPE_CATEGORY_RAW;
#else
    *algorithm = get_key_algorithm_from_size(key_size);
    if (*algorithm == PSA_ALG_NONE) {
        assert(0);
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    *type = PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1);
#endif

    if (buf_len < key_size) {
        return TFM_PLAT_ERR_HOST_CM_ROTPK_BUFFER_TOO_SMALL;
    }

    memcpy(buf, (const uint8_t *)P_RSE_OTP_CM_ROTPK->rotpk[rotpk_idx], key_size);
    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t tfm_plat_load_dm_host_key(const void *ctx,
                                                     uint8_t *buf, size_t buf_len,
                                                     size_t *key_len,
                                                     psa_key_bits_t *key_bits,
                                                     psa_algorithm_t *algorithm,
                                                     psa_key_type_t *type)
{
    tfm_plat_builtin_key_descriptor_t *descriptor =
        (tfm_plat_builtin_key_descriptor_t *)ctx;
    enum rse_rotpk_dm_mapping_t rotpk_idx = rse_dm_get_host_rotpk(
        descriptor->key_id - TFM_BUILTIN_KEY_HOST_DM_MIN);
    size_t key_size = RSE_OTP_DM_ROTPK_SIZE;

    if (rotpk_idx == DM_ROTPK_INVALID) {
        return TFM_PLAT_ERR_PLAT_OTP_GET_SIZE_INVALID_ID;
    }

    *key_len = key_size;
    *key_bits = key_size * 8;

#ifdef RSE_OTP_DM_ROTPK_IS_HASH_NOT_KEY
    *algorithm = PSA_ALG_NONE;
    *type = PSA_KEY_TYPE_VENDOR_FLAG | PSA_KEY_TYPE_CATEGORY_RAW;
#else
    *algorithm = get_key_algorithm_from_size(key_size);
    if (*algorithm == PSA_ALG_NONE) {
        assert(0);
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    *type = PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1);
#endif

    if (buf_len < key_size) {
        return TFM_PLAT_ERR_HOST_DM_ROTPK_BUFFER_TOO_SMALL;
    }

    memcpy(buf, (const uint8_t *)P_RSE_OTP_DM_ROTPK->rotpk[rotpk_idx], key_size);
    return TFM_PLAT_ERR_SUCCESS;
}

/**
 * @brief Table describing per-user key policy for the IAK Seed
 *
 */
static const tfm_plat_builtin_key_per_user_policy_t g_iak_seed_per_user_policy[] = {
    {.user = TFM_SP_CRYPTO, .usage = PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_SIGN_MESSAGE},
};

/**
 * @brief Table describing per-user key policy for the IAK
 *
 */
static const tfm_plat_builtin_key_per_user_policy_t g_iak_per_user_policy[] = {
#ifdef TFM_PARTITION_INITIAL_ATTESTATION
    {.user = TFM_SP_INITIAL_ATTESTATION,
#ifdef SYMMETRIC_INITIAL_ATTESTATION
        .usage = PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_EXPORT,
#else
        .usage = PSA_KEY_USAGE_SIGN_HASH,
#endif /* SYMMETRIC_INITIAL_ATTESTATION */
    },
#endif /* TFM_PARTITION_INITIAL_ATTESTATION */
#ifdef TEST_S_ATTESTATION
    {.user = TFM_SP_SECURE_TEST_PARTITION, .usage = PSA_KEY_USAGE_VERIFY_HASH},
#endif /* TEST_S_ATTESTATION */
#ifdef TEST_NS_ATTESTATION
    {.user = TFM_NS_PARTITION_ID, .usage = PSA_KEY_USAGE_VERIFY_HASH},
#endif /* TEST_NS_ATTESTATION */
#ifdef TFM_PARTITION_DPE
    {.user = TFM_SP_DPE, .usage = PSA_KEY_USAGE_SIGN_HASH},
#endif /* TFM_PARTITION_DPE */
};

#ifdef TFM_PARTITION_DELEGATED_ATTESTATION
/**
 * @brief Table describing per-user key policy for the DAK seed
 *
 */
static const tfm_plat_builtin_key_per_user_policy_t g_dak_seed_per_user_policy[] = {
    {.user = TFM_SP_DELEGATED_ATTESTATION,
     .usage = PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_SIGN_MESSAGE},
};
#endif /* TFM_PARTITION_DELEGATED_ATTESTATION */

#ifdef TFM_PARTITION_DPE
/**
 * @brief Table describing per-user key policy for the RoT CDI
 *
 */
static const tfm_plat_builtin_key_per_user_policy_t g_rot_cdi_per_user_policy[] = {
    {.user = TFM_SP_DPE,
     .usage = PSA_KEY_USAGE_DERIVE | PSA_KEY_USAGE_EXPORT |
              PSA_KEY_USAGE_SIGN_MESSAGE},
};
#endif /* TFM_PARTITION_DPE */

#ifdef TEST_S_RSE_IMAGE_VERIFICATION
/**
 * @brief Table describing per-user key policy for the RIV test key
 *
 */
static const tfm_plat_builtin_key_per_user_policy_t g_riv_test_key_per_user_policy[] = {
    {.user = TFM_SP_RSE_IMAGE_VERIFICATION, .usage = PSA_KEY_USAGE_EXPORT},
};
#endif /* TEST_S_RSE_IMAGE_VERIFICATION */

#ifdef TFM_PARTITION_RSE_BOOTLOADER_SERVICE
/**
 * @brief Table describing per-user key policy for the CM RBS image loading key
 *
 * RIV is able to export the key as it performs the image verification
 */
static const tfm_plat_builtin_key_per_user_policy_t g_cm_image_load_per_user_policy[] = {
    {.user = TFM_SP_RSE_IMAGE_VERIFICATION, .usage = PSA_KEY_USAGE_EXPORT},
};

/**
 * @brief Table describing per-user key policy for the DM RBS image loading key
 *
 * RIV is able to export the key as it performs the image verification
 */
static const tfm_plat_builtin_key_per_user_policy_t g_dm_image_load_per_user_policy[] = {
    {.user = TFM_SP_RSE_IMAGE_VERIFICATION, .usage = PSA_KEY_USAGE_EXPORT},
};
#endif /* TFM_PARTITION_RSE_BOOTLOADER_SERVICE */
/**
 * @brief Table describing per-user key policy for all the CM HOST RoTPKs
 *
 */
static const tfm_plat_builtin_key_per_user_policy_t g_cm_host_rotpk_per_user_policy[] = {
    {
        .user = TFM_NS_PARTITION_ID,
#ifdef RSE_OTP_CM_ROTPK_IS_HASH_NOT_KEY
        .usage = PSA_KEY_USAGE_EXPORT
#else
        .usage = PSA_KEY_USAGE_VERIFY_HASH
#endif
    },
};

/**
 * @brief Table describing per-user key policy for all the DM HOST RoTPKs
 *
 */
static const tfm_plat_builtin_key_per_user_policy_t g_dm_host_rotpk_per_user_policy[] = {
    {
        .user = TFM_NS_PARTITION_ID,
#ifdef RSE_OTP_DM_ROTPK_IS_HASH_NOT_KEY
        .usage = PSA_KEY_USAGE_EXPORT
#else
        .usage = PSA_KEY_USAGE_VERIFY_HASH
#endif
    },
};

/**
 * @brief Table describing per-key user policies
 *
 */
static const tfm_plat_builtin_key_policy_t g_builtin_keys_policy[] = {
    {.key_id = TFM_BUILTIN_KEY_ID_HUK, .per_user_policy = 0, .usage = PSA_KEY_USAGE_DERIVE},
    {.key_id = TFM_BUILTIN_KEY_ID_IAK_SEED,
     .per_user_policy = NUMBER_OF_ELEMENTS_OF(g_iak_seed_per_user_policy),
     .policy_ptr = g_iak_seed_per_user_policy},
    {.key_id = TFM_BUILTIN_KEY_ID_IAK,
     .per_user_policy = NUMBER_OF_ELEMENTS_OF(g_iak_per_user_policy),
     .policy_ptr = g_iak_per_user_policy},
#ifdef TFM_PARTITION_DELEGATED_ATTESTATION
    {.key_id = TFM_BUILTIN_KEY_ID_DAK_SEED,
     .per_user_policy = NUMBER_OF_ELEMENTS_OF(g_dak_seed_per_user_policy),
     .policy_ptr = g_dak_seed_per_user_policy},
#endif /* TFM_PARTITION_DELEGATED_ATTESTATION */
#ifdef TFM_PARTITION_DPE
    {.key_id = TFM_BUILTIN_KEY_ID_ROT_CDI,
     .per_user_policy = NUMBER_OF_ELEMENTS_OF(g_rot_cdi_per_user_policy),
     .policy_ptr = g_rot_cdi_per_user_policy},
#endif /* TFM_PARTITION_DPE */
#ifdef TEST_S_RSE_IMAGE_VERIFICATION
    {.key_id = TFM_BUILTIN_RIV_TEST_KEY,
     .per_user_policy = NUMBER_OF_ELEMENTS_OF(g_riv_test_key_per_user_policy),
     .policy_ptr = g_riv_test_key_per_user_policy},
#endif /* TEST_S_RSE_IMAGE_VERIFICATION */
#ifdef TFM_PARTITION_RSE_BOOTLOADER_SERVICE
    {.key_id = TFM_BUILTIN_KEY_IMAGE_LOAD_KEY_CM,
     .per_user_policy = NUMBER_OF_ELEMENTS_OF(g_cm_image_load_per_user_policy),
     .policy_ptr = g_cm_image_load_per_user_policy},
    {.key_id = TFM_BUILTIN_KEY_IMAGE_LOAD_KEY_DM,
     .per_user_policy = NUMBER_OF_ELEMENTS_OF(g_dm_image_load_per_user_policy),
     .policy_ptr = g_dm_image_load_per_user_policy},
#endif /* TFM_PARTITION_RSE_BOOTLOADER_SERVICE */
#ifdef TFM_RUNTIME_DECRYPTION
    {.key_id = TFM_BUILTIN_KEY_ID_KEK,
     .per_user_policy = 0,
     .usage = PSA_KEY_USAGE_UNWRAP | PSA_KEY_USAGE_DECRYPT},
#endif /* TFM_RUNTIME_DECRYPTION */
};

/**
 * @brief Table describing the builtin-in keys (platform keys) available in the platform. Note
 *        that to bind the keys to the tfm_builtin_key_loader driver, the lifetime must be
 *        explicitly set to the one associated to the driver, i.e. TFM_BUILTIN_KEY_LOADER_LIFETIME
 */
static const tfm_plat_builtin_key_descriptor_t g_builtin_keys_desc[] = {
    {.key_id = TFM_BUILTIN_KEY_ID_HUK,
     .slot_number = TFM_BUILTIN_KEY_SLOT_HUK,
     .lifetime = TFM_BUILTIN_KEY_LOADER_LIFETIME,
     .loader_key_func = tfm_plat_get_huk,
     .loader_key_ctx = NULL},
    {.key_id = TFM_BUILTIN_KEY_ID_IAK_SEED,
     .slot_number = TFM_BUILTIN_KEY_SLOT_IAK_SEED,
     .lifetime = CC3XX_OPAQUE_KEY_LIFETIME,
     .loader_key_func = tfm_plat_get_iak_seed,
     .loader_key_ctx = NULL},
    {.key_id = TFM_BUILTIN_KEY_ID_IAK,
     .slot_number = TFM_BUILTIN_KEY_SLOT_IAK,
     .lifetime = TFM_BUILTIN_KEY_LOADER_LIFETIME,
     .loader_key_func = tfm_plat_get_iak,
     .loader_key_ctx = NULL},
#ifdef TFM_PARTITION_DELEGATED_ATTESTATION
    {.key_id = TFM_BUILTIN_KEY_ID_DAK_SEED,
     .slot_number = TFM_BUILTIN_KEY_SLOT_DAK_SEED,
     .lifetime = TFM_BUILTIN_KEY_LOADER_LIFETIME,
     .loader_key_func = tfm_plat_get_dak_seed,
     .loader_key_ctx = NULL},
#endif /* TFM_PARTITION_DELEGATED_ATTESTATION */
#ifdef TFM_PARTITION_DPE
    {.key_id = TFM_BUILTIN_KEY_ID_ROT_CDI,
     .slot_number = TFM_BUILTIN_KEY_SLOT_ROT_CDI,
     .lifetime = TFM_BUILTIN_KEY_LOADER_LIFETIME,
     .loader_key_func = tfm_plat_get_rot_cdi,
     .loader_key_ctx = NULL},
#endif /* TFM_PARTITION_DPE */
#ifdef TEST_S_RSE_IMAGE_VERIFICATION
    {.key_id = TFM_BUILTIN_RIV_TEST_KEY,
     .slot_number = TFM_BUILTIN_KEY_SLOT_RIV_TEST_KEY,
     .lifetime = TFM_BUILTIN_KEY_LOADER_LIFETIME,
     .loader_key_func = tfm_plat_get_riv_test_key,
     .loader_key_ctx = NULL},
#endif /* TEST_S_RSE_IMAGE_VERIFICATION */
#ifdef TFM_PARTITION_RSE_BOOTLOADER_SERVICE
    {.key_id = TFM_BUILTIN_KEY_IMAGE_LOAD_KEY_CM,
     .slot_number = TFM_BUILTIN_KEY_SLOT_IMAGE_LOAD_KEY_CM,
     .lifetime = TFM_BUILTIN_KEY_LOADER_LIFETIME,
     .loader_key_func = tfm_plat_get_image_load_key_cm,
     .loader_key_ctx = NULL},
    {.key_id = TFM_BUILTIN_KEY_IMAGE_LOAD_KEY_DM,
     .slot_number = TFM_BUILTIN_KEY_SLOT_IMAGE_LOAD_KEY_DM,
     .lifetime = TFM_BUILTIN_KEY_LOADER_LIFETIME,
     .loader_key_func = tfm_plat_get_image_load_key_dm,
     .loader_key_ctx = NULL},
#endif /* TFM_PARTITION_RSE_BOOTLOADER_SERVICE */
#ifdef TFM_RUNTIME_DECRYPTION
    {.key_id = TFM_BUILTIN_KEY_ID_KEK,
     .slot_number = TFM_BUILTIN_KEY_SLOT_KEK,
     .lifetime = TFM_BUILTIN_KEY_LOADER_LIFETIME,
     .loader_key_func = tfm_plat_get_kek,
     .loader_key_ctx = NULL},
#endif /* TFM_RUNTIME_DECRYPTION */
};

size_t tfm_plat_builtin_key_get_policy_table_ptr(const tfm_plat_builtin_key_policy_t *policy_ptr[])
{
    static bool dynamic_table_set_up = false;
    static size_t dynamic_policy_table_size;
    static tfm_plat_builtin_key_policy_t dynamic_policy_table[NUMBER_OF_ELEMENTS_OF(g_builtin_keys_policy) +
                                                                RSE_ROTPK_CM_HOST_AMOUNT +
                                                                RSE_ROTPK_DM_HOST_AMOUNT];

    if (!dynamic_table_set_up) {
        tfm_plat_builtin_key_policy_t *dynamic_table_fill_ptr =
            &dynamic_policy_table[NUMBER_OF_ELEMENTS_OF(g_builtin_keys_policy)];
        memcpy(dynamic_policy_table, g_builtin_keys_policy, sizeof(g_builtin_keys_policy));
        dynamic_policy_table_size = NUMBER_OF_ELEMENTS_OF(g_builtin_keys_policy);

        for (uint32_t idx = 0; idx < RSE_ROTPK_CM_HOST_AMOUNT; idx++) {
            if (rse_cm_get_host_rotpk(idx) == CM_ROTPK_INVALID) {
                continue;
            }

            tfm_plat_builtin_key_policy_t policy = {
                .key_id = TFM_BUILTIN_KEY_HOST_CM_MIN + idx,
                .per_user_policy = NUMBER_OF_ELEMENTS_OF(g_cm_host_rotpk_per_user_policy),
                .policy_ptr = g_cm_host_rotpk_per_user_policy,
            };

            *dynamic_table_fill_ptr = policy;
            dynamic_table_fill_ptr++;
            dynamic_policy_table_size++;
        }

        for (uint32_t idx = 0; idx < RSE_ROTPK_DM_HOST_AMOUNT; idx++) {
            if (rse_dm_get_host_rotpk(idx) == DM_ROTPK_INVALID) {
                continue;
            }

            tfm_plat_builtin_key_policy_t policy = {
                .key_id = TFM_BUILTIN_KEY_HOST_DM_MIN + idx,
                .per_user_policy = NUMBER_OF_ELEMENTS_OF(g_dm_host_rotpk_per_user_policy),
                .policy_ptr = g_dm_host_rotpk_per_user_policy,
            };

            *dynamic_table_fill_ptr = policy;
            dynamic_table_fill_ptr++;
            dynamic_policy_table_size++;
        }

        dynamic_table_set_up = true;
    }

    *policy_ptr = &dynamic_policy_table[0];
    return dynamic_policy_table_size;
}

size_t tfm_plat_builtin_key_get_desc_table_ptr(const tfm_plat_builtin_key_descriptor_t *desc_ptr[])
{
    static bool dynamic_table_set_up = false;
    static size_t dynamic_desc_table_size;
    static tfm_plat_builtin_key_descriptor_t dynamic_desc_table[NUMBER_OF_ELEMENTS_OF(g_builtin_keys_desc) +
                                                                RSE_ROTPK_CM_HOST_AMOUNT +
                                                                RSE_ROTPK_DM_HOST_AMOUNT];

    if (!dynamic_table_set_up) {
        tfm_plat_builtin_key_descriptor_t *dynamic_table_fill_ptr =
            &dynamic_desc_table[NUMBER_OF_ELEMENTS_OF(g_builtin_keys_desc)];
        memcpy(dynamic_desc_table, g_builtin_keys_desc, sizeof(g_builtin_keys_desc));
        dynamic_desc_table_size = NUMBER_OF_ELEMENTS_OF(g_builtin_keys_desc);

        for (uint32_t idx = 0; idx < RSE_ROTPK_CM_HOST_AMOUNT; idx++) {
            if (rse_cm_get_host_rotpk(idx) == CM_ROTPK_INVALID) {
                continue;
            }

            tfm_plat_builtin_key_descriptor_t desc = {
                .key_id = TFM_BUILTIN_KEY_HOST_CM_MIN + idx,
                .slot_number = TFM_BUILTIN_KEY_SLOT_HOST_CM_MIN + idx,
                .lifetime = TFM_BUILTIN_KEY_LOADER_LIFETIME,
                .loader_key_func = tfm_plat_load_cm_host_key,
                .loader_key_ctx = dynamic_table_fill_ptr,
            };

            *dynamic_table_fill_ptr = desc;
            dynamic_table_fill_ptr++;
            dynamic_desc_table_size++;
        }

        for (uint32_t idx = 0; idx < RSE_ROTPK_DM_HOST_AMOUNT; idx++) {
            if (rse_dm_get_host_rotpk(idx) == DM_ROTPK_INVALID) {
                continue;
            }

            tfm_plat_builtin_key_descriptor_t desc = {
                .key_id = TFM_BUILTIN_KEY_HOST_DM_MIN + idx,
                .slot_number = TFM_BUILTIN_KEY_SLOT_HOST_DM_MIN + idx,
                .lifetime = TFM_BUILTIN_KEY_LOADER_LIFETIME,
                .loader_key_func = tfm_plat_load_dm_host_key,
                .loader_key_ctx = dynamic_table_fill_ptr,
            };

            *dynamic_table_fill_ptr = desc;
            dynamic_table_fill_ptr++;
            dynamic_desc_table_size++;
        }

        dynamic_table_set_up = true;
    }

    *desc_ptr = &dynamic_desc_table[0];
    return dynamic_desc_table_size;
}
