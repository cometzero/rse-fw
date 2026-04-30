/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <assert.h>
#include <string.h>

#include "otp.h"
#include "boot_hal.h"
#include "cc3xx_opaque_keys.h"
#include "rse_boot_measurement.h"
#include "device_definition.h"
#include "kmu_drv.h"
#include "psa/crypto.h"
#include "uart_stdout.h"
#include "fih.h"
#include "tfm_log.h"
#include "bl1_log.h"
#include "bl1_image_boot_keys.h"
#include "bl1_main_image.h"
#include "region_defs.h"
#include "pq_crypto.h"
#include "mldsa_crypto_psa.h"
#include "tfm_plat_nv_counters.h"
#include "tfm_plat_otp.h"
#include "tfm_plat_provisioning.h"
#include "rse_kmu_keys.h"
#include "rse_boot_self_tests.h"
#include "rse_postcodes.h"
#include "rse_bl1_main_helpers.h"
#include "rse_bl1_random.h"
#include "rse_rom_config.h"
#include "rse_persistent_data.h"
#include "rse_security_state.h"
#include "rse_otp_dev.h"
#include "rse_soc_uid.h"
#include "tfm_plat_shared_measurement_data.h"
#include "tfm_utils.h"

#ifdef TFM_BL1_MAIN_IMAGE_BINDING
#include "bl1_main_image_binding.h"
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */

#ifdef TFM_MEASURED_BOOT_API
#include "tfm_boot_measurement.h"
#else
enum boot_measurement_slot_t {
    BOOT_MEASUREMENT_SLOT_BL2,
};
#endif

#if defined(TEST_BL1_MAIN) && defined(PLATFORM_DEFAULT_BL1_TEST_EXECUTION)
#include "bl1_main_suites.h"
#endif /* defined(TEST_BL1_MAIN) && defined(PLATFORM_DEFAULT_BL1_TEST_EXECUTION) */

/* Disable both semihosting code and argv usage for main */
#if defined(__ARMCC_VERSION) && (__ARMCC_VERSION >= 6010050)
__asm("  .global __ARM_use_no_argv\n");
#endif

uint8_t computed_bl1_main_hash[32];

static fih_ret bl1_main_validate_image(uint32_t image_id, bl1_main_image_t *image);

static inline bool bl1_main_image_is_insecure(const bl1_main_image_t *image)
{
    return (image->protected_values.flags & TFM_BL1_MAIN_IMAGE_FLAG_INSECURE_ZERO_KEY) != 0U;
}

#ifdef TFM_BL1_MAIN_IMAGE_BINDING
static fih_ret bl1_main_record_binding_signer(uint8_t *binding_context,
                                              size_t *binding_context_size,
                                              size_t *successful_signer_count,
                                              uint32_t signer_idx,
                                              const uint8_t *rotpk_hash,
                                              size_t rotpk_hash_size)
{
    psa_hash_operation_t hash_op = PSA_HASH_OPERATION_INIT;
    psa_status_t status;

    status = psa_hash_setup(&hash_op, (psa_algorithm_t)TFM_BL1_MAIN_MEASUREMENT_HASH_ALG);
    if (status != PSA_SUCCESS) {
        FIH_RET(fih_ret_encode_zero_equality(status));
    }

    if (*successful_signer_count != 0U) {
        status = psa_hash_update(&hash_op, binding_context, *binding_context_size);
    }
    if (status == PSA_SUCCESS) {
        status = psa_hash_update(&hash_op, (const uint8_t *)&signer_idx, sizeof(signer_idx));
    }
    if (status == PSA_SUCCESS) {
        status = psa_hash_update(&hash_op, rotpk_hash, rotpk_hash_size);
    }
    if (status != PSA_SUCCESS) {
        (void)psa_hash_abort(&hash_op);
        FIH_RET(fih_ret_encode_zero_equality(status));
    }

    status = psa_hash_finish(&hash_op, binding_context,
                             TFM_BL1_MAIN_MEASUREMENT_HASH_MAX_SIZE,
                             binding_context_size);
    if (status != PSA_SUCCESS) {
        (void)psa_hash_abort(&hash_op);
        FIH_RET(fih_ret_encode_zero_equality(status));
    }

    (*successful_signer_count)++;

    FIH_RET(FIH_SUCCESS);
}

static fih_ret bl1_main_setup_binding_key(void)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    enum tfm_plat_err_t plat_err;
    uint8_t binding_context[TFM_BL1_MAIN_MEASUREMENT_HASH_MAX_SIZE];
    uint8_t rotpk_hash[TFM_BL1_MAIN_ROTPK_HASH_MAX_SIZE];
    size_t binding_context_size = 0;
    size_t successful_signer_count = 0;
    size_t rotpk_hash_size;
    uint32_t idx;
#ifdef TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES
    enum tfm_bl1_key_policy_t policy;
#endif

    memset(binding_context, 0, sizeof(binding_context));

    for (idx = 0; idx < TFM_BL1_MAIN_SIGNER_AMOUNT; idx++) {
#ifdef TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES
        FIH_CALL(bl1_otp_get_key_policy, fih_rc, TFM_BL1_KEY_ROTPK_0 + idx, &policy);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            FIH_RET(fih_rc);
        }
#endif

        FIH_CALL(bl1_otp_read_key, fih_rc, TFM_BL1_KEY_ROTPK_0 + idx,
                 rotpk_hash, sizeof(rotpk_hash), &rotpk_hash_size);
#ifdef TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS) && FIH_EQ(policy, TFM_BL1_KEY_MIGHT_SIGN)) {
            continue;
        }
#endif
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            FIH_RET(fih_rc);
        }

        FIH_CALL(bl1_main_record_binding_signer, fih_rc,
                 binding_context, &binding_context_size, &successful_signer_count,
                 idx, rotpk_hash, rotpk_hash_size);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            FIH_RET(fih_rc);
        }
    }

    if (successful_signer_count == 0U) {
        FIH_RET(FIH_FAILURE);
    }

    plat_err = rse_setup_image_binding_key(binding_context, binding_context_size);
    FIH_RET(fih_ret_encode_zero_equality(plat_err));
}
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */

fih_int bl1_main_select_image(void)
{
    FIH_RET(0);
}

fih_int bl1_main_rollback_image(void)
{
    FIH_RET(0);
}

static int32_t bl1_main_crypto_init(void)
{
    enum kmu_error_t kmu_err;
    psa_status_t status;
    uint8_t prbg_seed[KMU_PRBG_SEED_LEN];
    enum tfm_plat_err_t plat_err;

    rse_bl1_random_set_noise_source_config();
    rse_bl1_random_set_sp800_90b_continuous_health_tests_thresholds();

    status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_CRYPTO_INIT_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_CRYPTO_INIT_FAILED;
    }

    rse_set_major_postcode(RSE_MAJOR_POSTCODE_CRYPTO_INIT_COMPLETE);

    fih_delay_init();

#ifdef RSE_ENABLE_ROM_SELF_TESTS
    const rse_boot_self_test_ret_t self_tests = rse_boot_do_boot_self_tests();
    if (!RSE_BOOT_SELF_TESTS_CHECK_OK(self_tests)) {
        return (int32_t)self_tests;
    }

    rse_set_major_postcode(RSE_MAJOR_POSTCODE_ROM_SELF_TEST_PASS);
#endif /* RSE_ENABLE_ROM_SELF_TESTS */

    status = psa_generate_random(prbg_seed, sizeof(prbg_seed));
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_PRBG_SEED_GENERATE_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_PRBG_SEED_GENERATE_FAILED;
    }

    kmu_err = kmu_init(&KMU_DEV_S, prbg_seed);
    if (kmu_err != KMU_ERROR_NONE) {
        return kmu_err;
    }

    plat_err = rse_setup_cc3xx_pka_sram_encryption_key();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    return 0;
}

#ifdef TFM_MEASURED_BOOT_API
static struct rse_boot_measurement_metadata_t bl2_metadata = {
    .measurement_algo = TFM_BL1_MAIN_MEASUREMENT_HASH_ALG,
    .sw_type = "BL2",
    .sw_type_size = sizeof("BL2") - 1,
};

static void collect_bl1_main_measurement(void)
{
    struct rse_boot_measurement_metadata_t bl1_main_metadata = {
        .measurement_algo = TFM_BL1_MAIN_MEASUREMENT_HASH_ALG,
        .signer = {
            .signer_id = { 0 },
            .signer_id_size = 0,
        },
        .sw_type = "BL1_MAIN",
        .sw_type_size = sizeof("BL1_MAIN") - 1,
        .version = { 0 },
        .countersigner_amount = 0,
    };

    memset(&bl1_main_metadata.countersigners, 0, sizeof(bl1_main_metadata.countersigners));

    /* Use the OTP patch version as the BL1 main measurement revision */
    bl1_main_metadata.version = (struct rse_boot_measurement_version){
        TFM_BL1_MAIN_VERSION_MAJOR,
        TFM_BL1_MAIN_VERSION_MINOR,
        (uint16_t)(RSE_PERSISTENT_DATA->bl1_data.bl1_main_patch_version & 0xFFu),
        0,
    };

    if (boot_store_measurement(BOOT_MEASUREMENT_SLOT_BL1_MAIN,
                               RSE_PERSISTENT_DATA->bl1_data.bl1_main_hash,
                               sizeof(RSE_PERSISTENT_DATA->bl1_data.bl1_main_hash),
                               &bl1_main_metadata, true)) {
        WARN("Failed to store boot measurement of BL1 main\n");
    }

    RSE_PERSISTENT_DATA->bl1_data.bl1_main_patch_version = 0;
}

static fih_ret add_signer_measurement(uint8_t *rotpk_hash, size_t rotpk_hash_size)
{
    if (bl2_metadata.signer.signer_id_size == 0) {
        /* Store signer */
        if (sizeof(bl2_metadata.signer.signer_id) < rotpk_hash_size) {
            FIH_RET(FIH_FAILURE);
        }

        bl2_metadata.signer.signer_id_size = rotpk_hash_size;
        memcpy(bl2_metadata.signer.signer_id, rotpk_hash, rotpk_hash_size);
    } else {
        /* Store next countersigner */
        if (bl2_metadata.countersigner_amount >= COUNTERSIGNER_MAX_AMOUNT) {
            FIH_RET(FIH_FAILURE);
        }

        if (sizeof(bl2_metadata.countersigners[bl2_metadata.countersigner_amount].signer_id) < rotpk_hash_size) {
            FIH_RET(FIH_FAILURE);
        }

        bl2_metadata.countersigners[bl2_metadata.countersigner_amount].signer_id_size = rotpk_hash_size;
        memcpy(bl2_metadata.countersigners[bl2_metadata.countersigner_amount].signer_id, rotpk_hash, rotpk_hash_size);
        bl2_metadata.countersigner_amount++;
    }

    FIH_RET(FIH_SUCCESS);
}

static fih_ret submit_boot_measurement(const bl1_main_image_t *image)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    static uint8_t measurement_hash[TFM_BL1_MAIN_MEASUREMENT_HASH_MAX_SIZE];
    static size_t measurement_hash_size;
    psa_status_t status;
    struct rse_boot_measurement_version image_version = {
        image->protected_values.version.major,
        image->protected_values.version.minor,
        image->protected_values.version.revision,
        image->protected_values.version.build_num,
    };

    /* Calculate the image hash for measured boot */
    status = psa_hash_compute((psa_algorithm_t)TFM_BL1_MAIN_MEASUREMENT_HASH_ALG,
                               (uint8_t *)&image->protected_values,
                               sizeof(image->protected_values),
                               measurement_hash, sizeof(measurement_hash),
                               &measurement_hash_size);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_SUBMIT_MEASUREMENT_HASH_COMPUTE_FAILED);
        ERROR("Boot measurement failed\n");
        FIH_RET(fih_ret_encode_zero_equality(TFM_PLAT_ERR_BL1_MAIN_SUBMIT_MEASUREMENT_HASH_COMPUTE_FAILED));
    }

    bl2_metadata.version = image_version;

    /* Save the boot measurement of the BL2 image. */
    fih_rc = fih_ret_encode_zero_equality(boot_store_measurement(BOOT_MEASUREMENT_SLOT_BL2,
                                                                 measurement_hash,
                                                                 measurement_hash_size,
                                                                 &bl2_metadata, true));
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        WARN("Failed to store boot measurement of BL2\n");
    }

    FIH_RET(FIH_SUCCESS);
}
#endif /* TFM_MEASURED_BOOT_API */

static fih_ret is_image_security_counter_valid(bl1_main_image_t *img)
{
    uint32_t security_counter;
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    enum tfm_plat_err_t plat_err;

    plat_err = tfm_plat_read_nv_counter(PLAT_NV_COUNTER_BL1_0,
                                        sizeof(security_counter),
                                        (uint8_t *)&security_counter);
    fih_rc = fih_ret_encode_zero_equality(plat_err);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        FIH_RET(fih_rc);
    }

    /* Encodes 0 to true and 1 to false, so the actual comparison is flipped */
    FIH_RET(
        fih_ret_encode_zero_equality(security_counter
                                     > img->protected_values.security_counter));
}

static fih_ret validate_image_signature(bl1_main_image_t *img,
                                        struct tfm_bl1_image_signature_t *sig,
                                        enum tfm_bl1_key_id_t key_id,
                                        uint8_t *measurement_hash,
                                        size_t measurement_hash_size)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    uint8_t rotpk[TFM_BL1_MAIN_ROTPK_MAX_SIZE];
    uint8_t *p_rotpk;
    size_t rotpk_size;
    uint8_t rotpk_hash[TFM_BL1_MAIN_ROTPK_HASH_MAX_SIZE];
    enum tfm_bl1_hash_alg_t key_hash_alg;
    enum tfm_bl1_key_type_t key_type;
    size_t rotpk_hash_size;
    psa_status_t status;

    if (sig->sig_len > sizeof(sig->sig)) {
        ERROR("Invalid signature length\n");
        FIH_RET(FIH_FAILURE);
    }

    assert(TFM_BL1_MAIN_ROTPK_MAX_SIZE >= TFM_BL1_MAIN_ROTPK_HASH_MAX_SIZE);

    FIH_CALL(bl1_otp_read_key, fih_rc, key_id, rotpk, sizeof(rotpk), &rotpk_size);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("ROTPK not provisioned\n");
        FIH_RET(fih_rc);
    }

#if defined(TFM_BL1_ENABLE_SHA256) && defined(TFM_BL1_ENABLE_SHA384)
    FIH_CALL(bl1_otp_get_key_hash_alg, fih_rc, key_id, &key_hash_alg);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("Key type lookup failure\n");
        FIH_RET(fih_rc);
    }
#elif defined(TFM_BL1_ENABLE_SHA256)
    key_hash_alg = TFM_BL1_HASH_ALG_SHA256;
#elif defined(TFM_BL1_ENABLE_SHA384)
    key_hash_alg = TFM_BL1_HASH_ALG_SHA384;
#else
    #error No TFM_BL1_MAIN ROTPK hash algorithms enabled
#endif /* defined(TFM_BL1_ENABLE_SHA256) && defined(TFM_BL1_ENABLE_SHA384) */

    assert(rotpk_size <= TFM_BL1_MAIN_ROTPK_HASH_MAX_SIZE);

    if (sig->rotpk_len > sizeof(sig->rotpk)) {
        ERROR("Image ROTPK hash size mismatch\n");
        FIH_RET(FIH_FAILURE);
    }

    status = psa_hash_compute((psa_algorithm_t)key_hash_alg,
                               sig->rotpk, sig->rotpk_len,
                               rotpk_hash, sizeof(rotpk_hash), &rotpk_hash_size);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_EMBED_ROTPK_HASH_COMPUTE_FAILED);
        ERROR("Hash function failure\n");
        FIH_RET(fih_ret_encode_zero_equality(TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_EMBED_ROTPK_HASH_COMPUTE_FAILED));
    }

    if (memcmp(rotpk, rotpk_hash, rotpk_size) != 0) {
        ERROR("Image ROTPK mismatch\n");
        FIH_RET(FIH_FAILURE);
    }

    p_rotpk = sig->rotpk;
    rotpk_size = sig->rotpk_len;

#if defined(TFM_BL1_MAIN_ENABLE_ECDSA) && defined(TFM_BL1_MAIN_ENABLE_LMS) && defined(TFM_BL1_MAIN_ENABLE_MLDSA)
    FIH_CALL(bl1_otp_get_key_type, fih_rc, key_id, &key_type);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("Key type lookup failure\n");
        FIH_RET(fih_rc);
    }
#elif defined(TFM_BL1_MAIN_ENABLE_ECDSA)
    key_type = TFM_BL1_KEY_TYPE_ECDSA;
#elif defined(TFM_BL1_MAIN_ENABLE_LMS)
    key_type = TFM_BL1_KEY_TYPE_LMS;
#elif defined(TFM_BL1_MAIN_ENABLE_MLDSA)
    key_type = TFM_BL1_KEY_TYPE_MLDSA;
#else
    #error No TFM_BL1_MAIN authenication methods enabled
#endif

    switch(key_type) {
    case TFM_BL1_KEY_TYPE_ECDSA:
#ifdef TFM_BL1_MAIN_ENABLE_ECDSA
        FIH_CALL(bl1_ecdsa_verify, fih_rc, TFM_BL1_MAIN_ECDSA_CURVE,
                                           p_rotpk, rotpk_size,
                                           measurement_hash,
                                           measurement_hash_size,
                                           sig->sig,
                                           sig->sig_len);
        break;
#else
        ERROR("ECDSA key type but ECDSA support not enabled\n");
        FIH_RET(FIH_FAILURE);
#endif
    case TFM_BL1_KEY_TYPE_LMS:
#ifdef TFM_BL1_MAIN_ENABLE_LMS
        FIH_CALL(pq_crypto_verify, fih_rc, p_rotpk, rotpk_size,
                                           (uint8_t *)&img->protected_values,
                                           sizeof(img->protected_values),
                                           sig->sig,
                                           sig->sig_len);
        break;
#else
        ERROR("LMS key type but LMS support not enabled\n");
        FIH_RET(FIH_FAILURE);
#endif
    case TFM_BL1_KEY_TYPE_MLDSA:
#ifdef TFM_BL1_MAIN_ENABLE_MLDSA
        INFO("Starting ML-DSA verification\n");
        FIH_CALL(mldsa_crypto_verify, fih_rc, p_rotpk,
                sig->sig, sig->sig_len,
                (uint8_t *)&img->protected_values,
                sizeof(img->protected_values), 0);
        break;
#else
        ERROR("MLDSA key type but MLDSA support not enabled\n");
        FIH_RET(FIH_FAILURE);
#endif
    default:
        ERROR("Unknown key type\n");
        FIH_RET(FIH_FAILURE);
    }

    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("Signature validation failed\n");
        FIH_RET(FIH_FAILURE);
    }

#ifdef TFM_MEASURED_BOOT_API
    /* At this point there is a valid and decrypted BL2 image in the RAM at
     * address BL2_IMAGE_START.
     */
    FIH_CALL(add_signer_measurement, fih_rc, rotpk_hash, rotpk_hash_size);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        FIH_RET(fih_rc);
    }
#endif /* TFM_MEASURED_BOOT_API */

    FIH_RET(FIH_SUCCESS);
}

static fih_ret is_image_signature_valid(bl1_main_image_t *img)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    static uint8_t hash[TFM_BL1_MAIN_MEASUREMENT_HASH_MAX_SIZE];
    static size_t hash_size;
    uint32_t idx;
#ifdef TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES
    enum tfm_bl1_key_policy_t policy;
#endif
    psa_status_t status;

    /* Calculate the image hash for measured boot */
    status = psa_hash_compute((psa_algorithm_t)TFM_BL1_MAIN_MEASUREMENT_HASH_ALG,
                               (uint8_t *)&img->protected_values,
                               sizeof(img->protected_values),
                               hash, sizeof(hash),
                               &hash_size);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_IS_IMAGE_VALID_HASH_COMPUTE_FAILED);
        ERROR("Boot measurement failed\n");
        FIH_RET(fih_ret_encode_zero_equality(TFM_PLAT_ERR_BL1_MAIN_IS_IMAGE_VALID_HASH_COMPUTE_FAILED));
    }

    for (idx = 0; idx < TFM_BL1_MAIN_SIGNER_AMOUNT; idx++) {
#ifdef TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES
        FIH_CALL(bl1_otp_get_key_policy, fih_rc, TFM_BL1_KEY_ROTPK_0 + idx, &policy);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            FIH_RET(fih_rc);
        }
#endif

        FIH_CALL(validate_image_signature, fih_rc, img,
                                                   &img->header.sigs[idx],
                                                   TFM_BL1_KEY_ROTPK_0 + idx,
                                                   hash, hash_size);

#ifdef TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES
        if (FIH_EQ(policy, TFM_BL1_KEY_MIGHT_SIGN)) {
            continue;
        }
#endif
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            FIH_RET(fih_rc);
        }
    }

    FIH_RET(FIH_SUCCESS);
}

#ifndef TEST_BL1_MAIN
static
#endif
fih_ret bl1_main_validate_image_at_addr(bl1_main_image_t *image)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    FIH_CALL(is_image_signature_valid, fih_rc, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image signature failed to validate\n");
        FIH_RET(fih_rc);
    }

    FIH_CALL(is_image_security_counter_valid, fih_rc, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image security_counter failed to validate\n");
        FIH_RET(fih_rc);
    }

    FIH_RET(FIH_SUCCESS);
}

#ifdef TFM_BL1_MAIN_IMAGE_BINDING
static fih_ret bl1_main_finish_first_verified_boot(uint32_t image_id,
                                                   bl1_main_image_t *image)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    FIH_CALL(bl1_main_setup_binding_key, fih_rc);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image binding key derivation failed\n");
        FIH_RET(fih_rc);
    }

    FIH_CALL(bl1_main_do_image_binding, fih_rc, image, image_id);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image binding failed\n");
        FIH_RET(fih_rc);
    }
    INFO("BL2 image binding completed successfully\n");

#ifdef TFM_MEASURED_BOOT_API
    FIH_CALL(submit_boot_measurement, fih_rc, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 boot measurement submission failure\n");
        FIH_RET(fih_rc);
    }
    INFO("BL2 boot measurement submitted successfully\n");
#endif /* TFM_MEASURED_BOOT_API */

    FIH_RET(FIH_SUCCESS);
}
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */

fih_ret copy_image(uint32_t image_id, bl1_main_image_t *image)
{
#ifdef TFM_BL1_MEMORY_MAPPED_FLASH
    bl1_main_image_t *image_to_copy;
    /* If we have memory-mapped flash, we can do the decrypt directly from the
     * flash and output to the SRAM. This is significantly faster if the AES
     * invocation calls through to a crypto accelerator with a DMA, and slightly
     * faster otherwise.
     */
    image_to_copy = (bl1_main_image_t *)(FLASH_BL1_BASE_ADDRESS +
                       bl1_image_get_flash_offset(image_id));

    /*
     * bl1_main_image_t contains extra bytes at the end as the raw[] field is
     * calculated for max header size. Copy according the real size.
     */
    memcpy(image, image_to_copy,
           offsetof(bl1_main_image_t, protected_values.encrypted_data.data) +
           sizeof(image->protected_values.encrypted_data.data));
#else
    /* If the flash isn't memory-mapped, defer to the flash driver to copy the
     * entire block in to SRAM. We'll then do the decrypt in-place.
     */
    bl1_image_copy_to_sram(image_id, (uint8_t *)image);
#endif /* TFM_BL1_MEMORY_MAPPED_FLASH */

    rse_set_major_postcode(RSE_MAJOR_POSTCODE_BL1_MAIN_LOAD_COMPLETE);

    FIH_RET(FIH_SUCCESS);
}

static inline struct boot_arm_vector_table *bl1_main_vector_table_from_image(bl1_main_image_t *image)
{
    return (struct boot_arm_vector_table *)((uintptr_t)image +
           offsetof(bl1_main_image_t, protected_values.encrypted_data.data));
}

#if defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
static fih_ret check_image_soc_unique_id(uint32_t image_id)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    uint32_t image_soc_unique_id[
        sizeof(((bl1_main_image_t *)0)->protected_values.soc_unique_id) /
        sizeof(uint32_t)];
    const uintptr_t otp_soc_unique_id_addr = (const uintptr_t)P_RSE_OTP_SOC_ID->unique_id;
    const uint32_t *otp_soc_unique_id = (const uint32_t *)otp_soc_unique_id_addr;

    _Static_assert(
        (sizeof(((bl1_main_image_t *)0)->protected_values.soc_unique_id) %
         sizeof(uint32_t)) == 0,
        "SoC unique ID size must be word-aligned");

    FIH_CALL(bl1_main_get_image_soc_unique_id, fih_rc, image_id,
             (uint8_t *)image_soc_unique_id);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        FIH_RET(fih_rc);
    }

    for (size_t idx = 0; idx < ARRAY_SIZE(image_soc_unique_id); idx++) {
        if (image_soc_unique_id[idx] != otp_soc_unique_id[idx]) {
            FIH_RET(FIH_FAILURE);
        }
    }

    FIH_RET(FIH_SUCCESS);
}
static fih_ret bl1_main_check_insecure_image_soc_unique_id(uint32_t image_id,
                                                           const bl1_main_image_t *image)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    if (!bl1_main_image_is_insecure(image)) {
        FIH_RET(FIH_SUCCESS);
    }

    FIH_CALL(check_image_soc_unique_id, fih_rc, image_id);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 insecure image is not SoC UID bound\n");
        FIH_RET(fih_rc);
    }

    FIH_RET(FIH_SUCCESS);
}
#else
static fih_ret bl1_main_check_insecure_image_soc_unique_id(uint32_t image_id,
                                                           const bl1_main_image_t *image)
{
    FIH_RET(FIH_SUCCESS);
}
#endif /* defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER) */

static fih_ret check_image_protected_values(uint32_t image_id,
                                            uint32_t image_load_addr)
{
    uintptr_t image_end;
    const uintptr_t bl1_code_end = BL1_MAIN_CODE_START + BL1_MAIN_CODE_SIZE;
    const uintptr_t loadable_vm_end = PERSISTENT_DATA_BASE;
    const size_t image_size = BL1_MAIN_HEADER_SIZE + BL1_MAIN_LOAD_CODE_SIZE;

    if (image_load_addr > UINTPTR_MAX - image_size) {
        FIH_RET(FIH_FAILURE);
    }

    image_end = image_load_addr + image_size;

    /* BL1 main executes from the bottom of VM0, and the upper
     * persistent-data / OTP-emulation window is still needed
     * when the next image is loaded, so the image must not
     * overlap either region
     */
    if ((image_load_addr < bl1_code_end) || (image_end > loadable_vm_end)) {
        FIH_RET(FIH_FAILURE);
    }

#if defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    FIH_CALL(check_image_soc_unique_id, fih_rc, image_id);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        FIH_RET(fih_rc);
    }
#endif /* defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER) */

    FIH_RET(FIH_SUCCESS);
}

static fih_ret attempt_image_boot(uint32_t image_id, uint32_t *image_load_addr)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    INFO("Attempting to boot image %d\n", image_id);

    fih_rc = fih_ret_encode_zero_equality(rse_bl1_main_pre_load(image_id));
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        rse_bl1_main_error_state(fih_rc);
        FIH_PANIC;
    }

    FIH_CALL(bl1_main_get_image_load_addr, fih_rc, image_id, image_load_addr);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image load address read failed\n");
        FIH_RET(fih_rc);
    }

    FIH_CALL(check_image_protected_values, fih_rc, image_id, *image_load_addr);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image protected values are invalid\n");
        FIH_RET(fih_rc);
    }

    rse_set_major_postcode(RSE_MAJOR_POSTCODE_BL1_MAIN_LOAD_START);
    FIH_CALL(bl1_main_validate_image, fih_rc, image_id,
             (bl1_main_image_t *)*image_load_addr);

    FIH_RET(fih_rc);
}

#ifdef TFM_BL1_MAIN_IMAGE_ENCRYPTION
#ifndef TEST_BL1_MAIN
static
#endif
fih_ret decrypt_image(uint32_t image_id, bl1_main_image_t *image)
{
    bl1_main_image_t *image_to_decrypt;
    uint32_t key_buf[32 / sizeof(uint32_t)];
    uint8_t label[] = "BL2_DECRYPTION_KEY";
    const size_t key_size = 32; /* 256-bit key size */
    psa_key_id_t derivation_key_id;
    psa_key_id_t decryption_key_id;
    psa_key_attributes_t key_attr = psa_key_attributes_init();
    psa_status_t status;
    size_t output_length = 0;

#ifdef TFM_BL1_MEMORY_MAPPED_FLASH
    image_to_decrypt = (bl1_main_image_t *)(FLASH_BL1_BASE_ADDRESS +
                       bl1_image_get_flash_offset(image_id));
#else
    image_to_decrypt = image;
#endif /* TFM_BL1_MEMORY_MAPPED_FLASH */

    /* As the security counter is an attacker controlled parameter, bound the
     * values to a sensible range. In this case, we choose 1024 as the bound as
     * it is the same as the max amount of signatures as a H=10 LMS key.
     */
    if (image->protected_values.security_counter >= 1024) {
        FIH_RET(FIH_FAILURE);
    }

    status = cc3xx_get_opaque_key(RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY,
                                  &derivation_key_id);
    if (status != PSA_SUCCESS) {
        FIH_RET(fih_ret_encode_zero_equality(status));
    }

    /* The image security counter is used as a KDF input */
    status = bl1_derive_key(derivation_key_id, label, sizeof(label),
                            (uint8_t *)&image->protected_values.security_counter,
                            sizeof(image->protected_values.security_counter),
                            (uint8_t *)key_buf, sizeof(key_buf));
    if (status != PSA_SUCCESS) {
        FIH_RET(fih_ret_encode_zero_equality(status));
    }

    psa_set_key_type(&key_attr, PSA_KEY_TYPE_AES);
    psa_set_key_algorithm(&key_attr, PSA_ALG_CTR);
    psa_set_key_usage_flags(&key_attr, PSA_KEY_USAGE_DECRYPT);
    psa_set_key_lifetime(&key_attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_bits(&key_attr, key_size * 8);

    status = psa_import_key(&key_attr, (uint8_t *)key_buf, key_size, &decryption_key_id);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_IMPORT_KEY_FAILED);
        FIH_RET(fih_ret_encode_zero_equality(TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_IMPORT_KEY_FAILED));
    }

    status = psa_cipher_decrypt(decryption_key_id,
                                PSA_ALG_CTR,
                                (const uint8_t *)&image_to_decrypt->protected_values.ctr_iv,
                                sizeof(image_to_decrypt->protected_values.ctr_iv) +
                                sizeof(image_to_decrypt->protected_values.encrypted_data),
                                (uint8_t *)&image->protected_values.encrypted_data,
                                sizeof(image->protected_values.encrypted_data),
                                &output_length);
    if (status != PSA_SUCCESS) {
        (void)psa_destroy_key(decryption_key_id);
        /* Image decryption failure is non-fatal: BL1 will enter recovery mode.
         * See the FIH_CALL(bl1_main_validate_image, ...) call.
         */
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_CIPHER_DECRYPT_FAILED);
        FIH_RET(fih_ret_encode_zero_equality(TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_CIPHER_DECRYPT_FAILED));
    }

    if (output_length != sizeof(image->protected_values.encrypted_data)) {
        (void)psa_destroy_key(decryption_key_id);
        FIH_RET(FIH_FAILURE);
    }

    status = psa_destroy_key(decryption_key_id);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_DESTROY_KEY_FAILED);
        FIH_RET(fih_ret_encode_zero_equality(TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_DESTROY_KEY_FAILED));
    }

    if (image->protected_values.encrypted_data.decrypt_magic
            != TFM_BL1_MAIN_IMAGE_DECRYPT_MAGIC_EXPECTED) {
        FIH_RET(FIH_FAILURE);
    }

    FIH_RET(FIH_SUCCESS);
}
#endif /* TFM_BL1_MAIN_IMAGE_ENCRYPTION */

#if !defined(TFM_BL1_MAIN_IMAGE_BINDING) && !defined(TFM_BL1_MAIN_IMAGE_ENCRYPTION)
/* Binding - OFF,  Encryption - OFF */
static fih_ret bl1_main_validate_image(uint32_t image_id, bl1_main_image_t *image)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    FIH_CALL(copy_image, fih_rc, image_id, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image failed to copy\n");
        FIH_RET(fih_rc);
    }

    FIH_CALL(bl1_main_validate_image_at_addr, fih_rc, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image failed to validate\n");
        FIH_RET(fih_rc);
    }
    INFO("BL2 image validated successfully\n");

    FIH_CALL(bl1_main_check_insecure_image_soc_unique_id, fih_rc, image_id, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image insecure-state transition failed\n");
        FIH_RET(fih_rc);
    }

    FIH_CALL(bl1_prepare_insecure_image_boot, fih_rc, image, false);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image insecure-state transition failed\n");
        FIH_RET(fih_rc);
    }

#ifdef TFM_MEASURED_BOOT_API
    FIH_CALL(submit_boot_measurement, fih_rc, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 boot measurement submission failure\n");
        FIH_RET(fih_rc);
    }
    INFO("BL2 boot measurement submitted successfully\n");
#endif /* TFM_MEASURED_BOOT_API */

    FIH_RET(FIH_SUCCESS);
}
#elif !defined(TFM_BL1_MAIN_IMAGE_BINDING) && defined(TFM_BL1_MAIN_IMAGE_ENCRYPTION)
/* Binding - OFF,  Encryption - ON */
static fih_ret bl1_main_validate_image(uint32_t image_id, bl1_main_image_t *image)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    FIH_CALL(copy_image, fih_rc, image_id, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image failed to copy\n");
        FIH_RET(fih_rc);
    }

    FIH_CALL(bl1_main_validate_image_at_addr, fih_rc, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image failed to validate\n");
        FIH_RET(fih_rc);
    }
    INFO("BL2 image validated successfully\n");

    FIH_CALL(bl1_main_check_insecure_image_soc_unique_id, fih_rc, image_id, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image insecure-state transition failed\n");
        FIH_RET(fih_rc);
    }

    FIH_CALL(bl1_prepare_insecure_image_boot, fih_rc, image, true);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image insecure-state transition failed\n");
        FIH_RET(fih_rc);
    }

    FIH_CALL(decrypt_image, fih_rc, image_id, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image failed to decrypt\n");
        FIH_RET(fih_rc);
    }
    INFO("BL2 image decrypted successfully\n");

#ifdef TFM_MEASURED_BOOT_API
    FIH_CALL(submit_boot_measurement, fih_rc, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 boot measurement submission failure\n");
        FIH_RET(fih_rc);
    }
    INFO("BL2 boot measurement submitted successfully\n");
#endif /* TFM_MEASURED_BOOT_API */

    FIH_RET(FIH_SUCCESS);
}

#elif defined(TFM_BL1_MAIN_IMAGE_BINDING) && !defined(TFM_BL1_MAIN_IMAGE_ENCRYPTION)
/* Binding - ON, Encryption - OFF */
static fih_ret bl1_main_validate_image(uint32_t image_id, bl1_main_image_t *image)
{
    enum tfm_plat_err_t plat_err;
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    FIH_CALL(copy_image, fih_rc, image_id, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image failed to copy\n");
        FIH_RET(fih_rc);
    }
    INFO("BL2 image copied successfully\n");

    FIH_CALL(is_binding_tag_present, fih_rc, image);
    if (FIH_EQ(fih_rc, FIH_SUCCESS)) {
        /* Subsequent boot */
        INFO("BL2 image binding tag present; Validate image binding\n");
        FIH_CALL(bl1_main_check_insecure_image_soc_unique_id, fih_rc, image_id, image);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image insecure-state transition failed\n");
            FIH_RET(fih_rc);
        }
        FIH_CALL(bl1_prepare_insecure_image_boot, fih_rc, image, false);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image insecure-state transition failed\n");
            FIH_RET(fih_rc);
        }
        FIH_CALL(bl1_main_setup_binding_key, fih_rc);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image binding key derivation failed\n");
            FIH_RET(fih_rc);
        }
        FIH_CALL(bl1_main_validate_image_binding, fih_rc, image);
        if (FIH_EQ(fih_rc, FIH_SUCCESS)) {

            INFO("BL2 image binding verified successfully\n");
            FIH_CALL(is_image_security_counter_valid, fih_rc, image);
            if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
                ERROR("BL2 image security_counter failed to validate\n");
                FIH_RET(fih_rc);
            }

        } else {
            ERROR("BL2 image binding verification failed\n");

            plat_err = bl1_invalidate_binding_key();
            if (plat_err != TFM_PLAT_ERR_SUCCESS) {
                ERROR("BL2 image binding key invalidation failed\n");
                FIH_RET(fih_ret_encode_zero_equality(plat_err));
            }

            /* Continue with asymmetric verification */
            FIH_CALL(bl1_main_validate_image_at_addr, fih_rc, image);
            if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
                ERROR("BL2 image failed to validate\n");
                FIH_RET(fih_rc);
            }
            FIH_CALL(bl1_main_check_insecure_image_soc_unique_id, fih_rc, image_id, image);
            if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
                ERROR("BL2 image insecure-state transition failed\n");
                FIH_RET(fih_rc);
            }
            FIH_CALL(bl1_prepare_insecure_image_boot, fih_rc, image, false);
            if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
                ERROR("BL2 image insecure-state transition failed\n");
                FIH_RET(fih_rc);
            }
            FIH_CALL(bl1_main_finish_first_verified_boot, fih_rc, image_id, image);
            if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
                FIH_RET(fih_rc);
            }
        }
    } else {
        /* First boot */
        INFO("BL2 image binding tag not present; Verifying signature\n");
        /* Continue with asymmetric verification */
        FIH_CALL(bl1_main_validate_image_at_addr, fih_rc, image);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image failed to validate\n");
            FIH_RET(fih_rc);
        }

        FIH_CALL(bl1_main_check_insecure_image_soc_unique_id, fih_rc, image_id, image);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image insecure-state transition failed\n");
            FIH_RET(fih_rc);
        }
        FIH_CALL(bl1_prepare_insecure_image_boot, fih_rc, image, false);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image insecure-state transition failed\n");
            FIH_RET(fih_rc);
        }

        INFO("BL2 image signature validated; Bind the image \n");
        FIH_CALL(bl1_main_finish_first_verified_boot, fih_rc, image_id, image);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            FIH_RET(fih_rc);
        }

    }

    FIH_RET(FIH_SUCCESS);
}

#elif defined(TFM_BL1_MAIN_IMAGE_BINDING) && defined(TFM_BL1_MAIN_IMAGE_ENCRYPTION)
/* Binding - ON,  Encryption - ON */

static fih_ret copy_image_header(uint32_t image_id, struct bl1_main_image_t *image)
{
#ifndef TFM_BL1_MEMORY_MAPPED_FLASH
    FIH_DECLARE(fih_rc, FIH_FAILURE);
#endif

#ifdef TFM_BL1_MEMORY_MAPPED_FLASH
    struct bl1_main_image_t *image_to_copy;

    image_to_copy = (struct bl1_main_image_t *)(FLASH_BL1_BASE_ADDRESS +
                       bl1_image_get_flash_offset(image_id));
    /* Copy the entire header from flash into the destination image header */
    memcpy(&image->header, &image_to_copy->header, sizeof(image->header));
#else
    /* If flash is not memory mapped, ask the flash driver to copy the image
     * header only.
     */
    FIH_CALL(bl1_main_copy_image_header, fih_rc, image_id, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        FIH_RET(fih_rc);
    }
#endif /* TFM_BL1_MEMORY_MAPPED_FLASH */

    FIH_RET(FIH_SUCCESS);
}

static fih_ret bl1_main_validate_image(uint32_t image_id, bl1_main_image_t *image)
{
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    FIH_CALL(copy_image_header, fih_rc, image_id, image);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image failed to copy header\n");
        FIH_RET(fih_rc);
    }

    FIH_CALL(is_binding_tag_present, fih_rc, image);
    if (FIH_EQ(fih_rc, FIH_SUCCESS)) {
        /* Subsequent boot */
        INFO("BL2 image binding tag present; Validate image binding\n");
        FIH_CALL(copy_image, fih_rc, image_id, image);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image failed to copy\n");
            FIH_RET(fih_rc);
        }
        FIH_CALL(bl1_main_check_insecure_image_soc_unique_id, fih_rc, image_id, image);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image insecure-state transition failed\n");
            FIH_RET(fih_rc);
        }
        FIH_CALL(bl1_prepare_insecure_image_boot, fih_rc, image, false);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image insecure-state transition failed\n");
            FIH_RET(fih_rc);
        }
        FIH_CALL(bl1_main_setup_binding_key, fih_rc);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image binding key derivation failed\n");
            FIH_RET(fih_rc);
        }
        FIH_CALL(bl1_main_validate_image_binding, fih_rc, image);
        if (FIH_EQ(fih_rc, FIH_SUCCESS)) {

            INFO("BL2 image binding verified successfully\n");
            FIH_CALL(is_image_security_counter_valid, fih_rc, image);
            if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
                ERROR("BL2 image security_counter failed to validate\n");
                FIH_RET(fih_rc);
            }

        } else {
            ERROR("BL2 image binding verification failed\n");
            FIH_RET(fih_rc);
        }
    } else {
        /* First boot */
        FIH_CALL(copy_image, fih_rc, image_id, image);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image failed to copy\n");
            FIH_RET(fih_rc);
        }

        FIH_CALL(bl1_main_validate_image_at_addr, fih_rc, image);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image failed to validate\n");
            FIH_RET(fih_rc);
        }

        FIH_CALL(bl1_main_check_insecure_image_soc_unique_id, fih_rc, image_id, image);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image insecure-state transition failed\n");
            FIH_RET(fih_rc);
        }
        FIH_CALL(bl1_prepare_insecure_image_boot, fih_rc, image, true);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image insecure-state transition failed\n");
            FIH_RET(fih_rc);
        }

        FIH_CALL(decrypt_image, fih_rc, image_id, image);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            ERROR("BL2 image failed to decrypt\n");
            FIH_RET(fih_rc);
        }
        INFO("BL2 image decrypted successfully\n");

        FIH_CALL(bl1_main_finish_first_verified_boot, fih_rc, image_id, image);
        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            FIH_RET(fih_rc);
        }

    }

    FIH_RET(FIH_SUCCESS);
}
#endif

int main(void)
{
    int rc;
    FIH_DECLARE(fih_rc, FIH_FAILURE);
    FIH_DECLARE(recovery_succeeded, FIH_FAILURE);
    enum tfm_plat_err_t plat_err;
    bool provisioning_required;
    uint32_t image_id = 0xFFFF;
    uint32_t image_load_addr = 0;

    /* Ensure no error reported initially */
    rse_report_error_code(0);
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_PREMAIN_DONE);

    fih_rc = fih_ret_encode_zero_equality(rse_bl1_main_platform_init());
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        rse_bl1_main_error_state(fih_rc);
        FIH_PANIC;
    }

    /* Clear boot data area so measured boot entries don't persist across boots. */
    memset((void *)tfm_plat_get_shared_measurement_data_base(), 0,
           tfm_plat_get_shared_measurement_data_size());
#ifdef TFM_MEASURED_BOOT_API
    collect_bl1_main_measurement();
#endif

    INFO("BL1 main: Platform init done\n");
    rc = bl1_main_crypto_init();
    if (rc != 0) {
        ERROR("BL1 main: crypto init failed 0x%08x\r\n", rc);
        rse_bl1_main_error_state(rc);
        FIH_PANIC;
    }
    INFO("Starting TF-M BL1 main\n");

    plat_err = rse_handle_soc_uid_generation_after_reset();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        ERROR("BL1 main: SoC UID generation failed 0x%08x\r\n", plat_err);
        rse_bl1_main_error_state(plat_err);
        FIH_PANIC;
    }

#if defined(TEST_BL1_MAIN) && defined(PLATFORM_DEFAULT_BL1_TEST_EXECUTION)
    run_bl1_main_testsuite();
#endif /* defined(TEST_BL1_MAIN) && defined(PLATFORM_DEFAULT_BL1_TEST_EXECUTION) */

    plat_err = tfm_plat_provisioning_is_required(&provisioning_required);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        ERROR("BL1 main: provisioning check failed 0x%08x\r\n", plat_err);
        ERROR("BL1 provision necessity check failed\n");
        rse_bl1_main_error_state(plat_err);
        FIH_PANIC;
    }
    EXTRA_BL1_LOG_INFO("BL1 main: provisioning required=%u\n", provisioning_required ? 1u : 0u);

    if (provisioning_required) {
        plat_err = tfm_plat_provisioning_perform();
        if ((plat_err != TFM_PLAT_ERR_SUCCESS) &&
            (plat_err != TFM_PLAT_ERR_BL1_MAIN_PROVISIONING_NOT_REQUIRED)) {
            ERROR("BL1 main: provisioning perform failed 0x%08x\r\n", plat_err);
            ERROR("BL1 provisioning failed\n");
            rse_bl1_main_error_state(plat_err);
            FIH_PANIC;
        }
    }

    tfm_plat_provisioning_check_for_dummy_keys();

    EXTRA_BL1_LOG_INFO("BL1 main: post init start\n");
    rc = rse_bl1_main_platform_post_init();
    if (rc != 0) {
        ERROR("BL1 main: post init failed 0x%08x\r\n", rc);
        rse_bl1_main_error_state(rc);
        FIH_PANIC;
    }
    EXTRA_BL1_LOG_INFO("BL1 main: post init done\n");

    FIH_CALL(bl1_setup_initial_keys, fih_rc);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 initial image key setup failed\n");
        rse_bl1_main_error_state(fih_rc);
        FIH_PANIC;
    }

    do {
        FIH_CALL(bl1_main_select_image, image_id);
        FIH_CALL(attempt_image_boot, fih_rc, image_id, &image_load_addr);

        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            rse_report_error_code(fih_ret_decode_zero_equality(fih_rc));
            FIH_CALL(bl1_main_rollback_image, image_id);
            plat_err = TFM_PLAT_ERR_SUCCESS;
#ifdef TFM_BL1_MAIN_IMAGE_BINDING
            plat_err = bl1_invalidate_binding_key();
            if (plat_err != TFM_PLAT_ERR_SUCCESS) {
                ERROR("BL2 image binding key invalidation failed\n");
            }
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */
            if (plat_err == TFM_PLAT_ERR_SUCCESS) {
                fih_rc = fih_ret_encode_zero_equality(bl1_invalidate_decryption_keys());
                if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
                    ERROR("BL2 image decryption key invalidation failed\n");
                } else {
                    FIH_CALL(attempt_image_boot, fih_rc, image_id, &image_load_addr);
                    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
                        rse_report_error_code(fih_ret_decode_zero_equality(fih_rc));
                    }
                }
            }
        }

        if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
            recovery_succeeded = fih_ret_encode_zero_equality(
                rse_bl1_main_initiate_recovery_mode(0));
            if (FIH_NOT_EQ(recovery_succeeded, FIH_SUCCESS)) {
                rse_bl1_main_error_state(recovery_succeeded);
                FIH_PANIC;
            }
        }
    } while (FIH_NOT_EQ(fih_rc, FIH_SUCCESS));

    rse_set_major_postcode(RSE_MAJOR_POSTCODE_BL1_MAIN_HASH_CHECK_COMPLETE);

#ifdef TFM_BL1_MAIN_IMAGE_BINDING
    plat_err = bl1_invalidate_binding_key();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        ERROR("BL2 image binding key invalidation failed\n");
        rse_bl1_main_error_state(plat_err);
        FIH_PANIC;
    }
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */

    FIH_CALL(bl1_setup_remaining_keys, fih_rc, (bl1_main_image_t *)image_load_addr);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        ERROR("BL2 image boot key transition failed\n");
        rse_bl1_main_error_state(fih_rc);
        FIH_PANIC;
    }

    fih_rc = fih_ret_encode_zero_equality(rse_bl1_main_post_load(0));
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        rse_bl1_main_error_state(fih_rc);
        FIH_PANIC;
    }

    INFO("Jumping to BL2\n");
    rse_bl1_main_start_next_image(
        bl1_main_vector_table_from_image((bl1_main_image_t *)image_load_addr));

    rse_bl1_main_error_state(0);
    FIH_PANIC;
}
