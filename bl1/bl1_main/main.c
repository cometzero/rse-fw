/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "otp.h"
#include "boot_hal.h"
#include "cc3xx_error.h"
#include "cc3xx_opaque_keys.h"
#include "rse_boot_measurement.h"
#include "device_definition.h"
#include "fatal_error.h"
#include "kmu_drv.h"
#include "psa/crypto.h"
#include "uart_stdout.h"
#include "tfm_log.h"
#include "bl1_log.h"
#include "bl1_image_boot_keys.h"
#include "image.h"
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
#include "lfsr_delay.h"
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

static int bl1_main_validate_image(uint32_t image_id, struct bl1_main_image_t *image);

static __NO_RETURN void bl1_panic(void)
{
    while (1) {
    }
}

static inline bool bl1_main_image_flags_are_insecure(uint32_t flags)
{
    return (flags & TFM_BL1_MAIN_IMAGE_FLAG_INSECURE_ZERO_KEY) != 0U;
}

#ifdef TFM_BL1_MAIN_IMAGE_BINDING
#if TFM_BL1_MAIN_SIGNER_AMOUNT > 32
#error TFM_BL1_MAIN_SIGNER_AMOUNT does not fit in verified_signer_bitmap
#endif

static inline uint32_t signer_idx_to_bitmap(uint32_t signer_idx)
{
    return 1UL << signer_idx;
}

static int bl1_main_record_binding_signer(uint8_t *binding_context,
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
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_HASH_SETUP_FAILED);
        return (int)TFM_PLAT_ERR_BL1_MAIN_BINDING_HASH_SETUP_FAILED;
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
        return (int)status;
    }

    status = psa_hash_finish(&hash_op, binding_context,
                             TFM_BL1_MAIN_MEASUREMENT_HASH_MAX_SIZE,
                             binding_context_size);
    if (status != PSA_SUCCESS) {
        (void)psa_hash_abort(&hash_op);
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_HASH_FINISH_FAILED);
        return (int)TFM_PLAT_ERR_BL1_MAIN_BINDING_HASH_FINISH_FAILED;
    }

    (*successful_signer_count)++;

    return 0;
}

static int bl1_main_setup_binding_key(uint32_t verified_signer_bitmap)
{
    int rc;
    enum tfm_plat_err_t plat_err;
    uint8_t binding_context[TFM_BL1_MAIN_MEASUREMENT_HASH_MAX_SIZE];
    uint8_t rotpk_hash[TFM_BL1_MAIN_ROTPK_HASH_MAX_SIZE];
    size_t binding_context_size = 0;
    size_t successful_signer_count = 0;
    size_t rotpk_hash_size;
    uint32_t idx;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_BINDING_KEY_SETUP);

    memset(binding_context, 0, sizeof(binding_context));

    if (verified_signer_bitmap == 0U) {
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_NO_VERIFIED_SIGNERS);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_NO_VERIFIED_SIGNERS;
    }

    for (idx = 0; idx < TFM_BL1_MAIN_SIGNER_AMOUNT; idx++) {
        if ((verified_signer_bitmap & signer_idx_to_bitmap(idx)) == 0U) {
            continue;
        }

        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_READ_ROTPK);
        rc = bl1_otp_read_key(TFM_BL1_KEY_ROTPK_0 + idx,
                              rotpk_hash, sizeof(rotpk_hash), &rotpk_hash_size);
        if (rc != 0) {
            return rc;
        }

        rc = bl1_main_record_binding_signer(binding_context, &binding_context_size,
                                            &successful_signer_count, idx,
                                            rotpk_hash, rotpk_hash_size);
        if (rc != 0) {
            return rc;
        }
    }

    if (successful_signer_count == 0U) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_BINDING_NO_SUCCESSFUL_SIGNERS);
        return TFM_PLAT_ERR_BL1_MAIN_BINDING_NO_SUCCESSFUL_SIGNERS;
    }

    plat_err = rse_setup_image_binding_key(binding_context, binding_context_size);
    return (int)plat_err;
}
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */

uint32_t bl1_main_select_image(void)
{
    return 0;
}

uint32_t bl1_main_rollback_image(void)
{
    return 1;
}

static int32_t bl1_main_crypto_init(void)
{
    enum kmu_error_t kmu_err;
    psa_status_t status;
    uint8_t delay_seed[16];
    uint8_t prbg_seed[KMU_PRBG_SEED_LEN];
    enum tfm_plat_err_t plat_err;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_CRYPTO_INIT);

    rse_bl1_random_set_noise_source_config();
    rse_bl1_random_set_sp800_90b_continuous_health_tests_thresholds();

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_CRYPTO_PSA_INIT);
    status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_CRYPTO_INIT_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_CRYPTO_INIT_FAILED;
    }

    status = psa_generate_random(delay_seed, sizeof(delay_seed));
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_CRYPTO_INIT_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_CRYPTO_INIT_FAILED;
    }

    lfsr_delay_seed(delay_seed, sizeof(delay_seed));

#ifdef RSE_ENABLE_ROM_SELF_TESTS
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SELF_TESTS);
    const rse_boot_self_test_ret_t self_tests = rse_boot_do_boot_self_tests();
    if (!RSE_BOOT_SELF_TESTS_CHECK_OK(self_tests)) {
        return (int32_t)self_tests;
    }
#endif /* RSE_ENABLE_ROM_SELF_TESTS */

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PRBG_SEED_GENERATE);
    status = psa_generate_random(prbg_seed, sizeof(prbg_seed));
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_PRBG_SEED_GENERATE_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_PRBG_SEED_GENERATE_FAILED;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_KMU_INIT);
    kmu_err = kmu_init(&KMU_DEV_S, prbg_seed);
    if (kmu_err != KMU_ERROR_NONE) {
        return kmu_err;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PKA_SRAM_KEY_SETUP);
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

static int submit_boot_measurement(const struct bl1_main_image_t *image);

static void reset_bl2_measurement_signers(void)
{
    memset(&bl2_metadata.signer, 0, sizeof(bl2_metadata.signer));
    memset(&bl2_metadata.countersigners, 0, sizeof(bl2_metadata.countersigners));
    bl2_metadata.countersigner_amount = 0;
}

static void collect_bl1_main_measurement(void)
{
    struct rse_boot_measurement_metadata_t bl1_main_metadata = {
        .measurement_algo = TFM_BL1_MAIN_MEASUREMENT_HASH_ALG,
        .signer = {
            .signer_id = { 0 },
            .signer_id_size = 0,
        },
        .sw_type = "BL1M",
        .sw_type_size = sizeof("BL1M") - 1,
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

static int add_signer_measurement(uint8_t *rotpk_hash, size_t rotpk_hash_size)
{
    if (bl2_metadata.signer.signer_id_size == 0) {
        /* Store signer */
        if (sizeof(bl2_metadata.signer.signer_id) < rotpk_hash_size) {
            NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_ADD_SIGNER_MEASUREMENT_SIGNER_ID_TOO_LARGE);
            return TFM_PLAT_ERR_BL1_MAIN_ADD_SIGNER_MEASUREMENT_SIGNER_ID_TOO_LARGE;
        }

        bl2_metadata.signer.signer_id_size = rotpk_hash_size;
        memcpy(bl2_metadata.signer.signer_id, rotpk_hash, rotpk_hash_size);
    } else {
        /* Store next countersigner */
        if (bl2_metadata.countersigner_amount >= COUNTERSIGNER_MAX_AMOUNT) {
            NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_ADD_SIGNER_MEASUREMENT_TOO_MANY_COUNTERSIGNERS);
            return TFM_PLAT_ERR_BL1_MAIN_ADD_SIGNER_MEASUREMENT_TOO_MANY_COUNTERSIGNERS;
        }

        if (sizeof(bl2_metadata.countersigners[bl2_metadata.countersigner_amount].signer_id) < rotpk_hash_size) {
            NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_ADD_SIGNER_MEASUREMENT_COUNTERSIGNER_ID_TOO_LARGE);
            return TFM_PLAT_ERR_BL1_MAIN_ADD_SIGNER_MEASUREMENT_COUNTERSIGNER_ID_TOO_LARGE;
        }

        bl2_metadata.countersigners[bl2_metadata.countersigner_amount].signer_id_size = rotpk_hash_size;
        memcpy(bl2_metadata.countersigners[bl2_metadata.countersigner_amount].signer_id, rotpk_hash, rotpk_hash_size);
        bl2_metadata.countersigner_amount++;
    }

    return 0;
}

#ifdef TFM_BL1_MAIN_IMAGE_BINDING
static int add_bound_signers_to_measurement(uint32_t verified_signer_bitmap)
{
    uint8_t rotpk_hash[TFM_BL1_MAIN_ROTPK_HASH_MAX_SIZE];
    size_t rotpk_hash_size;
    uint32_t idx;
    int rc;

    reset_bl2_measurement_signers();

    for (idx = 0; idx < TFM_BL1_MAIN_SIGNER_AMOUNT; idx++) {
        if ((verified_signer_bitmap & signer_idx_to_bitmap(idx)) == 0U) {
            continue;
        }

        rc = bl1_otp_read_key(TFM_BL1_KEY_ROTPK_0 + idx,
                              rotpk_hash, sizeof(rotpk_hash), &rotpk_hash_size);
        if (rc != 0) {
            memset(rotpk_hash, 0, sizeof(rotpk_hash));
            return rc;
        }

        rc = add_signer_measurement(rotpk_hash, rotpk_hash_size);
        memset(rotpk_hash, 0, sizeof(rotpk_hash));
        if (rc != 0) {
            return rc;
        }
    }

    return (bl2_metadata.signer.signer_id_size == 0U) ? -1 : 0;
}

static int submit_bound_boot_measurement(const struct bl1_main_image_t *image)
{
    int rc;

    rc = add_bound_signers_to_measurement(image->header.verified_signer_bitmap);
    if (rc != 0) {
        return rc;
    }

    return submit_boot_measurement(image);
}
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */

static int submit_boot_measurement(const struct bl1_main_image_t *image)
{
    static uint8_t measurement_hash[TFM_BL1_MAIN_MEASUREMENT_HASH_MAX_SIZE];
    static size_t measurement_hash_size;
    psa_status_t status;
    struct rse_boot_measurement_version image_version = {
        image->protected_values.version.major,
        image->protected_values.version.minor,
        image->protected_values.version.revision,
        image->protected_values.version.build_num,
    };

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SUBMIT_MEASUREMENT);

    /* Calculate the image hash for measured boot */
    status = psa_hash_compute((psa_algorithm_t)TFM_BL1_MAIN_MEASUREMENT_HASH_ALG,
                               (uint8_t *)&image->protected_values,
                               sizeof(image->protected_values),
                               measurement_hash, sizeof(measurement_hash),
                               &measurement_hash_size);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_SUBMIT_MEASUREMENT_HASH_COMPUTE_FAILED);
        ERROR("Boot measurement failed\n");
        return TFM_PLAT_ERR_BL1_MAIN_SUBMIT_MEASUREMENT_HASH_COMPUTE_FAILED;
    }

    bl2_metadata.version = image_version;

    /* Save the boot measurement of the BL2 image. */
    if (boot_store_measurement(BOOT_MEASUREMENT_SLOT_BL2,
                               measurement_hash,
                               measurement_hash_size,
                               &bl2_metadata, true) != 0) {
        WARN("Failed to store boot measurement of BL2\n");
    }

    return 0;
}
#endif /* TFM_MEASURED_BOOT_API */

static int is_image_security_counter_valid(struct bl1_main_image_t *img)
{
    uint32_t security_counter;
    enum tfm_plat_err_t plat_err;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_READ_SECURITY_COUNTER);

    plat_err = tfm_plat_read_nv_counter(PLAT_NV_COUNTER_BL1_0,
                                        sizeof(security_counter),
                                        (uint8_t *)&security_counter);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return (int)plat_err;
    }

    /*
     * Enforce anti-rollback using the stored monotonic NV counter.
     * Accept the image when its authenticated security counter is greater than
     * or equal to the stored counter, and reject it when the image counter is
     * lower than the stored value.
     */
    if (security_counter > img->protected_values.security_counter) {
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_IMAGE_SECURITY_COUNTER_ROLLBACK);
        return TFM_PLAT_ERR_BL1_MAIN_IMAGE_SECURITY_COUNTER_ROLLBACK;
    }

    return 0;
}

static int validate_image_signature(struct bl1_main_image_t *img,
                                    struct tfm_bl1_image_signature_t *sig,
                                    enum tfm_bl1_key_id_t key_id, uint8_t *measurement_hash,
                                    size_t measurement_hash_size)
{
    int rc;
    uint8_t rotpk[TFM_BL1_MAIN_ROTPK_MAX_SIZE];
    uint8_t *p_rotpk;
    size_t rotpk_size;
    uint8_t rotpk_hash[TFM_BL1_MAIN_ROTPK_HASH_MAX_SIZE];
    enum tfm_bl1_hash_alg_t key_hash_alg;
    enum tfm_bl1_key_type_t key_type;
    size_t rotpk_hash_size;
    psa_status_t status;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_VALIDATE_SIGNATURE);

    if (sig->sig_len > sizeof(sig->sig)) {
        ERROR("Invalid signature length\n");
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_INVALID_SIG_LEN);
        return TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_INVALID_SIG_LEN;
    }

    assert(TFM_BL1_MAIN_ROTPK_MAX_SIZE >= TFM_BL1_MAIN_ROTPK_HASH_MAX_SIZE);

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_READ_ROTPK);
    rc = bl1_otp_read_key(key_id, rotpk, sizeof(rotpk), &rotpk_size);
    if (rc != 0) {
        ERROR("ROTPK not provisioned\n");
        return rc;
    }

#if defined(TFM_BL1_ENABLE_SHA256) && defined(TFM_BL1_ENABLE_SHA384)
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_GET_KEY_HASH_ALG);
    rc = bl1_otp_get_key_hash_alg(key_id, &key_hash_alg);
    if (rc != 0) {
        ERROR("Key type lookup failure\n");
        return rc;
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
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_INVALID_ROTPK_LEN);
        return TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_INVALID_ROTPK_LEN;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_EMBED_ROTPK_HASH_COMPUTE);
    status = psa_hash_compute((psa_algorithm_t)key_hash_alg,
                               sig->rotpk, sig->rotpk_len,
                               rotpk_hash, sizeof(rotpk_hash), &rotpk_hash_size);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_EMBED_ROTPK_HASH_COMPUTE_FAILED);
        ERROR("Hash function failure\n");
        return TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_EMBED_ROTPK_HASH_COMPUTE_FAILED;
    }

    if (memcmp(rotpk, rotpk_hash, rotpk_size) != 0) {
        ERROR("Image ROTPK mismatch\n");
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_ROTPK_MISMATCH);
        return TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_ROTPK_MISMATCH;
    }

    p_rotpk = sig->rotpk;
    rotpk_size = sig->rotpk_len;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_GET_KEY_TYPE);
    rc = bl1_otp_get_key_type(key_id, &key_type);
    if (rc != 0) {
        ERROR("Key type lookup failure\n");
        return rc;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_VERIFY_SIGNATURE);
    switch(key_type) {
    case TFM_BL1_KEY_TYPE_ECDSA:
#ifdef TFM_BL1_MAIN_ENABLE_ECDSA
        rc = bl1_ecdsa_verify(TFM_BL1_MAIN_ECDSA_CURVE,
                              p_rotpk, rotpk_size,
                              measurement_hash,
                              measurement_hash_size,
                              sig->sig,
                              sig->sig_len);
        break;
#else
        ERROR("ECDSA key type but ECDSA support not enabled\n");
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_ECDSA_DISABLED);
        return TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_ECDSA_DISABLED;
#endif
    case TFM_BL1_KEY_TYPE_LMS:
#ifdef TFM_BL1_MAIN_ENABLE_LMS
        rc = pq_crypto_verify(p_rotpk, rotpk_size,
                              (uint8_t *)&img->protected_values,
                              sizeof(img->protected_values),
                              sig->sig,
                              sig->sig_len);
        break;
#else
        ERROR("LMS key type but LMS support not enabled\n");
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_LMS_DISABLED);
        return TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_LMS_DISABLED;
#endif
    case TFM_BL1_KEY_TYPE_MLDSA:
#ifdef TFM_BL1_MAIN_ENABLE_MLDSA
        INFO("Starting ML-DSA verification\n");
        rc = mldsa_crypto_verify(p_rotpk,
                                 sig->sig, sig->sig_len,
                                 (uint8_t *)&img->protected_values,
                                 sizeof(img->protected_values), 0);
        break;
#else
        ERROR("MLDSA key type but MLDSA support not enabled\n");
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_MLDSA_DISABLED);
        return TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_MLDSA_DISABLED;
#endif
    default:
        ERROR("Unknown key type\n");
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_UNKNOWN_KEY_TYPE);
        return TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_UNKNOWN_KEY_TYPE;
    }

    if (rc != 0) {
        ERROR("Signature validation failed\n");
        return rc;
    }

#ifdef TFM_MEASURED_BOOT_API
    /* At this point there is a valid and decrypted BL2 image in the RAM at
     * address BL2_IMAGE_START.
     */
#if !defined(TFM_BL1_MAIN_EMBED_ROTPK_IN_IMAGE)
    status = psa_hash_compute((psa_algorithm_t)key_hash_alg,
                               p_rotpk, rotpk_size,
                               rotpk_hash, sizeof(rotpk_hash),
                               &rotpk_hash_size);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_SIGNER_HASH_COMPUTE_FAILED);
        return (int)TFM_PLAT_ERR_BL1_MAIN_SIGNER_HASH_COMPUTE_FAILED;
    }
#endif
    rc = add_signer_measurement(rotpk_hash, rotpk_hash_size);
    if (rc != 0) {
        return rc;
    }
#endif /* TFM_MEASURED_BOOT_API */

    return 0;
}

static int is_image_signature_valid(struct bl1_main_image_t *img)
{
    static uint8_t hash[TFM_BL1_MAIN_MEASUREMENT_HASH_MAX_SIZE];
    static size_t hash_size;
    uint32_t idx;
#ifdef TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES
    enum tfm_bl1_key_policy_t policy;
#endif
    psa_status_t status;
    int rc;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_VALIDATE_SIGNATURE);

#ifdef TFM_BL1_MAIN_IMAGE_BINDING
    img->header.verified_signer_bitmap = 0U;
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */
#ifdef TFM_MEASURED_BOOT_API
    reset_bl2_measurement_signers();
#endif /* TFM_MEASURED_BOOT_API */

    /* Calculate the image hash for measured boot */
    status = psa_hash_compute((psa_algorithm_t)TFM_BL1_MAIN_MEASUREMENT_HASH_ALG,
                               (uint8_t *)&img->protected_values,
                               sizeof(img->protected_values),
                               hash, sizeof(hash),
                               &hash_size);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_IS_IMAGE_VALID_HASH_COMPUTE_FAILED);
        ERROR("Boot measurement failed\n");
        return TFM_PLAT_ERR_BL1_MAIN_IS_IMAGE_VALID_HASH_COMPUTE_FAILED;
    }

    for (idx = 0; idx < TFM_BL1_MAIN_SIGNER_AMOUNT; idx++) {
#ifdef TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_GET_KEY_POLICY);
        rc = bl1_otp_get_key_policy(TFM_BL1_KEY_ROTPK_0 + idx, &policy);
        if (rc != 0) {
            return rc;
        }
#endif

        rc = validate_image_signature(img,
                                      &img->header.sigs[idx],
                                      TFM_BL1_KEY_ROTPK_0 + idx,
                                      hash, hash_size);

#ifdef TFM_BL1_MAIN_IMAGE_BINDING
        if (rc == 0) {
            img->header.verified_signer_bitmap |= signer_idx_to_bitmap(idx);
        }
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */
#ifdef TFM_BL1_MAIN_ENABLE_ROTPK_POLICIES
        if (policy == TFM_BL1_KEY_MIGHT_SIGN) {
            continue;
        }
#endif
        if (rc != 0) {
            return rc;
        }
    }

    return 0;
}

#ifndef TEST_BL1_MAIN
static
#endif
    int bl1_main_validate_image_at_addr(struct bl1_main_image_t *image)
{
    int rc;

    rse_set_major_postcode(RSE_MAJOR_POSTCODE_BL2_IMAGE_AUTH_START);
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_VALIDATE_IMAGE);

    rc = is_image_signature_valid(image);
    if (rc != 0) {
        ERROR("BL2 image signature failed to validate\n");
        return rc;
    }

    rc = is_image_security_counter_valid(image);
    if (rc != 0) {
        ERROR("BL2 image security_counter failed to validate\n");
        return rc;
    }

    return 0;
}

#ifdef TFM_BL1_MAIN_IMAGE_BINDING
static int bl1_main_finish_first_verified_boot(uint32_t image_id, struct bl1_main_image_t *image)
{
    int rc;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_FINISH_FIRST_VERIFIED_BOOT);

    rc = bl1_main_setup_binding_key(image->header.verified_signer_bitmap);
    if (rc != 0) {
        ERROR("BL2 image binding key derivation failed\n");
        return rc;
    }

    rc = bl1_main_do_image_binding(image, image_id);
    if (rc != 0) {
        ERROR("BL2 image binding failed\n");
        return rc;
    }
    INFO("BL2 image binding completed successfully\n");

#ifdef TFM_MEASURED_BOOT_API
    rc = submit_boot_measurement(image);
    if (rc != 0) {
        ERROR("BL2 boot measurement submission failure\n");
        return rc;
    }
    INFO("BL2 boot measurement submitted successfully\n");
#endif /* TFM_MEASURED_BOOT_API */

    return 0;
}
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */

int copy_image(uint32_t image_id, struct bl1_main_image_t *image)
{
    rse_set_major_postcode(RSE_MAJOR_POSTCODE_BL2_CODE_LOAD_FROM_FLASH_START);
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_COPY_IMAGE);

#ifdef TFM_BL1_MEMORY_MAPPED_FLASH
    struct bl1_main_image_t *image_to_copy;
    /* If we have memory-mapped flash, we can do the decrypt directly from the
     * flash and output to the SRAM. This is significantly faster if the AES
     * invocation calls through to a crypto accelerator with a DMA, and slightly
     * faster otherwise.
     */
    image_to_copy = (struct bl1_main_image_t *)(FLASH_BL1_BASE_ADDRESS +
                                                bl1_image_get_flash_offset(image_id));

    /*
     * struct bl1_main_image_t contains extra bytes at the end as the raw[] field is
     * calculated for max header size. Copy according the real size.
     */
    memcpy(image, image_to_copy,
           offsetof(struct bl1_main_image_t, protected_values.encrypted_data.data) +
               sizeof(image->protected_values.encrypted_data.data));
#else
    /* If the flash isn't memory-mapped, defer to the flash driver to copy the
     * entire block in to SRAM. We'll then do the decrypt in-place.
     */
    if (bl1_image_copy_to_sram(image_id, (uint8_t *)image) != 0) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_COPY_IMAGE_FLASH_READ_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_COPY_IMAGE_FLASH_READ_FAILED;
    }
#endif /* TFM_BL1_MEMORY_MAPPED_FLASH */

    rse_set_major_postcode(RSE_MAJOR_POSTCODE_BL2_CODE_LOAD_FROM_FLASH_DONE);

    return 0;
}

static inline struct boot_arm_vector_table *
bl1_main_vector_table_from_image(struct bl1_main_image_t *image)
{
    return (struct boot_arm_vector_table *)((uintptr_t)image +
                                            offsetof(struct bl1_main_image_t,
                                                     protected_values.encrypted_data.data));
}

#if defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
static int check_image_soc_unique_id(uint32_t image_id)
{
    uint32_t
        image_soc_unique_id[sizeof(((struct bl1_main_image_t *)0)->protected_values.soc_unique_id) /
                            sizeof(uint32_t)];
    uint32_t image_flags;
    const uintptr_t otp_soc_unique_id_addr = (const uintptr_t)P_RSE_OTP_SOC_ID->unique_id;
    const uint32_t *otp_soc_unique_id = (const uint32_t *)otp_soc_unique_id_addr;
    bool unset_is_allowed;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_CHECK_SOC_UID);

    _Static_assert((sizeof(((struct bl1_main_image_t *)0)->protected_values.soc_unique_id) %
                    sizeof(uint32_t)) == 0,
                   "SoC unique ID size must be word-aligned");

    int rc = bl1_main_get_image_flags(image_id, &image_flags);
    if (rc != 0) {
        return rc;
    }

    unset_is_allowed = !bl1_main_image_flags_are_insecure(image_flags);

    rc = bl1_main_get_image_soc_unique_id(image_id,
                                          (uint8_t *)image_soc_unique_id);
    if (rc != 0) {
        return rc;
    }

    for (size_t idx = 0; idx < ARRAY_SIZE(image_soc_unique_id); idx++) {
        if ((!(image_soc_unique_id[idx] == 0 && unset_is_allowed))
             && image_soc_unique_id[idx] != otp_soc_unique_id[idx]) {
            if (!unset_is_allowed) {
                ERROR("BL2 insecure image is not SoC UID bound\n");
            }
            NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_INVALID_SOC_UID);
            return TFM_PLAT_ERR_BL1_MAIN_INVALID_SOC_UID;
        }
    }

    return 0;
}
#endif /* defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER) */

static int check_image_protected_values(uint32_t image_id,
                                        uint32_t image_load_addr)
{
    uintptr_t image_end;
    const uintptr_t loadable_sram_start = BL1_MAIN_CODE_START + BL1_MAIN_CODE_SIZE;
#ifdef TFM_BL1_MAIN_ENABLE_MLDSA
    const uintptr_t loadable_sram_end = MLDSA_DATA_START;
#else
    const uintptr_t loadable_sram_end = PERSISTENT_DATA_BASE;
#endif /* TFM_BL1_MAIN_ENABLE_MLDSA */
    const size_t image_size = BL1_MAIN_HEADER_SIZE + BL1_MAIN_LOAD_CODE_SIZE;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_CHECK_PROTECTED_VALUES);

    if (image_load_addr > UINTPTR_MAX - image_size) {
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_CHECK_PROTECTED_VALUES_IMAGE_END_OVERFLOW);
        return TFM_PLAT_ERR_BL1_MAIN_CHECK_PROTECTED_VALUES_IMAGE_END_OVERFLOW;
    }

    image_end = image_load_addr + image_size;

    if ((image_load_addr < loadable_sram_start) || (image_end > loadable_sram_end)) {
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_CHECK_PROTECTED_VALUES_IMAGE_OUT_OF_BOUNDS);
        return TFM_PLAT_ERR_BL1_MAIN_CHECK_PROTECTED_VALUES_IMAGE_OUT_OF_BOUNDS;
    }

#if defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
    int rc = check_image_soc_unique_id(image_id);
    if (rc != 0) {
        return rc;
    }
#endif /* defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER) */

    return 0;
}

static int attempt_image_boot(uint32_t image_id, uint32_t *image_load_addr)
{
    int rc;

    INFO("Attempting to boot image %d\n", image_id);

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PRE_LOAD);
    rc = rse_bl1_main_pre_load(image_id);
    if (rc != 0) {
        rse_bl1_main_error_state(rc);
        bl1_panic();
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_GET_IMAGE_LOAD_ADDR);
    rc = bl1_main_get_image_load_addr(image_id, image_load_addr);
    if (rc != 0) {
        ERROR("BL2 image load address read failed\n");
        return rc;
    }

    rc = check_image_protected_values(image_id, *image_load_addr);
    if (rc != 0) {
        ERROR("BL2 image protected values are invalid\n");
        return rc;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_VALIDATE_IMAGE);
    rc = bl1_main_validate_image(image_id, (struct bl1_main_image_t *)*image_load_addr);

    return rc;
}

static bool bl1_main_error_is_image_recoverable(int rc)
{
    switch (rc) {
    case PSA_ERROR_INVALID_SIGNATURE:
    case CC3XX_ERR_VERIFY_FAILED:
    case CC3XX_ERR_ECDSA_SIGNATURE_INVALID:
    case TFM_PLAT_ERR_BL1_MAIN_INVALID_SOC_UID:
    case TFM_PLAT_ERR_BL1_ECDSA_VERIFY_INVALID_KEY_LEN:
    case TFM_PLAT_ERR_BL1_ECDSA_VERIFY_INVALID_SIG_LEN:
    case TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_CIPHER_DECRYPT_FAILED:
    case TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_INVALID_TAG:
    case TFM_PLAT_ERR_BL1_MAIN_BINDING_NO_VERIFIED_SIGNERS:
    case TFM_PLAT_ERR_BL1_MAIN_ADD_SIGNER_MEASUREMENT_SIGNER_ID_TOO_LARGE:
    case TFM_PLAT_ERR_BL1_MAIN_ADD_SIGNER_MEASUREMENT_TOO_MANY_COUNTERSIGNERS:
    case TFM_PLAT_ERR_BL1_MAIN_ADD_SIGNER_MEASUREMENT_COUNTERSIGNER_ID_TOO_LARGE:
    case TFM_PLAT_ERR_BL1_MAIN_IMAGE_SECURITY_COUNTER_ROLLBACK:
    case TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_INVALID_SIG_LEN:
    case TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_INVALID_ROTPK_LEN:
    case TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_ROTPK_MISMATCH:
    case TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_ECDSA_DISABLED:
    case TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_LMS_DISABLED:
    case TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_MLDSA_DISABLED:
    case TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_SIGNATURE_UNKNOWN_KEY_TYPE:
    case TFM_PLAT_ERR_BL1_MAIN_CHECK_PROTECTED_VALUES_IMAGE_END_OVERFLOW:
    case TFM_PLAT_ERR_BL1_MAIN_CHECK_PROTECTED_VALUES_IMAGE_OUT_OF_BOUNDS:
    case TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_SECURITY_COUNTER_INVALID:
    case TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_INVALID_OUTPUT_LENGTH:
    case TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_INVALID_MAGIC:
    case TFM_PLAT_ERR_BL1_MAIN_BINDING_TAG_MISMATCH:
    case TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_PAYLOAD_TOO_LARGE:
    case TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_PLAINTEXT_TOO_LARGE:
    case TFM_PLAT_ERR_BL1_MAIN_BINDING_AEAD_DECRYPT_PLAINTEXT_LEN_MISMATCH:
        return true;
    default:
        return false;
    }
}

static int attempt_image_rollback(uint32_t *image_load_addr)
{
    int rc;
    uint32_t image_id;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_ROLLBACK_IMAGE);
    image_id = bl1_main_rollback_image();

#ifdef TFM_BL1_MAIN_IMAGE_BINDING
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_INVALIDATE_BINDING_KEY);
    rc = (int)bl1_invalidate_binding_key();
    if (rc != 0) {
        ERROR("BL2 image binding key invalidation failed\n");
        return rc;
    }
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_INVALIDATE_DECRYPTION_KEYS);
    rc = (int)bl1_invalidate_decryption_keys();
    if (rc != 0) {
        ERROR("BL2 image decryption key invalidation failed\n");
        return rc;
    }

    return attempt_image_boot(image_id, image_load_addr);
}

#ifdef TFM_BL1_MAIN_IMAGE_ENCRYPTION
#ifndef TEST_BL1_MAIN
static
#endif
    int decrypt_image(uint32_t image_id, struct bl1_main_image_t *image)
{
    struct bl1_main_image_t *image_to_decrypt;
    uint32_t key_buf[32 / sizeof(uint32_t)];
    uint8_t label[] = "BL2_DECRYPTION_KEY";
    const size_t key_size = 32; /* 256-bit key size */
    psa_key_id_t derivation_key_id;
    psa_key_id_t decryption_key_id;
    psa_key_attributes_t key_attr = psa_key_attributes_init();
    psa_status_t status;
    size_t output_length = 0;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_DECRYPT_IMAGE);

#ifdef TFM_BL1_MEMORY_MAPPED_FLASH
    image_to_decrypt = (struct bl1_main_image_t *)(FLASH_BL1_BASE_ADDRESS +
                                                   bl1_image_get_flash_offset(image_id));
#else
    image_to_decrypt = image;
#endif /* TFM_BL1_MEMORY_MAPPED_FLASH */

    /* As the security counter is an attacker controlled parameter, bound the
     * values to a sensible range. In this case, we choose 1024 as the bound as
     * it is the same as the max amount of signatures as a H=10 LMS key.
     */
    if (image->protected_values.security_counter >= 1024) {
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_SECURITY_COUNTER_INVALID);
        return TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_SECURITY_COUNTER_INVALID;
    }

    status = cc3xx_get_opaque_key(RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY,
                                  &derivation_key_id);
    if (status != PSA_SUCCESS) {
        return (int)status;
    }

    /* The image security counter is used as a KDF input */
    status = bl1_derive_key(derivation_key_id, label, sizeof(label),
                            (uint8_t *)&image->protected_values.security_counter,
                            sizeof(image->protected_values.security_counter),
                            (uint8_t *)key_buf, sizeof(key_buf));
    if (status != PSA_SUCCESS) {
        return (int)status;
    }

    psa_set_key_type(&key_attr, PSA_KEY_TYPE_AES);
    psa_set_key_algorithm(&key_attr, PSA_ALG_CTR);
    psa_set_key_usage_flags(&key_attr, PSA_KEY_USAGE_DECRYPT);
    psa_set_key_lifetime(&key_attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_bits(&key_attr, key_size * 8);

    status = psa_import_key(&key_attr, (uint8_t *)key_buf, key_size, &decryption_key_id);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_IMPORT_KEY_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_IMPORT_KEY_FAILED;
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
        /* Image decryption failure is non-fatal: BL1 will enter recovery mode */
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_CIPHER_DECRYPT_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_CIPHER_DECRYPT_FAILED;
    }

    if (output_length != sizeof(image->protected_values.encrypted_data)) {
        (void)psa_destroy_key(decryption_key_id);
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_INVALID_OUTPUT_LENGTH);
        return TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_INVALID_OUTPUT_LENGTH;
    }

    status = psa_destroy_key(decryption_key_id);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_DESTROY_KEY_FAILED);
        return TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_DESTROY_KEY_FAILED;
    }

    if (image->protected_values.encrypted_data.decrypt_magic
            != TFM_BL1_MAIN_IMAGE_DECRYPT_MAGIC_EXPECTED) {
        NONFATAL_ERR(TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_INVALID_MAGIC);
        return TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_INVALID_MAGIC;
    }

    return 0;
}
#endif /* TFM_BL1_MAIN_IMAGE_ENCRYPTION */

#if !defined(TFM_BL1_MAIN_IMAGE_BINDING) && !defined(TFM_BL1_MAIN_IMAGE_ENCRYPTION)
/* Binding - OFF,  Encryption - OFF */
static int bl1_main_validate_image(uint32_t image_id, struct bl1_main_image_t *image)
{
    int rc;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_COPY_IMAGE);
    rc = copy_image(image_id, image);
    if (rc != 0) {
        ERROR("BL2 image failed to copy\n");
        return rc;
    }

    rc = bl1_main_validate_image_at_addr(image);
    if (rc != 0) {
        ERROR("BL2 image failed to validate\n");
        return rc;
    }
    INFO("BL2 image validated successfully\n");

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PREPARE_INSECURE_BOOT);
    rc = bl1_prepare_insecure_image_boot(image, false);
    if (rc != 0) {
        ERROR("BL2 image insecure-state transition failed\n");
        return rc;
    }

#ifdef TFM_MEASURED_BOOT_API
    rc = submit_boot_measurement(image);
    if (rc != 0) {
        ERROR("BL2 boot measurement submission failure\n");
        return rc;
    }
    INFO("BL2 boot measurement submitted successfully\n");
#endif /* TFM_MEASURED_BOOT_API */

    return 0;
}
#elif !defined(TFM_BL1_MAIN_IMAGE_BINDING) && defined(TFM_BL1_MAIN_IMAGE_ENCRYPTION)
/* Binding - OFF,  Encryption - ON */
static int bl1_main_validate_image(uint32_t image_id, struct bl1_main_image_t *image)
{
    int rc;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_COPY_IMAGE);
    rc = copy_image(image_id, image);
    if (rc != 0) {
        ERROR("BL2 image failed to copy\n");
        return rc;
    }

    rc = bl1_main_validate_image_at_addr(image);
    if (rc != 0) {
        ERROR("BL2 image failed to validate\n");
        return rc;
    }
    INFO("BL2 image validated successfully\n");

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PREPARE_INSECURE_BOOT);
    rc = bl1_prepare_insecure_image_boot(image, true);
    if (rc != 0) {
        ERROR("BL2 image insecure-state transition failed\n");
        return rc;
    }

    rc = decrypt_image(image_id, image);
    if (rc != 0) {
        ERROR("BL2 image failed to decrypt\n");
        return rc;
    }
    INFO("BL2 image decrypted successfully\n");

#ifdef TFM_MEASURED_BOOT_API
    rc = submit_boot_measurement(image);
    if (rc != 0) {
        ERROR("BL2 boot measurement submission failure\n");
        return rc;
    }
    INFO("BL2 boot measurement submitted successfully\n");
#endif /* TFM_MEASURED_BOOT_API */

    return 0;
}

#elif defined(TFM_BL1_MAIN_IMAGE_BINDING) && !defined(TFM_BL1_MAIN_IMAGE_ENCRYPTION)
/* Binding - ON, Encryption - OFF */
static int bl1_main_validate_image(uint32_t image_id, struct bl1_main_image_t *image)
{
    int rc;
    enum tfm_plat_err_t plat_err;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_COPY_IMAGE);
    rc = copy_image(image_id, image);
    if (rc != 0) {
        ERROR("BL2 image failed to copy\n");
        return rc;
    }
    INFO("BL2 image copied successfully\n");

    rc = is_binding_tag_present(image);
    if (rc == 0) {
        /* Subsequent boot */
        INFO("BL2 image binding tag present; Validate image binding\n");
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PREPARE_INSECURE_BOOT);
        rc = bl1_prepare_insecure_image_boot(image, false);
        if (rc != 0) {
            ERROR("BL2 image insecure-state transition failed\n");
            return rc;
        }
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_BINDING_KEY_SETUP);
        rc = bl1_main_setup_binding_key(image->header.verified_signer_bitmap);
        if (rc != 0) {
            ERROR("BL2 image binding key derivation failed\n");
            return rc;
        }
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_VALIDATE_IMAGE_BINDING);
        rc = bl1_main_validate_image_binding(image);
        if (rc == 0) {

            INFO("BL2 image binding verified successfully\n");
            rc = is_image_security_counter_valid(image);
            if (rc != 0) {
                ERROR("BL2 image security_counter failed to validate\n");
                return rc;
            }
#ifdef TFM_MEASURED_BOOT_API
            rc = submit_bound_boot_measurement(image);
            if (rc != 0) {
                ERROR("BL2 bound boot measurement submission failure\n");
                return rc;
            }
            INFO("BL2 bound boot measurement submitted successfully\n");
#endif /* TFM_MEASURED_BOOT_API */

        } else {
            ERROR("BL2 image binding verification failed\n");

            plat_err = bl1_invalidate_binding_key();
            if (plat_err != TFM_PLAT_ERR_SUCCESS) {
                ERROR("BL2 image binding key invalidation failed\n");
                return (int)plat_err;
            }

            /* Continue with asymmetric verification */
            rc = bl1_main_validate_image_at_addr(image);
            if (rc != 0) {
                ERROR("BL2 image failed to validate\n");
                return rc;
            }
            rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PREPARE_INSECURE_BOOT);
            rc = bl1_prepare_insecure_image_boot(image, false);
            if (rc != 0) {
                ERROR("BL2 image insecure-state transition failed\n");
                return rc;
            }
            rc = bl1_main_finish_first_verified_boot(image_id, image);
            if (rc != 0) {
                return rc;
            }
        }
    } else {
        /* First boot */
        INFO("BL2 image binding tag not present; Verifying signature\n");
        /* Continue with asymmetric verification */
        rc = bl1_main_validate_image_at_addr(image);
        if (rc != 0) {
            ERROR("BL2 image failed to validate\n");
            return rc;
        }

        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PREPARE_INSECURE_BOOT);
        rc = bl1_prepare_insecure_image_boot(image, false);
        if (rc != 0) {
            ERROR("BL2 image insecure-state transition failed\n");
            return rc;
        }

        INFO("BL2 image signature validated; Bind the image \n");
        rc = bl1_main_finish_first_verified_boot(image_id, image);
        if (rc != 0) {
            return rc;
        }
    }

    return 0;
}

#elif defined(TFM_BL1_MAIN_IMAGE_BINDING) && defined(TFM_BL1_MAIN_IMAGE_ENCRYPTION)
/* Binding - ON,  Encryption - ON */

static int copy_image_header(uint32_t image_id, struct bl1_main_image_t *image)
{
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_COPY_IMAGE_HEADER);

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
    int rc = bl1_main_copy_image_header(image_id, image);

    if (rc != 0) {
        return rc;
    }
#endif /* TFM_BL1_MEMORY_MAPPED_FLASH */

    return 0;
}

static int bl1_main_validate_image(uint32_t image_id, struct bl1_main_image_t *image)
{
    int rc;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_COPY_IMAGE_HEADER);
    rc = copy_image_header(image_id, image);
    if (rc != 0) {
        ERROR("BL2 image failed to copy header\n");
        return rc;
    }

    rc = is_binding_tag_present(image);
    if (rc == 0) {
        /* Subsequent boot */
        INFO("BL2 image binding tag present; Validate image binding\n");
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_COPY_IMAGE);
        rc = copy_image(image_id, image);
        if (rc != 0) {
            ERROR("BL2 image failed to copy\n");
            return rc;
        }
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PREPARE_INSECURE_BOOT);
        rc = bl1_prepare_insecure_image_boot(image, false);
        if (rc != 0) {
            ERROR("BL2 image insecure-state transition failed\n");
            return rc;
        }
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_BINDING_KEY_SETUP);
        rc = bl1_main_setup_binding_key(image->header.verified_signer_bitmap);
        if (rc != 0) {
            ERROR("BL2 image binding key derivation failed\n");
            return rc;
        }
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_VALIDATE_IMAGE_BINDING);
        rc = bl1_main_validate_image_binding(image);
        if (rc == 0) {

            INFO("BL2 image binding verified successfully\n");
            rc = is_image_security_counter_valid(image);
            if (rc != 0) {
                ERROR("BL2 image security_counter failed to validate\n");
                return rc;
            }
#ifdef TFM_MEASURED_BOOT_API
            rc = submit_bound_boot_measurement(image);
            if (rc != 0) {
                ERROR("BL2 bound boot measurement submission failure\n");
                return rc;
            }
            INFO("BL2 bound boot measurement submitted successfully\n");
#endif /* TFM_MEASURED_BOOT_API */

        } else {
            ERROR("BL2 image binding verification failed\n");
            return rc;
        }
    } else {
        /* First boot */
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_COPY_IMAGE);
        rc = copy_image(image_id, image);
        if (rc != 0) {
            ERROR("BL2 image failed to copy\n");
            return rc;
        }

        rc = bl1_main_validate_image_at_addr(image);
        if (rc != 0) {
            ERROR("BL2 image failed to validate\n");
            return rc;
        }

        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PREPARE_INSECURE_BOOT);
        rc = bl1_prepare_insecure_image_boot(image, true);
        if (rc != 0) {
            ERROR("BL2 image insecure-state transition failed\n");
            return rc;
        }

        rc = decrypt_image(image_id, image);
        if (rc != 0) {
            ERROR("BL2 image failed to decrypt\n");
            return rc;
        }
        INFO("BL2 image decrypted successfully\n");

        rc = bl1_main_finish_first_verified_boot(image_id, image);
        if (rc != 0) {
            return rc;
        }
    }

    return 0;
}
#endif

int main(void)
{
    int rc;
    int recovery_rc;
    enum tfm_plat_err_t plat_err;
    bool provisioning_required;
    uint32_t image_id = 0xFFFF;
    uint32_t image_load_addr = 0;

    /* Ensure no error reported initially */
    rse_report_error_code(0);
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_PREMAIN_DONE);
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_ENTRY);

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PLATFORM_INIT);
    rc = rse_bl1_main_platform_init();
    if (rc != 0) {
        rse_bl1_main_error_state(rc);
        bl1_panic();
    }

    /* Clear boot data area so measured boot entries don't persist across boots. */
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_CLEAR_SHARED_DATA);
    memset((void *)tfm_plat_get_shared_measurement_data_base(), 0,
           tfm_plat_get_shared_measurement_data_size());

    INFO("BL1 main: Platform init done\n");
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_CRYPTO_INIT);
    rc = bl1_main_crypto_init();
    if (rc != 0) {
        ERROR("BL1 main: crypto init failed 0x%08x\r\n", rc);
        rse_bl1_main_error_state(rc);
        bl1_panic();
    }
    INFO("Starting TF-M BL1 main\n");

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SOC_UID_HANDLE);
    plat_err = rse_handle_soc_uid_generation_after_reset();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        ERROR("BL1 main: SoC UID generation failed 0x%08x\r\n", plat_err);
        rse_bl1_main_error_state(plat_err);
        bl1_panic();
    }

#if defined(TEST_BL1_MAIN) && defined(PLATFORM_DEFAULT_BL1_TEST_EXECUTION)
    run_bl1_main_testsuite();
#endif /* defined(TEST_BL1_MAIN) && defined(PLATFORM_DEFAULT_BL1_TEST_EXECUTION) */

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PROVISIONING_CHECK);
    plat_err = tfm_plat_provisioning_is_required(&provisioning_required);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        ERROR("BL1 main: provisioning check failed 0x%08x\r\n", plat_err);
        ERROR("BL1 provision necessity check failed\n");
        rse_bl1_main_error_state((int)plat_err);
        bl1_panic();
    }
    EXTRA_BL1_LOG_INFO("BL1 main: provisioning required=%u\n", provisioning_required ? 1u : 0u);

    if (provisioning_required) {
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PROVISIONING_PERFORM);
        plat_err = tfm_plat_provisioning_perform();
        if ((plat_err != TFM_PLAT_ERR_SUCCESS) &&
            (plat_err != TFM_PLAT_ERR_BL1_MAIN_PROVISIONING_NOT_REQUIRED)) {
            ERROR("BL1 main: provisioning perform failed 0x%08x\r\n", plat_err);
            ERROR("BL1 provisioning failed\n");
            rse_bl1_main_error_state((int)plat_err);
            bl1_panic();
        }
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_DUMMY_KEY_CHECK);
    tfm_plat_provisioning_check_for_dummy_keys();

    EXTRA_BL1_LOG_INFO("BL1 main: post init start\n");
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_PLATFORM_POST_INIT);
    rc = rse_bl1_main_platform_post_init();
    if (rc != 0) {
        ERROR("BL1 main: post init failed 0x%08x\r\n", rc);
        rse_bl1_main_error_state(rc);
        bl1_panic();
    }
    EXTRA_BL1_LOG_INFO("BL1 main: post init done\n");

#ifdef TFM_MEASURED_BOOT_API
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_COLLECT_MEASUREMENT);
    collect_bl1_main_measurement();
#endif

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SETUP_INITIAL_KEYS);
    rc = bl1_setup_initial_keys();
    if (rc != 0) {
        ERROR("BL2 initial image key setup failed\n");
        rse_bl1_main_error_state(rc);
        bl1_panic();
    }

    do {
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SELECT_IMAGE);
        image_id = bl1_main_select_image();
        rc = attempt_image_boot(image_id, &image_load_addr);

        if (rc != 0) {
            rse_report_error_code((uint32_t)rc);
            if (bl1_main_error_is_image_recoverable(rc)) {
                rc = attempt_image_rollback(&image_load_addr);
                if (rc != 0) {
                    rse_report_error_code((uint32_t)rc);
                }
            } else {
                ERROR("BL1 main: image boot failure 0x%08x is not recoverable "
                      "by rollback\n",
                      rc);
            }
        }

        if (rc != 0) {
            rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_RECOVERY_MODE);
            recovery_rc = rse_bl1_main_initiate_recovery_mode(0);
            if (recovery_rc != 0) {
                rse_bl1_main_error_state(recovery_rc);
                bl1_panic();
            }
        }
    } while (rc != 0);

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_AUTH_SUCCESS);
    rse_set_major_postcode(RSE_MAJOR_POSTCODE_BL2_IMAGE_AUTH_SUCCESSFUL);

#ifdef TFM_BL1_MAIN_IMAGE_BINDING
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_INVALIDATE_BINDING_KEY);
    plat_err = bl1_invalidate_binding_key();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        ERROR("BL2 image binding key invalidation failed\n");
        rse_bl1_main_error_state(plat_err);
        bl1_panic();
    }
#endif /* TFM_BL1_MAIN_IMAGE_BINDING */

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_SETUP_REMAINING_KEYS);
    rc = bl1_setup_remaining_keys((struct bl1_main_image_t *)image_load_addr);
    if (rc != 0) {
        ERROR("BL2 image boot key transition failed\n");
        rse_bl1_main_error_state(rc);
        bl1_panic();
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_POST_LOAD);
    rc = rse_bl1_main_post_load(0);
    if (rc != 0) {
        rse_bl1_main_error_state(rc);
        bl1_panic();
    }

    INFO("Jumping to BL2\n");
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_MAIN_START_NEXT_IMAGE);
    rse_bl1_main_start_next_image(
        bl1_main_vector_table_from_image((struct bl1_main_image_t *)image_load_addr));

    rse_bl1_main_error_state(0);
    bl1_panic();
}
