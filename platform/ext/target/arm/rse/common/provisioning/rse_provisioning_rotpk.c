/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <string.h>

#include "rse_provisioning_rotpk.h"

#include "device_definition.h"
#include "rse_otp_dev.h"
#include "rse_provisioning_config.h"
#include "rse_provisioning_tci_key.h"
#include "bl1_crypto.h"
#include "cc3xx_drv.h"
#include "fatal_error.h"
#include "rse_rotpk_policy.h"
#include "rse_rotpk_mapping.h"
#include "rse_asn1_encoding.h"
#include "mldsa_crypto_psa.h"
#include "tfm_log.h"
#include "rse_security_state.h"
#include <assert.h>

#if defined(RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES) || defined(RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES)

#ifdef RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES

#ifndef RSE_TP_MODE_IS_TEST
extern const uint8_t pci_rotpk_x[];
extern const uint8_t pci_rotpk_y[];

extern const size_t pci_rotpk_x_len;
extern const size_t pci_rotpk_y_len;
#endif /* RSE_TP_MODE_IS_TEST */
#endif /* RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES */

#ifdef TEST_BL1_MAIN
#define TEST_STATIC
#else
#define TEST_STATIC static
#endif /* TEST_BL1_MAIN */

#if defined(RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES) || defined(RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES)
static bool message_check_cm_rotpk_lcs(enum lcm_lcs_t lcs)
{
    switch (lcs) {
    case LCM_LCS_DM:
        return true;
#if defined(RSE_NON_ENDORSED_DM_PROVISIONING) || \
    defined(RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING) || \
    defined(RSE_ROTPK_REVOCATION)
    case LCM_LCS_SE:
        return true;
#endif
    default:
        return false;
    }
}

static bool message_check_dm_rotpk_lcs(enum lcm_lcs_t lcs)
{
    switch (lcs) {
#if defined(RSE_ROTPK_REVOCATION)
    case LCM_LCS_SE:
        return true;
#endif
    default:
        return false;
    }
}

static enum tfm_plat_err_t get_key_hash_from_otp(bool is_cm, uint32_t rotpk_idx,
                                                 uint8_t *rotpk_hash,
                                                 enum rse_rotpk_hash_alg *alg)
{
    enum tfm_plat_err_t err;

    if (rotpk_idx == (uint32_t)CM_ROTPK_INVALID) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_ROTPK_GET_KEY_HASH_INVALID_ROTPK_IDX);
        return TFM_PLAT_ERR_PROVISIONING_ROTPK_GET_KEY_HASH_INVALID_ROTPK_IDX;
    }
    memcpy(rotpk_hash, is_cm ? (const uint8_t *)P_RSE_OTP_CM_ROTPK->rotpk[rotpk_idx]
                             : (const uint8_t *)P_RSE_OTP_DM_ROTPK->rotpk[rotpk_idx],
           is_cm ? RSE_OTP_CM_ROTPK_SIZE : RSE_OTP_DM_ROTPK_SIZE);

    err = rse_rotpk_get_hash_alg(is_cm, rotpk_idx, alg);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    return err;
}
#endif /* RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES || RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES */

#ifdef RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES
TEST_STATIC
enum tfm_plat_err_t get_asn1_from_raw_ec(const uint8_t *x, size_t x_size, const uint8_t *y,
                                         size_t y_size, enum tfm_bl1_ecdsa_curve_t curve_id,
                                         uint8_t *asn1_key, size_t asn1_key_size, size_t *len)
{
    enum rse_asn1_ecdsa_public_key_curve asn1_curve;
    struct rse_asn1_pk_s asn1_pk;

    switch (curve_id) {
    case TFM_BL1_CURVE_P256:
        asn1_curve = RSE_ASN1_ECDSA_PUBLIC_KEY_CURVE_SECP256R1;
        break;
    case TFM_BL1_CURVE_P384:
        asn1_curve = RSE_ASN1_ECDSA_PUBLIC_KEY_CURVE_SECP384R1;
        break;
    default:
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_CURVE);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_CURVE;
    }

    asn1_pk = (struct rse_asn1_pk_s) {
        .public_key_x = (uint32_t *)x,
        .public_key_x_size = x_size,
        .public_key_y = (uint32_t *)y,
        .public_key_y_size = y_size,
    };

    return rse_asn1_ecdsa_public_key_get(asn1_key, asn1_key_size, asn1_curve, &asn1_pk, len);
}
#endif /* RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES */

static enum tfm_plat_err_t
calc_key_hash_from_header(const struct rse_provisioning_authentication_header_t *header,
                          uint8_t *key_hash, enum rse_rotpk_hash_alg alg, size_t point_size)
{
    psa_status_t status;
    size_t len;
    psa_algorithm_t hash_alg;
#if defined(RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES)
    uint8_t asn1_key[120];
    enum tfm_plat_err_t err;

    /* Currently keys stored in CM ROTPK are in the form of hashed DER encoded,
     * ASN.1 format keys. Therefore we need to convert the key we have found
     * in the blob to this format, before hashing it */
    err = get_asn1_from_raw_ec(header->public_key, point_size,
                               header->public_key + point_size,
                               point_size, RSE_PROVISIONING_CURVE, asn1_key, sizeof(asn1_key),
                               &len);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif

    switch (alg) {
    case RSE_ROTPK_HASH_ALG_SHA256:
        hash_alg = PSA_ALG_SHA_256;
        break;
    case RSE_ROTPK_HASH_ALG_SHA384:
        hash_alg = PSA_ALG_SHA_384;
        break;
    default:
        assert(0);
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_HASH_ALG);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_HASH_ALG;
    }

#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
    (void) point_size;
    status = psa_hash_compute(hash_alg, header->public_key, MLDSA_PUBLIC_KEY_SIZE,
                              key_hash, RSE_ROTPK_MAX_SIZE, &len);
#elif defined(RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES)
    status = psa_hash_compute(hash_alg, asn1_key, len,
                          key_hash, RSE_ROTPK_MAX_SIZE, &len);
#endif
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_ROTPK_HASH_COMPUTE_FAILED);
        return TFM_PLAT_ERR_PROVISIONING_ROTPK_HASH_COMPUTE_FAILED;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

#if defined(RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES)
/**
 * @brief Convert from BL1 curve to CC3XX curve (driver_specific)
 *
 * @param[in] bl1_curve BL1 curve to translate to a CC3XX curve
 *
 * @return cc3xx_ec_curve_id_t Converted curve as interpreted by CC3XX driver
 */
TEST_STATIC
cc3xx_ec_curve_id_t bl1_curve_to_cc3xx_curve(enum tfm_bl1_ecdsa_curve_t bl1_curve)
{
    switch(bl1_curve) {
    case TFM_BL1_CURVE_P256:
        return CC3XX_EC_CURVE_SECP_256_R1;
    case TFM_BL1_CURVE_P384:
        return CC3XX_EC_CURVE_SECP_384_R1;
    default:
        return _CURVE_ID_MAX;
    };
}
#endif

static enum tfm_plat_err_t
get_check_hash_cm_dm_rotpk(const struct rse_provisioning_authentication_header_t *header,
                           struct rse_provisioning_public_key_t *public_key, bool cm_rotpk)
{
    uint16_t rotpk_num;
    uint32_t rotpk_idx;
    enum tfm_plat_err_t err;
    uint8_t key_hash_from_otp[RSE_ROTPK_MAX_SIZE];
    uint8_t key_hash_from_blob[RSE_ROTPK_MAX_SIZE];
    uint32_t point_size = 0;
    enum rse_rotpk_hash_alg hash_alg;

    rotpk_num = (header->metadata >> RSE_PROVISIONING_AUTH_MSG_DETAILS_CM_ROTPK_NUMBER_OFFSET) &
                RSE_PROVISIONING_AUTH_MSG_DETAILS_CM_ROTPK_NUMBER_MASK;
    rotpk_idx = rotpk_num;
    if (cm_rotpk && rotpk_idx >= RSE_OTP_CM_ROTPK_AMOUNT) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_CM_ROTPK);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_CM_ROTPK;
    }

    if (!cm_rotpk && rotpk_idx >= RSE_OTP_DM_ROTPK_AMOUNT) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_DM_ROTPK);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_DM_ROTPK;
    }

#ifdef RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES
    point_size = cc3xx_lowlevel_ec_get_modulus_size_from_curve(
                            bl1_curve_to_cc3xx_curve(RSE_PROVISIONING_CURVE));
#endif
    err = get_key_hash_from_otp(cm_rotpk, rotpk_idx, key_hash_from_otp, &hash_alg);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = calc_key_hash_from_header(header, key_hash_from_blob, hash_alg, point_size);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (memcmp(key_hash_from_otp, key_hash_from_blob, RSE_ROTPK_SIZE_FROM_ALG(hash_alg))) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_HASH_VALUE);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_HASH_VALUE;
    }
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
    public_key->public_key = (uint32_t *)header->public_key;
    public_key->public_key_size = MLDSA_PUBLIC_KEY_SIZE;
#else
    public_key->public_key_x = (uint32_t *)header->public_key;
    public_key->public_key_x_size = point_size;
    public_key->public_key_y = (uint32_t *)(header->public_key + point_size);
    public_key->public_key_y_size = point_size;
#endif
    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t
get_non_rom_rotpk(const struct rse_provisioning_authentication_header_t *header,
                  struct rse_provisioning_public_key_t *public_key,
                  bool *used_zero_security_rotpk)
{
    enum lcm_lcs_t lcs;
    enum lcm_error_t lcm_err;
    enum tfm_plat_err_t err;

    if (used_zero_security_rotpk == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_ROTPK_GET_NON_ROM_INVALID_INPUT);
        return TFM_PLAT_ERR_PROVISIONING_ROTPK_GET_NON_ROM_INVALID_INPUT;
    }

    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    err = rse_should_use_test_rotpks(used_zero_security_rotpk);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    switch (provisioning_rotpk_get_non_rom_rotpk_config(header)) {
    case RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_CM_ROTPK:
        if (!message_check_cm_rotpk_lcs(lcs)) {
            FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_CM_ROTPK_LCS);
            return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_CM_ROTPK_LCS;
        }

        return get_check_hash_cm_dm_rotpk(header, public_key, true);
    case RSE_PROVISIONING_AUTH_MSG_DETAILS_NON_ROM_PK_TYPE_DM_ROTPK:
        if (!message_check_dm_rotpk_lcs(lcs)) {
            FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_DM_ROTPK_LCS);
            return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_DM_ROTPK_LCS;
        }

        return get_check_hash_cm_dm_rotpk(header, public_key, false);
    default:
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_NOT_IN_ROM_ROTPK_CONFIG);
        return TFM_PLAT_ERR_PROVISIONING_AUTH_MSG_INVALID_NOT_IN_ROM_ROTPK_CONFIG;
    }
}

static enum tfm_plat_err_t get_rom_rotpk(struct rse_provisioning_public_key_t *public_key)
{

#ifdef RSE_TP_MODE_IS_TEST
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
    public_key->public_key = (uint32_t *)tci_mldsa_rotpk;
    public_key->public_key_size = tci_mldsa_rotpk_len;
#else
    public_key->public_key_x = (uint32_t *)tci_rotpk_x;
    public_key->public_key_y = (uint32_t *)tci_rotpk_y;
    public_key->public_key_x_size = tci_rotpk_x_len;
    public_key->public_key_y_size = tci_rotpk_y_len;
#endif /* RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES */
#else
    enum lcm_error_t lcm_err;
    enum lcm_tp_mode_t tp_mode;

    lcm_err = lcm_get_tp_mode(&LCM_DEV_S, &tp_mode);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    switch (tp_mode) {
    case LCM_TP_MODE_TCI:
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
        public_key->public_key = (uint32_t *)tci_mldsa_rotpk;
        public_key->public_key_size = tci_mldsa_rotpk_len;
#else
        public_key->public_key_x = (uint32_t *)tci_rotpk_x;
        public_key->public_key_y = (uint32_t *)tci_rotpk_y;
        public_key->public_key_x_size = tci_rotpk_x_len;
        public_key->public_key_y_size = tci_rotpk_y_len;
#endif /* RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES */
        break;
    default:
#ifdef RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES
        public_key->public_key = (uint32_t *)pci_mldsa_rotpk;
        public_key->public_key_size = pci_mldsa_rotpk_len;
#else
        public_key->public_key_x = (uint32_t *)pci_rotpk_x;
        public_key->public_key_y = (uint32_t *)pci_rotpk_y;
        public_key->public_key_x_size = pci_rotpk_x_len;
        public_key->public_key_y_size = pci_rotpk_y_len;
#endif /* RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES */
        break;
    }
#endif
    return TFM_PLAT_ERR_SUCCESS;

}

enum tfm_plat_err_t
provisioning_rotpk_get(const struct rse_provisioning_authentication_header_t *header,
                       struct rse_provisioning_public_key_t *public_key,
                       bool *used_zero_security_rotpk)
{
    if (used_zero_security_rotpk == NULL) {
        FATAL_ERR(TFM_PLAT_ERR_PROVISIONING_ROTPK_GET_INVALID_INPUT);
        return TFM_PLAT_ERR_PROVISIONING_ROTPK_GET_INVALID_INPUT;
    }

    if (provisioning_rotpk_is_non_rom(header)) {
        return get_non_rom_rotpk(header, public_key, used_zero_security_rotpk);
    }

    *used_zero_security_rotpk = false;

    return get_rom_rotpk(public_key);
}

#endif /* RSE_PROVISIONING_ENABLE_ECDSA_SIGNATURES) || RSE_PROVISIONING_ENABLE_MLDSA_SIGNATURES */
