/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <endian.h>
#include "config_tfm.h"
#include "attest_key.h"
#include "tfm_attest_hal.h"
#include "tfm_plat_boot_seed.h"
#include "tfm_plat_device_id.h"
#include "tfm_plat_otp.h"
#include "lcm_drv.h"
#include "tfm_attest_iat_defs.h"
#include "qcbor/qcbor.h"
#include "device_definition.h"
#include "rse_device_status.h"
#include "rse_otp_dev.h"
#include "lcm_drv.h"
#include "rse_get_soc_info_reg.h"
#include "rse_asn1_encoding.h"
#include "tfm_utils.h"

#if !defined(RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING)
#include "test_endorsement_cert/test_endorsement_cert.h"
#endif /* RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING */

/* 0x01 : First byte is always this value
 * SOC_INFO_ID: 4 bytes
 * SOC_UID: 12 bytes
 * Padding: 16 bytes
 */
static uint8_t instance_id_buf[INSTANCE_ID_MAX_SIZE];

struct arm_platform_config_map {
    uint8_t dcu_key;
    uint8_t dcu_bits[LCM_DCU_WIDTH_IN_BYTES];
};

static enum tfm_security_lifecycle_t map_lcm_lcs_to_tfm_slc(enum lcm_lcs_t lcs)
{
    switch (lcs) {
    case LCM_LCS_CM:
        return TFM_SLC_ASSEMBLY_AND_TEST;
    case LCM_LCS_DM:
        return TFM_SLC_PSA_ROT_PROVISIONING;
    case LCM_LCS_SE:
        return TFM_SLC_SECURED;
    case LCM_LCS_RMA:
        return TFM_SLC_DECOMMISSIONED;
    case LCM_LCS_INVALID:
    default:
        return TFM_SLC_UNKNOWN;
    }
}

/*
* +------------------------------------------+--------------------------+
* | Rule / Use Case                          | Result                   |
* +------------------------------------------+--------------------------+
* | CM                                       | Device Assembly and Test |
* | DM                                       | Provisioning             |
* | RMA                                      | Decommissioned           |
* | SE                                       | Secured                  |
* | TP mode is TCI (Test Chip)               | Device Assembly and Test |
* | Secure boot enable fuse is not blown     | Device Assembly and Test |
* | SE + RSE Debug open in Device Status     | PRoT Debug               |
* | SE + any bits in DCU 0 - 31 enabled      | PRoT Debug               |
* | SE + any bits in DCU 32 - 127 enabled    | Non-PRoT Debug           |
* +------------------------------------------+--------------------------+
*/
enum tfm_security_lifecycle_t tfm_attest_hal_get_security_lifecycle(void)
{
    enum tfm_plat_err_t err;
    enum lcm_error_t lcm_err;
    enum lcm_lcs_t lcs;
    enum lcm_tp_mode_t mode;
    uint32_t device_status;
    uint32_t device_status_code;
    uint32_t dcu_state[LCM_DCU_WIDTH_IN_BYTES / sizeof(uint32_t)];

    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE) {
        return TFM_SLC_UNKNOWN;
    }

    lcm_err = lcm_get_tp_mode(&LCM_DEV_S, &mode);
    if (lcm_err != LCM_ERROR_NONE) {
        return TFM_SLC_UNKNOWN;
    }

    err = tfm_plat_otp_read(PLAT_OTP_ID_DEVICE_STATUS, sizeof(device_status),
                           (uint8_t *)&device_status);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return TFM_SLC_UNKNOWN;
    }

    lcm_err = lcm_dcu_get_enabled(&LCM_DEV_S, (uint8_t *)&dcu_state);
    if (lcm_err != LCM_ERROR_NONE) {
        return TFM_SLC_UNKNOWN;
    }

    /* Check for TP mode */
    if (mode == LCM_TP_MODE_TCI) {
        return TFM_SLC_ASSEMBLY_AND_TEST;
    }

    /* Note: Platforms need to add check for secure boot enable fuse is not blown */

    /* Check exceptions for case where LCM LCS is SE */
    if (lcs == LCM_LCS_SE) {
        device_status_code = RSE_DEVICE_STATUS_CODE_DECODE(device_status);

        /* Check if RSE Debug open is recorded in Device Status */
        if (device_status_code == RSE_DEBUG_HAS_BEEN_OPENED_AT_LEAST_ONCE) {
            return TFM_SLC_RECOVERABLE_PSA_ROT_DEBUG;
        }

        for (uint8_t i = 0; i < ARRAY_SIZE(dcu_state); i++) {
            /* Check 0-32 bits of DCU state */
            if (dcu_state[i] && i == 0) {
                return TFM_SLC_RECOVERABLE_PSA_ROT_DEBUG;
            }

            /* Check 32-127 bits of DCU state */
            if (dcu_state[i] && i != 0) {
                return TFM_SLC_NON_PSA_ROT_DEBUG;
            }
        }
    }

    return map_lcm_lcs_to_tfm_slc(lcs);
}

enum tfm_plat_err_t tfm_attest_hal_get_verification_service(uint32_t *size, uint8_t *buf)
{
    /* TODO: Put some sensible URL here */
    const char verification_service[] = "none";

    if (size == NULL || buf == NULL) {
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    if (*size < sizeof(verification_service) - 1) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    /* Not including the null-terminator. */
    memcpy(buf, verification_service, sizeof(verification_service) - 1);
    *size = sizeof(verification_service) - 1;

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t tfm_attest_hal_get_profile_definition(uint32_t *size, uint8_t *buf)
{
    if (size == NULL || buf == NULL) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    *size = 0;

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t tfm_plat_get_boot_seed(uint32_t size, uint8_t *buf)
{
    return TFM_PLAT_ERR_UNSUPPORTED;
}

enum tfm_plat_err_t tfm_plat_get_implementation_id(uint8_t *buf, uint32_t buf_size,
                                                   uint32_t *implementation_id_size)
{
    enum tfm_plat_err_t status;
    struct rse_implementation_id_t implementation_id;

    if (implementation_id_size == NULL || buf == NULL) {
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    if (buf_size < sizeof(struct rse_implementation_id_t)) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    status = rse_get_implementation_id_from_soc_info_reg(&implementation_id);
    if (status != TFM_PLAT_ERR_SUCCESS) {
        return status;
    }

    memcpy(buf, &implementation_id, sizeof(struct rse_implementation_id_t));
    *implementation_id_size = sizeof(struct rse_implementation_id_t);

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t tfm_plat_get_cert_ref(uint32_t *size, uint8_t *buf)
{
    return TFM_PLAT_ERR_UNSUPPORTED;
}

#if ATTEST_TOKEN_PROFILE_ARM_PLATFORM
enum tfm_plat_err_t tfm_attest_hal_get_platform_config(uint32_t *size, uint8_t *buf)
{
    enum lcm_error_t lcm_err;
    uint32_t dcu_state[LCM_DCU_WIDTH_IN_BYTES / sizeof(uint32_t)];
    struct arm_platform_config_map platform_config;
    struct q_useful_buf_c encoded_platform_config;
    QCBOREncodeContext ctx;
    QCBORError err;

    if ((size == NULL) || (buf == NULL)) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    UsefulBuf buffer = {.ptr = buf, .len = *size};

    lcm_err = lcm_dcu_get_enabled(&LCM_DEV_S, (uint8_t *)&dcu_state);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    QCBOREncode_Init(&ctx, buffer);
    QCBOREncode_OpenMap(&ctx);

    platform_config.dcu_key = IAT_PLATFORM_CONFIG_DCU;
    memcpy(platform_config.dcu_bits, dcu_state, sizeof(dcu_state));

    QCBOREncode_AddBytesToMapN(
        &ctx, platform_config.dcu_key,
        (UsefulBufC){platform_config.dcu_bits, sizeof(platform_config.dcu_bits)});
    QCBOREncode_CloseMap(&ctx);

    err = QCBOREncode_Finish(&ctx, &encoded_platform_config);
    if (err != QCBOR_SUCCESS) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    *size = (uint32_t)encoded_platform_config.len;

    return TFM_PLAT_ERR_SUCCESS;
}
#endif /* ATTEST_TOKEN_PROFILE_ARM_PLATFORM */

enum tfm_plat_err_t tfm_attest_hal_get_platform_hash_algo(uint32_t *size, const char **buf)
{
#ifdef MEASUREMENT_HASH_ALGO_NAME
    static const char hash_algo[] = MEASUREMENT_HASH_ALGO_NAME;
#else
    static const char hash_algo[] = "not-hash-extended";
#endif

    if (size == NULL || buf == NULL) {
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    /* Not including the null-terminator. */
    *size = (uint32_t)sizeof(hash_algo) - 1;
    *buf = hash_algo;

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t tfm_attest_hal_get_endorsement_certificate(uint32_t *size,
                                                               const uint8_t **buf)
{
    if ((size == NULL) || (buf == NULL)) {
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

#if !defined(RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING)
    *size = sizeof(endorsement_cert_der);
    *buf = endorsement_cert_der;

    return TFM_PLAT_ERR_SUCCESS;

#else
    enum psa_attest_err_t attest_status;
    enum tfm_plat_err_t status;
    enum lcm_error_t lcm_err;
    size_t cert_size, rak_pub_len;
    struct rse_asn1_iak_endorsement_cert_provisioned_params_s provisioned_params;
    struct rse_asn1_iak_endorsement_cert_dynamic_params_s dynamic_params;
    uint8_t endorsement_cert_signature[RSE_OTP_ENDORSEMENT_CERTIFICATE_SIGNATURE_SIZE];
    uint8_t endorsement_cert_ski[ENDORSEMENT_CERT_SKI_LENGTH];
    uint8_t rak_pub[PSA_EXPORT_PUBLIC_KEY_MAX_SIZE];
    uint32_t soc_uid[sizeof(P_RSE_OTP_SOC_ID->unique_id) / sizeof(uint32_t)];

    status = rse_get_soc_info_reg(&dynamic_params.soc_info_reg_val);
    if (status != TFM_PLAT_ERR_SUCCESS) {
        return status;
    }

    lcm_err = lcm_otp_read(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_SOC_ID->unique_id), sizeof(soc_uid),
                           (uint8_t *)soc_uid);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    attest_status = attest_get_iak_public_key(rak_pub, sizeof(rak_pub), &rak_pub_len);
    if (attest_status != PSA_ATTEST_ERR_SUCCESS) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    lcm_err = lcm_otp_read(&LCM_DEV_S,
                           OTP_OFFSET(P_RSE_OTP_DYNAMIC->iak_endorsement_certificate_signature),
                           sizeof(endorsement_cert_signature), endorsement_cert_signature);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
    lcm_err = lcm_otp_read(&LCM_DEV_S,
                           OTP_OFFSET(P_RSE_OTP_DYNAMIC->iak_endorsement_certificate_parameters),
                           sizeof(endorsement_cert_ski), endorsement_cert_ski);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    dynamic_params.soc_uid = (uint8_t *)soc_uid;
    dynamic_params.soc_uid_size = sizeof(P_RSE_OTP_SOC_ID->unique_id);
    dynamic_params.rak_pub = (uint8_t *)rak_pub;
    dynamic_params.rak_pub_size = rak_pub_len;

    provisioned_params.endorsement_cert_ski = endorsement_cert_ski;
    provisioned_params.endorsement_cert_ski_size = sizeof(endorsement_cert_ski);
    provisioned_params.signature = endorsement_cert_signature;
    provisioned_params.signature_size = sizeof(endorsement_cert_signature);

    status = rse_asn1_iak_endorsement_cert_generate(&provisioned_params, &dynamic_params);
    if (status != TFM_PLAT_ERR_SUCCESS) {
        return status;
    }

    status = rse_asn1_iak_endorsement_cert_get(buf, &cert_size);
    if (status != TFM_PLAT_ERR_SUCCESS) {
        return status;
    }

    if (cert_size > UINT32_MAX) {
        return TFM_PLAT_ERR_SYSTEM_ERR;
    }

    *size = (uint32_t)cert_size;

    return TFM_PLAT_ERR_SUCCESS;
#endif /* RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING */
}

enum tfm_plat_err_t tfm_plat_get_instance_id(uint32_t *size, uint8_t **buf)
{
#ifdef RSE_OTP_HAS_SOC_AREA
    enum tfm_plat_err_t status;
    enum lcm_error_t lcm_err;
    uint32_t soc_uid[sizeof(P_RSE_OTP_SOC_ID->unique_id) / sizeof(uint32_t)];
    uint32_t soc_info;

    size_t instance_id_index = 0;
    uint8_t *soc_uid_ptr = (uint8_t *)soc_uid;

    if (size == NULL || buf == NULL) {
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    status = rse_get_soc_info_reg(&soc_info);
    if (status != TFM_PLAT_ERR_SUCCESS) {
        return status;
    }

    /* Need to convert SOC_INFO_REG to big endian */
    soc_info = bswap_32(soc_info);

    lcm_err = lcm_otp_read(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_SOC_ID->unique_id), sizeof(soc_uid),
                           (uint8_t *)soc_uid);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    assert(sizeof(instance_id_buf) - instance_id_index > 1);
    instance_id_buf[instance_id_index] = 0x01;
    instance_id_index += 1;

    assert(sizeof(instance_id_buf) - instance_id_index > sizeof(uint32_t));
    memcpy(instance_id_buf + instance_id_index, &soc_info, sizeof(uint32_t));
    instance_id_index += sizeof(uint32_t);

    assert(sizeof(instance_id_buf) - instance_id_index > sizeof(soc_uid));

    /* Need to convert whole 12 byte SoC UID to big endian */
    for (size_t i = 0; i < sizeof(P_RSE_OTP_SOC_ID->unique_id); i++) {
        instance_id_buf[instance_id_index] = soc_uid_ptr[sizeof(P_RSE_OTP_SOC_ID->unique_id) - 1 -
                                                         i];
        instance_id_index += 1;
    }

    *buf = instance_id_buf;
    *size = sizeof(instance_id_buf);
#else
    memset(instance_id_buf, 0, sizeof(instance_id_buf));
    instance_id_buf[0] = 0x1;
#endif
    *buf = instance_id_buf;
    *size = sizeof(instance_id_buf);

    return TFM_PLAT_ERR_SUCCESS;
}
