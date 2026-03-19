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
#include "tfm_attest_hal.h"
#include "tfm_plat_boot_seed.h"
#include "tfm_plat_device_id.h"
#include "tfm_plat_otp.h"
#include "lcm_drv.h"
#include "tfm_attest_iat_defs.h"
#include "qcbor/qcbor.h"
#include "device_definition.h"
#include "rse_otp_dev.h"
#include "lcm_drv.h"
#include "rse_get_soc_info_reg.h"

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

static enum tfm_security_lifecycle_t map_otp_lcs_to_tfm_slc(enum plat_otp_lcs_t lcs)
{
    switch (lcs) {
    case PLAT_OTP_LCS_ASSEMBLY_AND_TEST:
        return TFM_SLC_ASSEMBLY_AND_TEST;
    case PLAT_OTP_LCS_PSA_ROT_PROVISIONING:
        return TFM_SLC_PSA_ROT_PROVISIONING;
    case PLAT_OTP_LCS_SECURED:
        return TFM_SLC_SECURED;
    case PLAT_OTP_LCS_DECOMMISSIONED:
        return TFM_SLC_DECOMMISSIONED;
    case PLAT_OTP_LCS_UNKNOWN:
    default:
        return TFM_SLC_UNKNOWN;
    }
}

enum tfm_security_lifecycle_t tfm_attest_hal_get_security_lifecycle(void)
{
    enum plat_otp_lcs_t otp_lcs;
    enum tfm_plat_err_t err;

    err = tfm_plat_otp_read(PLAT_OTP_ID_LCS, sizeof(otp_lcs), (uint8_t *)&otp_lcs);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return TFM_SLC_UNKNOWN;
    }

    return map_otp_lcs_to_tfm_slc(otp_lcs);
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

#if ATTEST_TOKEN_PROFILE_ARM_CCA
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
#endif /* ATTEST_TOKEN_PROFILE_ARM_CCA */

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
