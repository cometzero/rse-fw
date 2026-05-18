/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#include <string.h>

#include "dcsu_hal.h"
#include "device_definition.h"
#include "fatal_error.h"
#include "lcm_drv.h"
#include "rse_otp_config.h"
#include "rse_otp_dev.h"
#include "rse_persistent_data.h"
#include "rse_security_state.h"
#include "rse_soc_uid.h"
#include "rse_zero_count.h"
#include "tfm_utils.h"

static inline bool is_otp_clean(uint32_t start_offset, uint32_t size)
{
    for (uint32_t idx = 0; idx < size / sizeof(uint32_t); idx += 1) {
        if (0 != ((uint32_t *)(OTP_BASE_S + start_offset))[idx]) {
            return false;
        }
    }
    return true;
}

static inline enum dcsu_rx_msg_response_t rse_dcsu_hal_resp_mapping(uint32_t err)
{
    switch (err) {
    case TFM_PLAT_ERR_SUCCESS:
        return DCSU_RX_MSG_RESP_SUCCESS;
    case TFM_PLAT_ERR_SOC_UID_LOCK_UID_NOT_GENERATED:
    case TFM_PLAT_ERR_COD_SOC_UID_NOT_GENERATED:
        return DCSU_RX_MSG_RESP_GENERATE_SOC_UNIQUE_ID_NI;
    case TFM_PLAT_ERR_SOC_UID_GENERATE_ALREADY_GENERATED:
    case TFM_PLAT_ERR_SOC_UID_REQUEST_AFTER_RESET_ALREADY_GENERATED:
    case LCM_ERROR_OTP_WRITE_INVALID_WRITE:
        return DCSU_RX_MSG_RESP_OTP_ALREADY_WRITTEN;
    case LCM_ERROR_OTP_WRITE_HW_KEY_VERIFY_FAIL:
    case LCM_ERROR_OTP_WRITE_NO_HW_KEY_VERIFY_FAIL:
        return DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
    case LCM_ERROR_OTP_WRITE_INVALID_ALIGNMENT:
        return DCSU_RX_MSG_RESP_TOO_LARGE_OFFSET_PARAM;
    case TFM_PLAT_ERR_SOC_UID_IS_GENERATED_NOT_SUPPORTED:
    case TFM_PLAT_ERR_SOC_UID_GENERATE_NOT_SUPPORTED:
    case TFM_PLAT_ERR_SOC_UID_REQUEST_AFTER_RESET_NOT_SUPPORTED:
        return DCSU_RX_MSG_RESP_INVALID_COMMAND;
    default:
        return DCSU_RX_MSG_RESP_GENERIC_ERROR;
    }
}

static enum dcsu_error_t __dcsu_hal_read_write_otp(uint32_t otp_field_read_offset, uint32_t *data,
                                                   size_t data_size, bool write,
                                                   enum dcsu_rx_msg_response_t *response);

enum dcsu_error_t dcsu_hal_get_field_offset(enum dcsu_otp_field_t field, uint32_t *offset)
{
    if (offset == NULL) {
        FATAL_ERR(DCSU_ERROR_GET_FIELD_OFFSET_NULL_OFFSET);
        return DCSU_ERROR_GET_FIELD_OFFSET_NULL_OFFSET;
    }

    switch (field) {
#if defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
    case DCSU_OTP_FIELD_SOC_ID_BASE:
        *offset = OTP_OFFSET(*P_RSE_OTP_SOC_ID);
        break;
#ifndef RSE_SOC_FAMILY_ID_FROM_REGISTER
    case DCSU_OTP_FIELD_FAMILY_ID:
        *offset = OTP_OFFSET(P_RSE_OTP_SOC_ID->family_id);
        break;
#endif /* RSE_SOC_FAMILY_ID_FROM_REGISTER */
#ifndef RSE_IEEE_ECID_FROM_REGISTER
    case DCSU_OTP_FIELD_IEEE_ECID:
        *offset = OTP_OFFSET(P_RSE_OTP_SOC_ID->ieee_ecid);
        break;
#endif /* RSE_IEEE_ECID_FROM_REGISTER */
    case DCSU_OTP_FIELD_SOC_ID_ZC:
        *offset = OTP_OFFSET(P_RSE_OTP_SOC_ID->zero_count_id);
        break;
#endif /* defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER) */
#ifdef RSE_OTP_HAS_SOC_AREA
    case DCSU_OTP_FIELD_SOC_CFG_BASE:
        *offset = OTP_OFFSET(P_RSE_OTP_SOC->soc_cfg_area);
        break;
    case DCSU_OTP_FIELD_SOC_CFG_DATA_ZC:
        *offset = OTP_OFFSET(P_RSE_OTP_SOC->soc_cfg_area.soc_cfg_data_zc);
        break;
    case DCSU_OTP_FIELD_SOC_CFG_DATA:
        *offset = OTP_OFFSET(P_RSE_OTP_SOC->soc_cfg_area.soc_cfg_data_size);
        break;
#endif /* RSE_OTP_HAS_SOC_AREA */
    case DCSU_OTP_FIELD_CM_COD:
        *offset = OTP_OFFSET(P_RSE_OTP_CM->cod);
        break;
#ifdef RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING
    case DCSU_OTP_FIELD_EC_PARAMS:
        *offset = OTP_OFFSET(P_RSE_OTP_DYNAMIC->iak_endorsement_certificate_signature);
        break;
#endif /* RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING */
#ifdef RSE_SKU_ENABLED
    case DCSU_OTP_FIELD_FEATURE_CTRL:
        *offset = OTP_OFFSET(P_RSE_OTP_DYNAMIC->feature_control);
        break;
#endif /* RSE_SKU_ENABLED */
#ifdef RSE_SKU_ENABLED
    case DCSU_OTP_FIELD_PS_FC:
        *offset = OTP_OFFSET(P_RSE_OTP_DYNAMIC->se_dev_control_ps_fc.ps_fc);
        break;
#endif /* RSE_SKU_ENABLED */
#ifdef RSE_HAS_SE_DEV_SOFT_LCS
    case DCSU_OTP_FIELD_SE_DEV_CONTROL:
        *offset = OTP_OFFSET(P_RSE_OTP_DYNAMIC->se_dev_control_ps_fc.se_dev_control);
        break;
#endif /* RSE_HAS_SE_DEV_SOFT_LCS */
    default:
        *offset = 0;
        return DCSU_ERROR_GET_FIELD_OFFSET_INVALID_FIELD;
    }
    return DCSU_ERROR_NONE;
}

enum dcsu_error_t dcsu_hal_get_field_size(enum dcsu_otp_field_t field, uint32_t *size)
{
    if (size == NULL) {
        FATAL_ERR(DCSU_ERROR_GET_FIELD_SIZE_NULL_SIZE);
        return DCSU_ERROR_GET_FIELD_SIZE_NULL_SIZE;
    }

    switch (field) {
#if defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
    case DCSU_OTP_FIELD_SOC_ID_BASE:
        *size = sizeof(*P_RSE_OTP_SOC_ID);
        break;
#ifndef RSE_SOC_FAMILY_ID_FROM_REGISTER
    case DCSU_OTP_FIELD_FAMILY_ID:
        *size = sizeof(P_RSE_OTP_SOC_ID->family_id);
        break;
#endif /* RSE_SOC_FAMILY_ID_FROM_REGISTER */
#ifndef RSE_IEEE_ECID_FROM_REGISTER
    case DCSU_OTP_FIELD_IEEE_ECID:
        *size = sizeof(P_RSE_OTP_SOC_ID->ieee_ecid);
        break;
#endif /* RSE_IEEE_ECID_FROM_REGISTER */
    case DCSU_OTP_FIELD_SOC_ID_ZC:
        *size = sizeof(P_RSE_OTP_SOC_ID->zero_count_id);
        break;
#endif /* defined(RSE_OTP_HAS_SOC_AREA) || defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER) */
#ifdef RSE_OTP_HAS_SOC_AREA
    case DCSU_OTP_FIELD_SOC_CFG_BASE:
        *size = sizeof(P_RSE_OTP_SOC->soc_cfg_area);
        break;
    case DCSU_OTP_FIELD_SOC_CFG_DATA_ZC:
        *size = sizeof(P_RSE_OTP_SOC->soc_cfg_area.soc_cfg_data_zc);
        break;
    case DCSU_OTP_FIELD_SOC_CFG_DATA:
        *size = sizeof(P_RSE_OTP_SOC->soc_cfg_area) -
                sizeof(P_RSE_OTP_SOC->soc_cfg_area.soc_cfg_data_zc);
        break;
#endif /* RSE_OTP_HAS_SOC_AREA */
    case DCSU_OTP_FIELD_CM_COD:
        *size = sizeof(P_RSE_OTP_CM->cod);
        break;
#ifdef RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING
    case DCSU_OTP_FIELD_EC_PARAMS:
        *size = sizeof(P_RSE_OTP_DYNAMIC->iak_endorsement_certificate_signature) +
                sizeof(P_RSE_OTP_DYNAMIC->iak_endorsement_certificate_parameters);
        break;
#endif /* RSE_ENDORSEMENT_CERTIFICATE_PROVISIONING */
#ifdef RSE_SKU_ENABLED
    case DCSU_OTP_FIELD_FEATURE_CTRL:
        *size = sizeof(P_RSE_OTP_DYNAMIC->feature_control);
        break;
#endif /* RSE_SKU_ENABLED */
#ifdef RSE_SKU_ENABLED
    case DCSU_OTP_FIELD_PS_FC:
        *size = sizeof(P_RSE_OTP_DYNAMIC->se_dev_control_ps_fc.ps_fc);
        break;
#endif /* RSE_SKU_ENABLED */
#ifdef RSE_HAS_SE_DEV_SOFT_LCS
    case DCSU_OTP_FIELD_SE_DEV_CONTROL:
        *size = sizeof(P_RSE_OTP_DYNAMIC->se_dev_control_ps_fc.se_dev_control);
        break;
#endif /* RSE_HAS_SE_DEV_SOFT_LCS */
    default:
        *size = 0;
        return DCSU_ERROR_GET_FIELD_SIZE_INVALID_FIELD;
    }
    return DCSU_ERROR_NONE;
}

enum dcsu_error_t dcsu_hal_generate_soc_unique_id(enum dcsu_rx_msg_response_t *response)
{
    enum tfm_plat_err_t err;

    if (response == NULL) {
        FATAL_ERR(DCSU_ERROR_GENERATE_SOC_UNIQUE_ID_NULL_RESPONSE);
        return DCSU_ERROR_GENERATE_SOC_UNIQUE_ID_NULL_RESPONSE;
    }

    *response = DCSU_RX_MSG_RESP_NO_RESP;
    err = rse_request_soc_uid_generation_after_reset();
    if (err != TFM_PLAT_ERR_SUCCESS) {
        *response = rse_dcsu_hal_resp_mapping(err);
    }

    if (err == TFM_PLAT_ERR_SOC_UID_REQUEST_AFTER_RESET_NOT_SUPPORTED) {
        return DCSU_ERROR_GENERATE_SOC_UNIQUE_ID_NOT_SUPPORTED;
    } else {
        return DCSU_ERROR_NONE;
    }
}

enum dcsu_error_t dcsu_hal_set_sb_trusted(enum dcsu_rx_msg_response_t *response)
{
#ifdef RSE_OTP_HAS_SECURE_BOOT_PROPERTIES
    enum dcsu_error_t err;
    enum tfm_plat_err_t plat_err;
    bool soc_uid_generated;
    uint32_t secure_boot_properties = 0;
    const uint32_t field_offset = OTP_OFFSET(P_RSE_OTP_HEADER->secure_boot_properties);

    if (response == NULL) {
        FATAL_ERR(DCSU_ERROR_SET_SB_TRUSTED_NULL_RESPONSE);
        return DCSU_ERROR_SET_SB_TRUSTED_NULL_RESPONSE;
    }

    /* DCSU can't write to OTP until SoC Unique ID generated */
    plat_err = rse_soc_uid_is_generated(&soc_uid_generated);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        *response = DCSU_RX_MSG_RESP_INVALID_COMMAND;
        return DCSU_ERROR_SET_SB_TRUSTED_SOC_UID_STATUS_FAILED;
    }

    if (!soc_uid_generated) {
        *response = DCSU_RX_MSG_RESP_GENERATE_SOC_UNIQUE_ID_NI;
        return DCSU_ERROR_NONE;
    }

    err = __dcsu_hal_read_write_otp(field_offset, &secure_boot_properties,
                                    sizeof(secure_boot_properties), false, response);
    if (err != DCSU_ERROR_NONE) {
        *response = DCSU_RX_MSG_RESP_WRITE_ERROR;
        return DCSU_ERROR_NONE;
    }

    if ((secure_boot_properties & RSE_SECURE_BOOT_PROPERTIES_SBE_ENABLE_MASK) != 0U) {
        *response = DCSU_RX_MSG_RESP_SUCCESS;
        return DCSU_ERROR_NONE;
    }

    secure_boot_properties |= RSE_SECURE_BOOT_PROPERTIES_SBE_ENABLE_MASK;

    err = __dcsu_hal_read_write_otp(field_offset, &secure_boot_properties,
                                    sizeof(secure_boot_properties), true, response);
    if ((err != DCSU_ERROR_NONE) || (*response != DCSU_RX_MSG_RESP_SUCCESS)) {
        *response = DCSU_RX_MSG_RESP_WRITE_ERROR;
    }

    return DCSU_ERROR_NONE;
#else
    if (response == NULL) {
        FATAL_ERR(DCSU_ERROR_SET_SB_TRUSTED_NO_SECURE_BOOT_PROPERTIES_NULL_RESPONSE);
        return DCSU_ERROR_SET_SB_TRUSTED_NO_SECURE_BOOT_PROPERTIES_NULL_RESPONSE;
    }

    *response = DCSU_RX_MSG_RESP_WRITE_ERROR;
    return DCSU_ERROR_NONE;
#endif /* RSE_OTP_HAS_SECURE_BOOT_PROPERTIES */
}

enum dcsu_error_t dcsu_hal_read_cod_data(uint32_t cod_offset, uint32_t read_size,
                                         uint32_t *cod_data, enum dcsu_rx_msg_response_t *msg_resp)
{
#ifdef RSE_ENABLE_CHIP_OUTPUT_DATA
    const size_t cod_size = sizeof(struct rse_provisioning_reply_t);
    struct rse_provisioning_reply_t *cod_reply = &(RSE_PERSISTENT_DATA->bl1_data.cod_reply);
    const uint32_t *base_ptr = &(((uint32_t *)cod_reply)[cod_offset]);
    enum tfm_plat_err_t plat_err;

    /* Check that the requested word-offset is not outside of the maximum possible */
    if (cod_offset >= cod_size / sizeof(uint32_t)) {
        *msg_resp = DCSU_RX_MSG_RESP_TOO_LARGE_OFFSET_PARAM;
        return DCSU_ERROR_NONE;
    }

    /* Check whether the requested read_size does not exceed available data to read */
    if ((uintptr_t)base_ptr + read_size > (uintptr_t)cod_reply + cod_size) {
        *msg_resp = DCSU_RX_MSG_RESP_TOO_LARGE_ACCESS_REQUEST;
        return DCSU_ERROR_NONE;
    }

    /* Populate from OTP only if the reply in persistent storage is not valid */
    if (!RSE_PERSISTENT_DATA->bl1_data.cod_reply_is_valid) {
        plat_err = rse_get_chip_output_data(&(cod_reply->cod.data));
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            /* Couldn't read the COD area from OTP so the command is not valid */
            *msg_resp = DCSU_RX_MSG_RESP_INVALID_COMMAND;
            return DCSU_ERROR_NONE;
        }
        cod_reply->cod.cod_metadata = 0;
        cod_reply->header.type = RSE_PROVISIONING_REPLY_TYPE_CHIP_OUTPUT_DATA;
        cod_reply->header.data_length = sizeof(struct rse_provisioning_reply_cod_t);

        /* Mark the reply in persistent storage as valid now */
        RSE_PERSISTENT_DATA->bl1_data.cod_reply_is_valid = true;
    }

    for (uint32_t idx = 0; idx < read_size / sizeof(uint32_t); idx++) {
        cod_data[idx] = base_ptr[idx];
    }

    /* FixMe: This does not support yet returning SUCCESS_READ_0,
     *        SUCCESS_READ_1, SUCCESS_READ_2, SUCCESS_READ_3
     */
    *msg_resp = DCSU_RX_MSG_RESP_SUCCESS;
    return DCSU_ERROR_NONE;
#else
    *msg_resp = DCSU_RX_MSG_RESP_INVALID_COMMAND;
    return DCSU_ERROR_READ_COD_DATA_NOT_SUPPORTED;
#endif /* RSE_ENABLE_CHIP_OUTPUT_DATA */
}

static enum dcsu_error_t __dcsu_hal_read_write_otp(uint32_t otp_field_read_offset, uint32_t *data,
                                                   size_t data_size, bool write,
                                                   enum dcsu_rx_msg_response_t *response)
{
    enum lcm_error_t lcm_err;
    __ALIGNED(4) uint8_t otp_read_buf[8];
    uint8_t *otp_read_buf_ptr;
    uint32_t read_write_offset;
    size_t read_write_size;
    bool unaligned_read_write;
    uint32_t read_write_offset_in_buffer;

    read_write_offset = ALIGN_DOWN(otp_field_read_offset, sizeof(uint32_t));
    read_write_offset_in_buffer = otp_field_read_offset - read_write_offset;
    read_write_size = ALIGN_UP(data_size + read_write_offset_in_buffer, sizeof(uint32_t));

    if ((read_write_offset_in_buffer == 0) && (read_write_size == data_size)) {
        /* Temporary buffer not required */
        unaligned_read_write = false;
        otp_read_buf_ptr = (uint8_t *)data;
    } else if (data_size < sizeof(uint32_t)) {
        /* Read small enough to use temporary buffer */
        unaligned_read_write = true;
        otp_read_buf_ptr = otp_read_buf;
    } else {
        /* Unaligned read too large for us to handle */
        *response = DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
        return DCSU_ERROR_READ_WRITE_OTP_UNALIGNED_ACCESS_TOO_LARGE;
    }

    if (!write) {
        lcm_err = lcm_otp_read(&LCM_DEV_S, read_write_offset, read_write_size, otp_read_buf_ptr);
        if (lcm_err != LCM_ERROR_NONE) {
            /* Most responses don't make sense this is closest interpret as OTP access failed */
            *response = DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
            return DCSU_ERROR_READ_OTP_READ_FAILED;
        }

        if (unaligned_read_write) {
            memcpy(data, otp_read_buf + read_write_offset_in_buffer, data_size);
        }
    } else {
        if (unaligned_read_write) {
            /* Unaligned requires RMW sequence */
            lcm_err =
                lcm_otp_read(&LCM_DEV_S, read_write_offset, read_write_size, otp_read_buf_ptr);
            if (lcm_err != LCM_ERROR_NONE) {
                /* Most responses don't make sense this is closest interpret as OTP access failed */
                *response = DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
                return DCSU_ERROR_WRITE_OTP_RMW_READ_FAILED;
            }

            memcpy(otp_read_buf + read_write_offset_in_buffer, data, data_size);
        }

        lcm_err = lcm_otp_write(&LCM_DEV_S, read_write_offset, read_write_size, otp_read_buf_ptr);
        if (lcm_err != LCM_ERROR_NONE) {
            *response = DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
            return DCSU_ERROR_WRITE_OTP_WRITE_FAILED;
        }
    }

    *response = DCSU_RX_MSG_RESP_SUCCESS;
    return DCSU_ERROR_NONE;
}

enum dcsu_error_t dcsu_hal_write_otp(enum dcsu_otp_field_t otp_field, uint32_t otp_field_write_offset,
                                     uint32_t *data, size_t data_size, bool clean_write,
                                     enum dcsu_rx_msg_response_t *response)
{
    enum tfm_plat_err_t plat_err;
    enum dcsu_error_t msg_err;
    uint32_t field_offset;
    uint32_t field_max_size;
    bool soc_uid_generated;

    if (data == NULL) {
        FATAL_ERR(DCSU_ERROR_WRITE_OTP_NULL_DATA);
        return DCSU_ERROR_WRITE_OTP_NULL_DATA;
    }

    if (response == NULL) {
        FATAL_ERR(DCSU_ERROR_WRITE_OTP_NULL_RESPONSE);
        return DCSU_ERROR_WRITE_OTP_NULL_RESPONSE;
    }

    /* DCSU can't write to OTP until SoC Unique ID generated */
    plat_err = rse_soc_uid_is_generated(&soc_uid_generated);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        *response = DCSU_RX_MSG_RESP_INVALID_COMMAND;
        return DCSU_ERROR_WRITE_OTP_SOC_UID_STATUS_FAILED;
    }

    if (!soc_uid_generated) {
        *response = DCSU_RX_MSG_RESP_GENERATE_SOC_UNIQUE_ID_NI;
        return DCSU_ERROR_NONE;
    }

    msg_err = dcsu_hal_get_field_offset(otp_field, &field_offset);
    if (msg_err != DCSU_ERROR_NONE) {
        /* Couldn't find field so write failed */
        *response = DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
        return DCSU_ERROR_NONE;
    }

    msg_err = dcsu_hal_get_field_size(otp_field, &field_max_size);
    if (msg_err != DCSU_ERROR_NONE) {
        /* Couldn't find field so write failed */
        *response = DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
        return DCSU_ERROR_NONE;
    }

    if (otp_field_write_offset - field_offset >= field_max_size) {
        *response = DCSU_RX_MSG_RESP_TOO_LARGE_OFFSET_PARAM;
        return DCSU_ERROR_NONE;
    }
    if (otp_field_write_offset - field_offset > field_max_size - data_size) {
        *response = DCSU_RX_MSG_RESP_TOO_LARGE_ACCESS_REQUEST;
        return DCSU_ERROR_NONE;
    }

    if (clean_write) {
        if (!is_otp_clean(otp_field_write_offset, data_size)) {
            *response = DCSU_RX_MSG_RESP_OTP_ALREADY_WRITTEN;
            return DCSU_ERROR_NONE;
        }
    }

    return __dcsu_hal_read_write_otp(otp_field_write_offset, data, data_size, true, response);
}

enum dcsu_error_t dcsu_hal_read_otp(enum dcsu_otp_field_t otp_field, uint32_t otp_field_read_offset,
                                    uint32_t *data, size_t data_size,
                                    enum dcsu_rx_msg_response_t *response)
{
    enum dcsu_error_t msg_err;
    uint32_t field_offset;
    uint32_t field_max_size;

    if (data == NULL) {
        FATAL_ERR(DCSU_ERROR_READ_OTP_NULL_DATA);
        return DCSU_ERROR_READ_OTP_NULL_DATA;
    }

    if (response == NULL) {
        FATAL_ERR(DCSU_ERROR_READ_OTP_NULL_RESPONSE);
        return DCSU_ERROR_READ_OTP_NULL_RESPONSE;
    }

    msg_err = dcsu_hal_get_field_offset(otp_field, &field_offset);
    if (msg_err != DCSU_ERROR_NONE) {
        /* Couldn't find field so write failed */
        *response = DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
        return DCSU_ERROR_NONE;
    }

    msg_err = dcsu_hal_get_field_size(otp_field, &field_max_size);
    if (msg_err != DCSU_ERROR_NONE) {
        /* Couldn't find field so write failed */
        *response = DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
        return DCSU_ERROR_NONE;
    }

    if (otp_field_read_offset - field_offset >= field_max_size) {
        *response = DCSU_RX_MSG_RESP_TOO_LARGE_OFFSET_PARAM;
        return DCSU_ERROR_NONE;
    }
    if (otp_field_read_offset - field_offset > field_max_size - data_size) {
        *response = DCSU_RX_MSG_RESP_TOO_LARGE_ACCESS_REQUEST;
        return DCSU_ERROR_NONE;
    }

    return __dcsu_hal_read_write_otp(otp_field_read_offset, data, data_size, false, response);
}

enum dcsu_error_t dcsu_hal_write_zero_count(enum dcsu_otp_field_t otp_field,
                                            uint32_t otp_field_zero_count_field_offset,
                                            uint32_t otp_field_zero_count_start_offset,
                                            size_t data_size, enum dcsu_rx_msg_response_t *response)
{
    enum lcm_error_t lcm_err;
    enum tfm_plat_err_t plat_err;
    enum dcsu_error_t msg_err;
    uint32_t zero_count;
    uint32_t zc_field_size = sizeof(zero_count);
    uint32_t field_offset;
    uint32_t field_max_size;

    if (response == NULL) {
        FATAL_ERR(DCSU_ERROR_WRITE_ZERO_COUNT_NULL_RESPONSE);
        return DCSU_ERROR_WRITE_ZERO_COUNT_NULL_RESPONSE;
    }

    msg_err = dcsu_hal_get_field_offset(otp_field, &field_offset);
    if (msg_err != DCSU_ERROR_NONE) {
        /* Couldn't find field so write failed */
        *response = DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
        return DCSU_ERROR_NONE;
    }

    msg_err = dcsu_hal_get_field_size(otp_field, &field_max_size);
    if (msg_err != DCSU_ERROR_NONE) {
        /* Couldn't find field so write failed */
        *response = DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
        return DCSU_ERROR_NONE;
    }

    if (otp_field_zero_count_start_offset - field_offset >= field_max_size) {
        *response = DCSU_RX_MSG_RESP_TOO_LARGE_OFFSET_PARAM;
        return DCSU_ERROR_NONE;
    }
    if (otp_field_zero_count_start_offset - field_offset > field_max_size - data_size) {
        *response = DCSU_RX_MSG_RESP_TOO_LARGE_ACCESS_REQUEST;
        return DCSU_ERROR_NONE;
    }
    if (otp_field_zero_count_field_offset - field_offset >= field_max_size) {
        *response = DCSU_RX_MSG_RESP_TOO_LARGE_OFFSET_PARAM;
        return DCSU_ERROR_NONE;
    }
    if (otp_field_zero_count_field_offset - field_offset > field_max_size - zc_field_size) {
        *response = DCSU_RX_MSG_RESP_TOO_LARGE_ACCESS_REQUEST;
        return DCSU_ERROR_NONE;
    }

    if (is_otp_clean(otp_field_zero_count_start_offset, data_size)) {
        *response = DCSU_RX_MSG_RESP_RANGE_NOT_INITIALIZED;
        return DCSU_ERROR_NONE;
    }

    if (!is_otp_clean(otp_field_zero_count_field_offset, zc_field_size)) {
        *response = DCSU_RX_MSG_RESP_OTP_ALREADY_WRITTEN;
        return DCSU_ERROR_NONE;
    }

    plat_err = rse_count_zero_bits((uint8_t *)(OTP_BASE_S + otp_field_zero_count_start_offset),
                                   data_size, &zero_count);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        /* Closest response that isn't already used */
        *response = DCSU_RX_MSG_RESP_VERIFY_BLOB_FAILED;
        return DCSU_ERROR_NONE;
    }

    lcm_err = lcm_otp_write(&LCM_DEV_S, otp_field_zero_count_field_offset, zc_field_size,
                            (uint8_t *)&zero_count);
    if (lcm_err != LCM_ERROR_NONE) {
        /* Closest response that isn't already used */
        *response = DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
        return DCSU_ERROR_WRITE_ZERO_COUNT_OTP_WRITE_FAILED;
    }

    plat_err = rse_check_zero_bit_count(
        (uint8_t *)(OTP_BASE_S + otp_field_zero_count_start_offset), data_size,
        *((uint32_t *)(OTP_BASE_S + otp_field_zero_count_field_offset)));
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        /* Closest response that isn't already used */
        *response = DCSU_RX_MSG_RESP_OTP_WRITE_FAILED;
        return DCSU_ERROR_WRITE_ZERO_COUNT_VERIFY_FAILED;
    }

    *response = DCSU_RX_MSG_RESP_SUCCESS;
    return DCSU_ERROR_NONE;
}

uint32_t dcsu_hal_checksum_data(uint32_t *data, uint32_t word_count, uint32_t extra_word)
{
    uint32_t sum = 0;
    uint32_t idx;

    uint32_t word;
    uint8_t *bytes = (uint8_t *)&word;

    if (data == NULL) {
        FATAL_ERR(DCSU_ERROR_CHECKSUM_DATA_NULL_DATA);
        return DCSU_ERROR_CHECKSUM_DATA_NULL_DATA;
    }

    for (idx = 0; idx < word_count; idx++) {
        word = data[idx];
        sum += bytes[0] + bytes[1] + bytes[2] + bytes[3];
    }

    word = extra_word;
    sum += bytes[0] + bytes[1] + bytes[2] + bytes[3];

    sum = sum % ((1 << 14) - 1);

    return sum;
}

enum dcsu_error_t dcsu_hal_complete_import_data(enum dcsu_rx_msg_response_t *response)
{
    if (response == NULL) {
        FATAL_ERR(DCSU_ERROR_COMPLETE_IMPORT_DATA_NULL_RESPONSE);
        return DCSU_ERROR_COMPLETE_IMPORT_DATA_NULL_RESPONSE;
    }

    /* Use no response to delay response to after import verification */
    *response = DCSU_RX_MSG_RESP_SUCCESS;
    return DCSU_ERROR_NONE;
}

enum dcsu_error_t dcsu_hal_cancel_import_data(enum dcsu_rx_msg_response_t *response)
{
    if (response == NULL) {
        FATAL_ERR(DCSU_ERROR_CANCEL_IMPORT_DATA_NULL_RESPONSE);
        return DCSU_ERROR_CANCEL_IMPORT_DATA_NULL_RESPONSE;
    }

    *response = DCSU_RX_MSG_RESP_SUCCESS;
    return 0;
}
