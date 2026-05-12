/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include "rse_otp_area_auth.h"
#include "fatal_error.h"
#include "rse_otp_dev.h"
#include "rse_persistent_data.h"
#include "rse_security_state.h"
#include "crypto_opaque_key_ids.h"
#include "psa/crypto.h"

#define CMAC_SIZE (16U)

#ifdef RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION
static uint8_t cm_security_characterization_auth_buf[
    sizeof(P_RSE_OTP_CM->security_characterization) -
    sizeof(P_RSE_OTP_CM->security_characterization.cm_char_zc)];

_Static_assert(((sizeof(P_RSE_OTP_CM->security_characterization) -
                 sizeof(P_RSE_OTP_CM->security_characterization.cm_char_zc)) * 8U) <=
               RSE_OTP_AREA_ZERO_COUNT_MASK,
               "Security Characterization Parameters zero-count does not fit in packed field");
#endif /* RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION */

_Static_assert(((sizeof(P_RSE_OTP_CM_ROTPK->cm_rotpk_policies) +
                 sizeof(P_RSE_OTP_CM_ROTPK->rotpk)) * 8U) <=
               RSE_OTP_AREA_ZERO_COUNT_MASK,
               "CM ROTPK area zero-count does not fit in packed field");
_Static_assert(((sizeof(P_RSE_OTP_DM_ROTPK->dm_rotpk_policies) +
                 sizeof(P_RSE_OTP_DM_ROTPK->rotpk)) * 8U) <=
               RSE_OTP_AREA_ZERO_COUNT_MASK,
               "DM ROTPK area zero-count does not fit in packed field");

static enum tfm_plat_err_t compute_otp_area_auth_tag(psa_key_id_t key_id,
                                                     const uint8_t *area_data,
                                                     size_t area_data_len,
                                                     uint32_t *tag)
{
    psa_status_t status;
    uint32_t cmac[CMAC_SIZE / sizeof(uint32_t)];
    size_t cmac_len;

    status = psa_mac_compute(mbedtls_svc_key_id_make(0, key_id),
                             PSA_ALG_CMAC, area_data, area_data_len,
                             (uint8_t *)cmac, sizeof(cmac), &cmac_len);
    if ((status != PSA_SUCCESS) || (cmac_len != sizeof(cmac))) {
        FATAL_ERR(TFM_PLAT_ERR_OTP_AREA_AUTH_CMAC_COMPUTE_FAILED);
        return TFM_PLAT_ERR_OTP_AREA_AUTH_CMAC_COMPUTE_FAILED;
    }

    *tag = cmac[0] & RSE_OTP_AREA_AUTH_TAG_MASK;

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_otp_area_auth_pack_zero_count(psa_key_id_t key_id,
                                                      const uint8_t *area_data,
                                                      size_t area_data_len,
                                                      uint32_t zero_count,
                                                      uint32_t *packed_zero_count)
{
    enum tfm_plat_err_t err;
    uint32_t tag;

    if ((key_id == PSA_KEY_ID_NULL) ||
        (area_data == NULL) ||
        (packed_zero_count == NULL)) {
        FATAL_ERR(TFM_PLAT_ERR_OTP_AREA_AUTH_INVALID_INPUT);
        return TFM_PLAT_ERR_OTP_AREA_AUTH_INVALID_INPUT;
    }

    if (zero_count > RSE_OTP_AREA_ZERO_COUNT_MASK) {
        FATAL_ERR(TFM_PLAT_ERR_OTP_AREA_AUTH_ZERO_COUNT_OVERFLOW);
        return TFM_PLAT_ERR_OTP_AREA_AUTH_ZERO_COUNT_OVERFLOW;
    }

    err = compute_otp_area_auth_tag(key_id, area_data, area_data_len, &tag);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    *packed_zero_count = (zero_count << RSE_OTP_AREA_ZERO_COUNT_SHIFT) | tag;

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t rse_otp_area_auth_verify(psa_key_id_t key_id,
                                                    const uint8_t *area_data,
                                                    size_t area_data_len,
                                                    uint32_t packed_zero_count)
{
    enum tfm_plat_err_t err;
    uint32_t computed_tag;
    uint32_t stored_tag;

    err = compute_otp_area_auth_tag(key_id, area_data, area_data_len, &computed_tag);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    stored_tag = packed_zero_count & RSE_OTP_AREA_AUTH_TAG_MASK;
    if (computed_tag != stored_tag) {
        FATAL_ERR(TFM_PLAT_ERR_OTP_AREA_AUTH_TAG_MISMATCH);
        return TFM_PLAT_ERR_OTP_AREA_AUTH_TAG_MISMATCH;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_otp_area_auth_verify_current_areas(void)
{
    enum tfm_plat_err_t err;
    bool use_test_rotpks;

    err = rse_should_use_test_rotpks(&use_test_rotpks);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    if (!use_test_rotpks) {
        err = rse_otp_area_auth_verify(PSA_OPAQUE_KEY_ID_CM_OTP_AREA_AUTHENTICATION_KEY,
                                       (const uint8_t *)&P_RSE_OTP_CM_ROTPK->cm_rotpk_policies,
                                       sizeof(*P_RSE_OTP_CM_ROTPK) -
                                           sizeof(P_RSE_OTP_CM_ROTPK->zero_count),
                                       P_RSE_OTP_CM_ROTPK->zero_count);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            FATAL_ERR(TFM_PLAT_ERR_OTP_INIT_CM_ROTPK_AUTH_TAG_ERR);
            return TFM_PLAT_ERR_OTP_INIT_CM_ROTPK_AUTH_TAG_ERR;
        }


        if (IS_RSE_OTP_AREA_VALID(DM_ROTPK) && (P_RSE_OTP_DM_ROTPK->zero_count != 0)) {
            err = rse_otp_area_auth_verify(PSA_OPAQUE_KEY_ID_DM_OTP_AREA_AUTHENTICATION_KEY,
                                           (const uint8_t *)&P_RSE_OTP_DM_ROTPK->dm_rotpk_policies,
                                           sizeof(*P_RSE_OTP_DM_ROTPK) -
                                               sizeof(P_RSE_OTP_DM_ROTPK->zero_count),
                                           P_RSE_OTP_DM_ROTPK->zero_count);
            if (err != TFM_PLAT_ERR_SUCCESS) {
                FATAL_ERR(TFM_PLAT_ERR_OTP_INIT_DM_ROTPK_AUTH_TAG_ERR);
                return TFM_PLAT_ERR_OTP_INIT_DM_ROTPK_AUTH_TAG_ERR;
            }
        }
    }

#ifdef RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION
    if (IS_RSE_OTP_AREA_VALID(CM) &&
        (P_RSE_OTP_CM->security_characterization.cm_char_zc != 0)) {
        memcpy(cm_security_characterization_auth_buf,
               (const void *)(OTP_BASE_S + cm_area_info.offset +
                   offsetof(struct rse_otp_cm_area_t,
                            security_characterization.cm_char_zc) + sizeof(uint32_t)),
               sizeof(cm_security_characterization_auth_buf));

        err = rse_otp_area_auth_verify(PSA_OPAQUE_KEY_ID_CM_OTP_AREA_AUTHENTICATION_KEY,
                                       cm_security_characterization_auth_buf,
                                       sizeof(cm_security_characterization_auth_buf),
                                       P_RSE_OTP_CM->security_characterization.cm_char_zc);
        if (err != TFM_PLAT_ERR_SUCCESS) {
            FATAL_ERR(TFM_PLAT_ERR_OTP_INIT_CM_SECURITY_CHARACTERIZATION_AUTH_TAG_ERR);
            return TFM_PLAT_ERR_OTP_INIT_CM_SECURITY_CHARACTERIZATION_AUTH_TAG_ERR;
        }
    }
#endif /* RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION */

    return TFM_PLAT_ERR_SUCCESS;
}
