/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */


#include <stddef.h>

#include "test_state_transitions.h"

#include "cc3xx_drv.h"
#include "device_definition.h"
#include "psa/crypto.h"
#include "region_defs.h"
#include "rse_otp_dev.h"
#include "tfm_plat_otp.h"
#include "rse_otp_layout.h"
#include "rse_zero_count_regions.h"
#include "tfm_hal_platform.h"

#if RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG == 256
#define RSE_TEST_BL1_MAIN_HASH_PSA_ALG PSA_ALG_SHA_256
#elif RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG == 384
#define RSE_TEST_BL1_MAIN_HASH_PSA_ALG PSA_ALG_SHA_384
#elif RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG == 512
#define RSE_TEST_BL1_MAIN_HASH_PSA_ALG PSA_ALG_SHA_512
#else
#error Unsupported RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG
#endif

void rse_test_virgin_to_tci_or_pci(struct test_result_t *ret)
{
    enum lcm_tp_mode_t tp_mode;
    enum lcm_error_t lcm_err;

    tp_mode = RSE_TESTS_TP_MODE;

    printf_set_color(MAGENTA);
    TEST_LOG("Entering %s mode\r\n", tp_mode == LCM_TP_MODE_PCI ? "PCI" : "TCI");
    printf_set_color(DEFAULT);

    lcm_err = lcm_set_tp_mode(&LCM_DEV_S, tp_mode);
    if (lcm_err != LCM_ERROR_NONE) {
        TEST_FAIL("LCM TP mode set failed");
        return;
    }

    tfm_hal_system_reset(TFM_PLAT_SWSYN_DEFAULT);

    ret->val = TEST_PASSED;
    return;
}

void rse_test_cm_sp_enable(struct test_result_t *ret)
{
    enum lcm_error_t lcm_err;

    lcm_err = lcm_set_sp_enabled(&LCM_DEV_S);
    if (lcm_err != LCM_ERROR_NONE) {
        TEST_FAIL("LCM CM SP mode enable failed");
        return;
    }

    ret->val = TEST_PASSED;
    return;
}

static enum tfm_plat_err_t setup_otp_area_infos(void)
{
    enum lcm_error_t lcm_err;
    uint16_t offset = 0;

    offset += sizeof(struct rse_otp_header_area_t);
    struct rse_otp_area_info_t cm_area_info = { .offset = offset,
                                                .size = sizeof(struct rse_otp_cm_area_t) };
    lcm_err = lcm_otp_write(&LCM_DEV_S, offsetof(struct rse_otp_header_area_t, cm_area_info),
                            sizeof(cm_area_info), (uint8_t *)&cm_area_info);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    offset += sizeof(struct rse_otp_cm_area_t);
    struct rse_otp_area_info_t bl1_patch_area_info = {
        .offset = offset,
        .size = sizeof(struct rse_otp_bl1_patch_area_t),
    };
    lcm_err = lcm_otp_write(&LCM_DEV_S, offsetof(struct rse_otp_header_area_t, bl1_patch_area_info),
                            sizeof(bl1_patch_area_info), (uint8_t *)&bl1_patch_area_info);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    struct rse_otp_area_info_t soc_area_info = { .offset = RSE_OTP_SIZE -
                                                           sizeof(struct rse_otp_soc_area_t),
                                                 .size = sizeof(struct rse_otp_soc_area_t) };
    lcm_err = lcm_otp_write(&LCM_DEV_S, offsetof(struct rse_otp_header_area_t, soc_area_info),
                            sizeof(soc_area_info), (uint8_t *)&soc_area_info);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

#ifndef OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE
    offset += sizeof(struct rse_otp_bl1_patch_area_t);
    struct rse_otp_area_info_t dm_area_info = { .offset = offset,
                                                .size = sizeof(struct rse_otp_dm_area_t) };
    lcm_err = lcm_otp_write(&LCM_DEV_S, offsetof(struct rse_otp_header_area_t, dm_area_info),
                            sizeof(dm_area_info), (uint8_t *)&dm_area_info);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    offset += sizeof(struct rse_otp_dm_area_t);
    struct rse_otp_area_info_t dynamic_area_info = { .offset = offset,
                                                     .size = soc_area_info.offset - offset };
    lcm_err = lcm_otp_write(&LCM_DEV_S, offsetof(struct rse_otp_header_area_t, dynamic_area_info),
                            sizeof(dynamic_area_info), (uint8_t *)&dynamic_area_info);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
#endif /* OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE */

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t setup_bl1_patch_area(void)
{
    struct rse_otp_bl1_patch_area_t bl1_patch_area = {0};
    enum lcm_error_t lcm_err;
    psa_status_t status;
    size_t hash_size;
    uint32_t bl1_patch_area_offset;

    bl1_patch_area_offset = sizeof(struct rse_otp_header_area_t) +
                            sizeof(struct rse_otp_cm_area_t);

    status = psa_hash_compute(RSE_TEST_BL1_MAIN_HASH_PSA_ALG,
                              (const uint8_t *)BL1_MAIN_CODE_START,
                              BL1_MAIN_ROM_SIZE,
                              bl1_patch_area.bl1_main_hash,
                              sizeof(bl1_patch_area.bl1_main_hash),
                              &hash_size);
    if (status != PSA_SUCCESS || hash_size != sizeof(bl1_patch_area.bl1_main_hash)) {
        return (enum tfm_plat_err_t)status;
    }

    lcm_err = lcm_otp_write(&LCM_DEV_S,
                            bl1_patch_area_offset,
                            sizeof(bl1_patch_area),
                            (uint8_t *)&bl1_patch_area);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t write_zero_count(enum zero_count_regions_t region)
{
    return rse_zc_region_write_zero_count(region);
}

static enum tfm_plat_err_t write_cm_to_dm_zero_counts(void)
{
    enum tfm_plat_err_t err;

    err = write_zero_count(ZC_OTP_HEADER_CM_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = write_zero_count(ZC_OTP_CM_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifdef RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION
    err = write_zero_count(ZC_OTP_CM_SECURITY_CHARACTERIZATION);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION */

    err = write_zero_count(ZC_OTP_CM_ROTPK_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = write_zero_count(ZC_OTP_HEADER_BL1_PATCH_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = write_zero_count(ZC_OTP_BL1_PATCH_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = write_zero_count(ZC_OTP_HEADER_SOC_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

#ifndef OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE
    err = write_zero_count(ZC_OTP_HEADER_DM_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = write_zero_count(ZC_OTP_HEADER_DYNAMIC_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE */

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t write_dm_to_se_zero_counts(void)
{
    enum tfm_plat_err_t err;

#ifdef OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE
    err = write_zero_count(ZC_OTP_HEADER_DM_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = write_zero_count(ZC_OTP_HEADER_DYNAMIC_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }
#endif /* OTP_CONFIG_DM_SETS_DM_AND_DYNAMIC_AREA_SIZE */

    err = write_zero_count(ZC_OTP_DM_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    err = write_zero_count(ZC_OTP_DM_ROTPK_AREA);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        return err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

void rse_test_cm_to_dm(struct test_result_t *ret)
{
    enum tfm_plat_err_t plat_err;
    enum lcm_error_t lcm_err;

    plat_err = setup_otp_area_infos();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        TEST_FAIL("Setup OTP area info failed");
        return;
    }

    plat_err = setup_bl1_patch_area();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        TEST_FAIL("Setup BL1 patch area failed");
        return;
    }

    plat_err = write_cm_to_dm_zero_counts();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        TEST_FAIL("Writing CM to DM zero counts failed");
        return;
    }

    lcm_err = lcm_set_lcs(&LCM_DEV_S, LCM_LCS_DM, 0);
    if (lcm_err != LCM_ERROR_NONE) {
        TEST_FAIL("LCM CM to DM transition failed");
        return;
    }

    tfm_hal_system_reset(TFM_PLAT_SWSYN_DEFAULT);

    ret->val = TEST_PASSED;
    return;
}

void rse_test_dm_sp_enable(struct test_result_t *ret)
{
    enum lcm_error_t lcm_err;

    lcm_err = lcm_set_sp_enabled(&LCM_DEV_S);
    if (lcm_err != LCM_ERROR_NONE) {
        TEST_FAIL("LCM DM SP mode enable failed");
        return;
    }

    ret->val = TEST_PASSED;
    return;
}

void rse_test_dm_to_se(struct test_result_t *ret)
{
    enum tfm_plat_err_t plat_err;
    enum lcm_error_t lcm_err;

    plat_err = write_dm_to_se_zero_counts();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        TEST_FAIL("Writing DM to SE zero counts failed");
        return;
    }

    lcm_err = lcm_set_lcs(&LCM_DEV_S, LCM_LCS_SE, 0);
    if (lcm_err != LCM_ERROR_NONE) {
        TEST_FAIL("LCM DM to SE transition failed");
        return;
    }

    tfm_hal_system_reset(TFM_PLAT_SWSYN_DEFAULT);

    ret->val = TEST_PASSED;
    return;
}

void rse_test_se_to_rma(struct test_result_t *ret)
{
    enum lcm_error_t lcm_err;

    lcm_err = lcm_set_lcs(&LCM_DEV_S, LCM_LCS_RMA, 0);
    if (lcm_err != LCM_ERROR_NONE) {
        TEST_FAIL("LCM SE to RMA transition failed");
        return;
    }

    tfm_hal_system_reset(TFM_PLAT_SWSYN_DEFAULT);

    ret->val = TEST_PASSED;
    return;
}
