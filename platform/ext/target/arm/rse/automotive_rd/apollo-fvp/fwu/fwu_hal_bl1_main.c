/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "Driver_Flash.h"
#include "fatal_error.h"
#include "fih.h"
#include "flash_layout.h"
#include "fwu_private_metadata.h"
#include "image_layout_bl1_main.h"
#include "psa/error.h"
#include "psa/update.h"
#include "tfm_plat_nv_counters.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IMAGE_ID_INVALID    (0xFFFF)

extern ARM_DRIVER_FLASH FLASH_DEV_NAME;

static fih_ret bl1_main_get_bl2_security_cnt(uint8_t bank_index,
                                             fih_int *security_cnt)
{
    uint32_t image_offset, sec_cnt_offset, security_cnt_soft;
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    if (security_cnt == NULL) {
        FIH_RET(FIH_FAILURE);
    }

    if (FIH_COND_CHECK_SAFE_ENTER((bank_index != FWU_BANK_0) &&
                                  (bank_index != FWU_BANK_1))) {
        FIH_RET(FIH_FAILURE);
    }

    image_offset = (bank_index == FWU_BANK_0) ?
                   FLASH_AREA_0_OFFSET : FLASH_AREA_1_OFFSET;

    sec_cnt_offset = image_offset +
                     offsetof(struct bl1_main_image_t,
                              protected_values.security_counter);

    /* Retain the fail-safe initialization if a fault skips this assignment. */
    /* cppcheck-suppress redundantAssignment */
    fih_rc = fih_ret_encode_zero_equality(
            FLASH_DEV_NAME.ReadData(sec_cnt_offset, &security_cnt_soft,
                                    sizeof(security_cnt_soft)) -
            (int)sizeof(security_cnt_soft));
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        FIH_RET(FIH_FAILURE);
    }

    *security_cnt = fih_int_encode(security_cnt_soft);

    FIH_RET(FIH_SUCCESS);
}

static psa_status_t bl1_main_update_bl2_security_counter(uint8_t bank_index)
{
    fih_int security_cnt;
    uint32_t existing_cnt = 0;
    enum tfm_plat_err_t err;
    FIH_DECLARE(fih_rc, FIH_FAILURE);

    FIH_CALL(bl1_main_get_bl2_security_cnt, fih_rc, bank_index, &security_cnt);
    if (FIH_NOT_EQ(fih_rc, FIH_SUCCESS)) {
        FATAL_ERR(PSA_ERROR_STORAGE_FAILURE);
        return PSA_ERROR_STORAGE_FAILURE;
    }

    err = tfm_plat_read_nv_counter(PLAT_NV_COUNTER_BL1_0,
                                   sizeof(existing_cnt),
                                   (uint8_t *)&existing_cnt);
    if (err != TFM_PLAT_ERR_SUCCESS) {
        FATAL_ERR(PSA_ERROR_STORAGE_FAILURE);
        return PSA_ERROR_STORAGE_FAILURE;
    }

    if (FIH_COND_CHECK_SAFE_SKIP(
            (uint32_t)fih_int_decode(security_cnt) > existing_cnt)) {
        err = tfm_plat_set_nv_counter(PLAT_NV_COUNTER_BL1_0,
                                      (uint32_t)fih_int_decode(security_cnt));
        if (err != TFM_PLAT_ERR_SUCCESS) {
            FATAL_ERR(PSA_ERROR_STORAGE_FAILURE);
            return PSA_ERROR_STORAGE_FAILURE;
        }
    }

    return PSA_SUCCESS;
}

uint32_t bl1_main_select_image(void)
{
    struct fwu_private_metadata private_metadata = {0};
    bool is_transition = false;
    psa_status_t status;
    uint8_t bl2_state;

    status = fwu_private_metadata_init();
    if (status != PSA_SUCCESS) {
        FIH_PANIC;
    }

    status = fwu_private_metadata_read(&private_metadata);
    if (status != PSA_SUCCESS) {
        FIH_PANIC;
    }

    bl2_state = private_metadata.fwu_image_state[FWU_COMPONENT_INDEX_BL2];

    if (FIH_COND_CHECK_SAFE_ENTER(bl2_state == PSA_FWU_STAGED)) {
        /*
         * Transition TF-M BL2 to PSA_FWU_TRIAL
         * only if the current state is PSA_FWU_STAGED
         */
        private_metadata.fwu_image_state[FWU_COMPONENT_INDEX_BL2] = PSA_FWU_TRIAL;
        is_transition = true;
    } else if (FIH_COND_CHECK_SAFE_ENTER(bl2_state == PSA_FWU_TRIAL)) {
        private_metadata.boot_index ^= 1;
        private_metadata.fwu_image_state[FWU_COMPONENT_INDEX_BL2] = PSA_FWU_READY;
        is_transition = true;
    } else if (FIH_COND_CHECK_SAFE_ENTER(bl2_state == PSA_FWU_UPDATED)) {
        status = bl1_main_update_bl2_security_counter(private_metadata.boot_index);
        if (status != PSA_SUCCESS) {
            FIH_PANIC;
        }
        private_metadata.fwu_image_state[FWU_COMPONENT_INDEX_BL2] = PSA_FWU_READY;
        is_transition = true;
    } else if (FIH_COND_CHECK_SAFE_ENTER(bl2_state != PSA_FWU_READY)) {
        private_metadata.fwu_image_state[FWU_COMPONENT_INDEX_BL2] = PSA_FWU_READY;
        is_transition = true;
    }

    if (is_transition) {
        status = fwu_private_metadata_write(&private_metadata);
        if (status != PSA_SUCCESS) {
            FIH_PANIC;
        }
    }

    return private_metadata.boot_index;
}

uint32_t bl1_main_rollback_image(void)
{
    struct fwu_private_metadata private_metadata = {0};
    psa_status_t status;

    status = fwu_private_metadata_read(&private_metadata);
    if (status != PSA_SUCCESS) {
        FIH_PANIC;
    }

    if (private_metadata.fwu_image_state[FWU_COMPONENT_INDEX_BL2] != PSA_FWU_TRIAL) {
        FIH_PANIC;
    }

    /* Roll back and reset BL2 state to READY */
    private_metadata.boot_index ^= 1;
    private_metadata.fwu_image_state[FWU_COMPONENT_INDEX_BL2] = PSA_FWU_READY;
    status = fwu_private_metadata_write(&private_metadata);
    if (status != PSA_SUCCESS) {
        FIH_PANIC;
    }

    return private_metadata.boot_index;
}
