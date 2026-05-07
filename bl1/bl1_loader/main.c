/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "rse_debug.h"
#include "device_definition.h"
#include "dma350_ch_drv.h"
#include "dma350_regdef.h"
#include "fatal_error.h"
#include "platform_base_address.h"
#include "platform_regs.h"
#include "rse_otp_dev.h"
#include "rse_persistent_data.h"
#include "rse_postcodes.h"
#include "rse_sam_config.h"
#include "rse_security_state.h"
#include "rse_zero_count_regions.h"
#include "tfm_hal_device_header.h"
#include "tfm_log.h"
#include "uart_stdout.h"
#include "psa/crypto.h"
#include "bl1_main_hash_rom.h"
#include "bl1_log.h"
#include "lfsr_delay.h"
#include "lcm_drv.h"
#include "boot_hal.h"

#ifndef RSE_BL1_PATCH_ZC_REGION
#define RSE_BL1_PATCH_ZC_REGION ZC_OTP_BL1_PATCH_AREA
#endif

#ifdef RSE_ENABLE_BRINGUP_HELPERS
#include "rse_bringup_helpers.h"
#include "region_defs.h"
#endif

/* device_status[31:17] contains permanent disable error code */
#define RSE_OTP_DEVICE_STATUS_ERROR_SHIFT 17
#define RSE_OTP_DEVICE_STATUS_ERROR_MASK (0x7FFFu << RSE_OTP_DEVICE_STATUS_ERROR_SHIFT)
#define CMSDK_SECRESPCFG_BUS_ERR_MASK   (1UL)

#define REG32(addr) (*(volatile uint32_t *)(addr))

#if RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG == 256
#define RSE_BL1_MAIN_HASH_PSA_ALG PSA_ALG_SHA_256
#elif RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG == 384
#define RSE_BL1_MAIN_HASH_PSA_ALG PSA_ALG_SHA_384
#elif RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG == 512
#define RSE_BL1_MAIN_HASH_PSA_ALG PSA_ALG_SHA_512
#else
#error Unsupported RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG
#endif

#define DMA350_CH_REG(channel_idx, reg) \
    REG32(DMA_350_BASE_S + 0x1000 + 0x100 * (channel_idx) + offsetof(DMACH_TypeDef, reg))

/*!
 * \brief Chain-loading the next image in the boot sequence.
 *
 * This function calls the Reset_Handler of the next image in the boot sequence,
 * usually it is the secure firmware. Before passing the execution to next image
 * there is conditional rule to remove the secrets from the memory. This must be
 * done if the following conditions are satisfied:
 *  - Memory is shared between SW components at different stages of the trusted
 *    boot process.
 *  - There are secrets in the memory: KDF parameter, symmetric key,
 *    manufacturer sensitive code/data, etc.
 */

__WEAK __attribute__((naked)) void boot_jump_to_next_image(uint32_t reset_handler_addr)
{
    __ASM volatile(
#if !defined(__ICCARM__)
        ".syntax unified                 \n"
#endif
        "mov     r7, r0                  \n"
        "movs    r0, #0                  \n" /* Clear registers: R0-R12, */
        "mov     r1, r0                  \n" /* except R7 */
        "mov     r2, r0                  \n"
        "mov     r3, r0                  \n"
        "mov     r4, r0                  \n"
        "mov     r5, r0                  \n"
        "mov     r6, r0                  \n"
        "mov     r8, r0                  \n"
        "mov     r9, r0                  \n"
        "mov     r10, r0                 \n"
        "mov     r11, r0                 \n"
        "mov     r12, r0                 \n"
        "mov     lr,  r0                 \n"
        "bx      r7                      \n" /* Jump to Reset_handler */
    );
}

static void wait_for_vm_erase_to_finish_and_enable_cache(void)
{
    /* Wait for the startup DMA erase of VM0/VM1 to complete before use. */
    uint32_t dma_channel_amount =
        ((*(volatile uint32_t *)(DMA_350_BASE_S + 0xfb0) >> 4) & 0xF) + 1;

    for (uint32_t idx = 0; idx < dma_channel_amount; idx++) {
        while ((DMA350_CH_REG(idx, CH_CMD) & DMA350_CH_CMD_ENABLECMD) != 0) {}
    }

    SCB_EnableICache();
    SCB_EnableDCache();
}

void boot_platform_start_next_image(struct boot_arm_vector_table *vt)
{
    /* Clang at O0 stores variables on the stack with SP-relative addressing. */
    static struct boot_arm_vector_table *vt_cpy;

    vt_cpy = vt;
#if defined(__ARM_ARCH_8M_MAIN__) || defined(__ARM_ARCH_8M_BASE__) \
 || defined(__ARM_ARCH_8_1M_MAIN__)
    __set_MSPLIM(0);
#endif

    __set_MSP(vt_cpy->msp);
    __DSB();
    __ISB();

    boot_jump_to_next_image(vt_cpy->reset);
}

static void bl1_loader_panic(void)
{
    while (1) {
        __NOP();
    }
}

static enum lcm_lcs_t bl1_loader_lcs = LCM_LCS_INVALID;
static uint8_t bl1_main_hash[RSE_OTP_CONFIG_BL1_MAIN_HASH_SIZE];
extern volatile uint32_t bl1_loader_lfsr_delay_seed;
#ifdef RSE_OTP_HAS_BL1_MAIN_HASH
static uint32_t hash_sram_area[RSE_OTP_CONFIG_BL1_MAIN_HASH_SIZE / sizeof(uint32_t)];
#endif

struct bl1_main_hash_desc_t {
    const uint8_t *ptr;
    size_t size;
    const char *name;
    enum tfm_plat_err_t size_mismatch_err;
    enum tfm_plat_err_t mismatch_err;
};

struct rse_bl1_patch_t {
    uint32_t offset;
    uint32_t size;
    uint8_t data[];
};

static bool read_patch_header_from_buf(volatile const uint8_t *buf,
                                       size_t len,
                                       size_t offset,
                                       struct rse_bl1_patch_t *patch)
{
    if (offset + offsetof(struct rse_bl1_patch_t, data) > len) {
        return false;
    }

    memcpy(patch, (const uint8_t *)buf + offset, offsetof(struct rse_bl1_patch_t, data));
    return true;
}

static enum tfm_plat_err_t apply_bl1_patches(void)
{
    volatile const struct rse_otp_bl1_patch_area_t *patch_area = P_RSE_OTP_BL1_PATCH;
    volatile const uint8_t *data;
    size_t remaining, cursor;
    struct rse_bl1_patch_t patch;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_APPLY_PATCHES);

    if (!P_RSE_OTP_BL1_PATCH_IS_VALID) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_AREA_INFO_INVALID);
        return TFM_PLAT_ERR_BL1_LOADER_PATCH_AREA_INFO_INVALID;
    }

    data = patch_area->patch_data;
    remaining = patch_area->patch_size;

    if (remaining == 0) {
        EXTRA_BL1_LOG_INFO("BL1_loader: no BL1 patches\n");
        return TFM_PLAT_ERR_SUCCESS;
    }

    if (remaining > sizeof(patch_area->patch_data)) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_SIZE_TOO_LARGE);
        return TFM_PLAT_ERR_BL1_LOADER_PATCH_SIZE_TOO_LARGE;
    }

    cursor = 0;
    while (cursor < remaining) {
        if (!read_patch_header_from_buf(data, remaining, cursor, &patch)) {
            FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_HEADER_TRUNCATED);
            return TFM_PLAT_ERR_BL1_LOADER_PATCH_HEADER_TRUNCATED;
        }
        cursor += offsetof(struct rse_bl1_patch_t, data);

        if (patch.size == 0) {
            FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_SIZE_ZERO);
            return TFM_PLAT_ERR_BL1_LOADER_PATCH_SIZE_ZERO;
        }

        if (patch.offset > BL1_MAIN_ROM_SIZE || patch.size > BL1_MAIN_ROM_SIZE ||
            (patch.offset + patch.size) > BL1_MAIN_ROM_SIZE) {
            FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_OUT_OF_RANGE);
            return TFM_PLAT_ERR_BL1_LOADER_PATCH_OUT_OF_RANGE;
        }

        if (cursor + patch.size > remaining) {
            FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_DATA_TRUNCATED);
            return TFM_PLAT_ERR_BL1_LOADER_PATCH_DATA_TRUNCATED;
        }

        assert(cursor + patch.size <= sizeof(patch_area->patch_data));

        memcpy((uint8_t *)BL1_MAIN_CODE_START + patch.offset,
               (const uint8_t *)data + cursor,
               patch.size);
        cursor += patch.size;
    }

    EXTRA_BL1_LOG_INFO("BL1_loader: BL1 patches applied\n");
    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t get_hash_cm(struct bl1_main_hash_desc_t *expected_hash)
{
    expected_hash->ptr = bl1_main_hash_rom;
    expected_hash->size = bl1_main_hash_rom_len;
    expected_hash->name = "CM";
    expected_hash->size_mismatch_err = TFM_PLAT_ERR_BL1_LOADER_CM_HASH_REFERENCE_SIZE_MISMATCH;
    expected_hash->mismatch_err = TFM_PLAT_ERR_BL1_LOADER_CM_HASH_MISMATCH;

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t get_hash_non_cm(struct bl1_main_hash_desc_t *expected_hash)
{
    enum lcm_error_t lcm_err;
    uint8_t *expected_hash_ptr = (uint8_t *)hash_sram_area;
    const struct rse_otp_area_info_t expected_hash_area_info = rse_get_bl1_main_hash_area_info();
    size_t expected_hash_size = expected_hash_area_info.size;

    EXTRA_BL1_LOG_INFO("BL1_loader: bl1_main_hash area valid=%d offset=0x%08x size=0x%08x\n",
                       (int)rse_bl1_main_hash_area_is_valid(),
                       (unsigned)expected_hash_area_info.offset,
                       (unsigned)expected_hash_area_info.size);

    if (!rse_bl1_main_hash_area_is_valid()) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_AREA_INFO_INVALID);
        return TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_AREA_INFO_INVALID;
    }

    if (expected_hash_size > sizeof(hash_sram_area)) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_HASH_TOO_LARGE);
        return TFM_PLAT_ERR_BL1_LOADER_HASH_TOO_LARGE;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_READ_NON_CM_HASH);

    lcm_err = lcm_otp_read(&LCM_DEV_S, expected_hash_area_info.offset,
                           expected_hash_size, expected_hash_ptr);
    if (lcm_err != LCM_ERROR_NONE) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_READ_FAILED);
        return TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_READ_FAILED;
    }

    expected_hash->ptr = expected_hash_ptr;
    expected_hash->size = expected_hash_size;
    expected_hash->name = "non-CM";
    expected_hash->size_mismatch_err = TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_SIZE_MISMATCH;
    expected_hash->mismatch_err = TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_MISMATCH;

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t get_hash(enum lcm_lcs_t lcs,
                                    struct bl1_main_hash_desc_t *expected_hash)
{
    if (lcs == LCM_LCS_CM) {
        return get_hash_cm(expected_hash);
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_GET_HASH);

    return get_hash_non_cm(expected_hash);
}

static enum tfm_plat_err_t compare_hash(const uint8_t *computed_hash,
                                        size_t computed_hash_size,
                                        const struct bl1_main_hash_desc_t *expected_hash)
{
    if (computed_hash_size != expected_hash->size) {
        FATAL_ERR(expected_hash->size_mismatch_err);
        return expected_hash->size_mismatch_err;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_COMPARE_HASH);

    if (memcmp(computed_hash, expected_hash->ptr, expected_hash->size) != 0) {
        FATAL_ERR(expected_hash->mismatch_err);
        return expected_hash->mismatch_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t verify_bl1_main(void)
{
    enum tfm_plat_err_t plat_err;
    psa_status_t status;
    size_t actual_hash_size;
    uint32_t bl1_main_patch_version = 0;
    const enum lcm_lcs_t lcs = bl1_loader_lcs;
    struct bl1_main_hash_desc_t expected_hash;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_VERIFY_BL1_MAIN);
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_HASH_COMPUTE);

    status = psa_hash_compute(RSE_BL1_MAIN_HASH_PSA_ALG,
                              (const uint8_t *)BL1_MAIN_CODE_START,
                              BL1_MAIN_ROM_SIZE,
                              bl1_main_hash,
                              sizeof(bl1_main_hash),
                              &actual_hash_size);
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_HASH_COMPUTE_FAILED);
        return TFM_PLAT_ERR_BL1_LOADER_HASH_COMPUTE_FAILED;
    }

    if (actual_hash_size != sizeof(bl1_main_hash)) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_HASH_SIZE_MISMATCH);
        return TFM_PLAT_ERR_BL1_LOADER_HASH_SIZE_MISMATCH;
    }

    plat_err = get_hash(lcs, &expected_hash);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    plat_err = compare_hash(bl1_main_hash, sizeof(bl1_main_hash), &expected_hash);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }
    rse_set_major_postcode(RSE_MAJOR_POSTCODE_BL1_MAIN_HASH_CHECK_COMPLETE);

    EXTRA_BL1_LOG_INFO("BL1_loader: BL1 main hash verified\n");

    if (lcs != LCM_LCS_CM) {
        if (!P_RSE_OTP_BL1_PATCH_IS_VALID) {
            FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_AREA_INFO_INVALID);
            return TFM_PLAT_ERR_BL1_LOADER_PATCH_AREA_INFO_INVALID;
        }

        bl1_main_patch_version = P_RSE_OTP_BL1_PATCH->patch_version;
    }

    memcpy(RSE_PERSISTENT_DATA->bl1_data.bl1_main_hash,
           bl1_main_hash, sizeof(bl1_main_hash));
    RSE_PERSISTENT_DATA->bl1_data.bl1_main_patch_version = bl1_main_patch_version;

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t copy_bl1_main_image(void)
{
    if (BL1_MAIN_ROM_SIZE > BL1_MAIN_CODE_SIZE) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_IMAGE_TOO_LARGE);
        return TFM_PLAT_ERR_BL1_LOADER_IMAGE_TOO_LARGE;
    }

    rse_set_major_postcode(RSE_MAJOR_POSTCODE_BL1_MAIN_LOAD_START);
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_COPY_BL1_MAIN);
    memcpy((void *)BL1_MAIN_CODE_START, (const void *)BL1_MAIN_ROM_ADDR, BL1_MAIN_ROM_SIZE);
    rse_set_major_postcode(RSE_MAJOR_POSTCODE_BL1_MAIN_LOAD_COMPLETE);

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t bl1_loader_prepare_bl1_main(void)
{
    enum tfm_plat_err_t plat_err;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_PREPARE_BL1_MAIN);

    plat_err = copy_bl1_main_image();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    if (bl1_loader_lcs == LCM_LCS_CM) {
        plat_err = verify_bl1_main();
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }
    } else {
        enum tfm_plat_err_t zc_err;

        bl1_patch_area_info = P_RSE_OTP_HEADER->bl1_patch_area_info;
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_PATCH_ZERO_COUNT_CHECK);
        zc_err = rse_zc_region_check_zero_count(RSE_BL1_PATCH_ZC_REGION, false);
        if (zc_err != TFM_PLAT_ERR_SUCCESS) {
            FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_ZERO_COUNT_CHECK_FAILED);
            return TFM_PLAT_ERR_BL1_LOADER_PATCH_ZERO_COUNT_CHECK_FAILED;
        }
        EXTRA_BL1_LOG_INFO("BL1_loader: BL1 patch area zero-count OK\n");

        plat_err = apply_bl1_patches();
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }

        plat_err = verify_bl1_main();
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }
    }

    return TFM_PLAT_ERR_SUCCESS;

}

static enum tfm_plat_err_t bl1_loader_platform_init(void)
{
    enum lcm_error_t lcm_err;
    enum lcm_lcs_t lcs;
    enum lcm_tp_mode_t tp_mode;
    enum lcm_bool_t sp_enable;
    enum rse_sam_init_setup_t sam_setup_mode;
#ifdef PLATFORM_PSA_ADAC_SECURE_DEBUG
    enum tfm_plat_err_t plat_err;
#endif /* PLATFORM_PSA_ADAC_SECURE_DEBUG */
    uint32_t sam_err;
    uint32_t delay_seed;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_PLATFORM_INIT);

    /* Enable system reset requests for CPU0 during early boot. */
    struct rse_sysctrl_t *rse_sysctrl = (void *)RSE_SYSCTRL_BASE_S;
    rse_sysctrl->reset_mask |= (1U << 8U);

    /* Raise a bus error on security violations instead of RAZ/WI. */
    struct rse_sacfg_t *sacfg = (struct rse_sacfg_t *)RSE_SACFG_BASE_S;
    sacfg->secrespcfg |= CMSDK_SECRESPCFG_BUS_ERR_MASK;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_VM_ERASE_WAIT);
    wait_for_vm_erase_to_finish_and_enable_cache();

#ifdef RSE_ENABLE_BRINGUP_HELPERS
    bool secure_state = true;
    enum tfm_plat_err_t plat_err;

    plat_err = rse_is_in_secure_state(&secure_state);
    if ((plat_err == TFM_PLAT_ERR_SUCCESS) && !secure_state) {
        rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_BRINGUP_HELPERS);
        rse_run_bringup_helpers_if_requested();
    }
#endif /* RSE_ENABLE_BRINGUP_HELPERS */

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_PERSISTENT_DATA_SETUP);
    rse_setup_persistent_data();
    delay_seed = bl1_loader_lfsr_delay_seed;
    lfsr_delay_seed((const uint8_t *)&delay_seed, sizeof(delay_seed));
    RSE_PERSISTENT_DATA->bl1_data.bl1_main_patch_version = 0;

    /* Initialize LCM and verify permanent disable status. */
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_LCM_INIT);
    lcm_err = lcm_init(&LCM_DEV_S);
    if (lcm_err != LCM_ERROR_NONE) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_LCM_INIT_FAILED);
        return TFM_PLAT_ERR_BL1_LOADER_LCM_INIT_FAILED;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_DEVICE_STATUS_CHECK);
    if ((P_RSE_OTP_HEADER->device_status & RSE_OTP_DEVICE_STATUS_ERROR_MASK) != 0) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_DEVICE_STATUS_INVALID);
        return TFM_PLAT_ERR_BL1_LOADER_DEVICE_STATUS_INVALID;
    }

#ifdef PLATFORM_PSA_ADAC_SECURE_DEBUG
    /* Enable RSE debug if required */
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_EARLY_DEBUG_INIT);
    plat_err = handle_early_rse_debug_req();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_DEBUG_INIT_FAILED);
        return TFM_PLAT_ERR_BL1_LOADER_DEBUG_INIT_FAILED;
    }
#endif /* PLATFORM_PSA_ADAC_SECURE_DEBUG */

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_GET_TP_MODE);
    lcm_err = lcm_get_tp_mode(&LCM_DEV_S, &tp_mode);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
    if (tp_mode == LCM_TP_MODE_INVALID) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_TP_MODE_INVALID);
        return TFM_PLAT_ERR_BL1_LOADER_TP_MODE_INVALID;
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_GET_LCS);
    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }
    if (lcs == LCM_LCS_INVALID) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_LCS_INVALID);
        return TFM_PLAT_ERR_BL1_LOADER_LCS_INVALID;
    }
    bl1_loader_lcs = lcs;

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_GET_SP_ENABLED);
    lcm_err = lcm_get_sp_enabled(&LCM_DEV_S, &sp_enable);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    sam_setup_mode = ((lcs == LCM_LCS_SE) || (sp_enable == LCM_TRUE)) ?
                     RSE_SAM_INIT_SETUP_HANDLERS_ONLY :
                     RSE_SAM_INIT_SETUP_FULL;
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_SAM_INIT);
    sam_err = rse_sam_init(sam_setup_mode);
    if (sam_err != 0) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_SAM_INIT_FAILED);
        return TFM_PLAT_ERR_BL1_LOADER_SAM_INIT_FAILED;
    }

#ifdef BL1_LOADER_INIT_STDIO
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_STDIO_INIT);
    stdio_init();
    rse_set_major_postcode(RSE_MAJOR_POSTCODE_UART_INIT_COMPLETE);
    INFO("BL1_loader: Platform init done\n");
#endif

    return TFM_PLAT_ERR_SUCCESS;
}

__attribute__((noreturn))
int main(void)
{
    enum tfm_plat_err_t plat_err;
    psa_status_t status;

    plat_err = bl1_loader_platform_init();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        bl1_loader_panic();
    }

    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_CRYPTO_INIT);
    status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_CRYPTO_INIT_FAILED);
        bl1_loader_panic();
    }
    rse_set_major_postcode(RSE_MAJOR_POSTCODE_CRYPTO_INIT_COMPLETE);

    plat_err = bl1_loader_prepare_bl1_main();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        bl1_loader_panic();
    }

    INFO("BL1_Loader: Jumping to BL1 main\n");
    rse_set_minor_postcode(RSE_MINOR_POSTCODE_BL1_LOADER_JUMP_TO_BL1_MAIN);
    boot_platform_start_next_image((struct boot_arm_vector_table *)BL1_MAIN_CODE_START);

    /* This should never happen */
    while (1) {
        __NOP();
    }
}
