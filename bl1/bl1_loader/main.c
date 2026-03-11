/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "bl1_1_debug.h"
#include "device_definition.h"
#include "dma350_ch_drv.h"
#include "dma350_regdef.h"
#include "fatal_error.h"
#include "platform_base_address.h"
#include "platform_regs.h"
#include "rse_otp_dev.h"
#include "rse_persistent_data.h"
#include "rse_sam_config.h"
#include "rse_zero_count_regions.h"
#include "tfm_hal_device_header.h"
#include "tfm_log.h"
#include "uart_stdout.h"
#include "platform_dcu.h"
#include "psa/crypto.h"
#include "bl1_main_hash_rom.h"
#include "bl1_log.h"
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

#if (LOG_LEVEL > LOG_LEVEL_NONE)
    stdio_uninit();
#endif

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
static uint8_t bl1_main_hash[48];
static size_t bl1_main_hash_size;

static bool read_u32_from_buf(volatile const uint8_t *buf, size_t len, size_t offset, uint32_t *out)
{
    if (offset + sizeof(uint32_t) > len) {
        return false;
    }

    memcpy(out, (const uint8_t *)buf + offset, sizeof(uint32_t));
    return true;
}

static enum tfm_plat_err_t apply_bl1_patches(void)
{
    volatile const struct rse_otp_bl1_patch_area_t *patch_area = P_RSE_OTP_BL1_PATCH;
    volatile const uint8_t *data;
    size_t remaining, cursor;
    uint32_t offset, size;

    if (!P_RSE_OTP_BL1_PATCH_IS_VALID) {
        ERROR("BL1_loader: BL1 patch area info invalid\n");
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
        ERROR("BL1_loader: BL1 patch size too large 0x%08lx\n", (unsigned long)remaining);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_SIZE_TOO_LARGE);
        return TFM_PLAT_ERR_BL1_LOADER_PATCH_SIZE_TOO_LARGE;
    }

    cursor = 0;
    while (cursor < remaining) {

        if (!read_u32_from_buf(data, remaining, cursor, &offset) ||
            !read_u32_from_buf(data, remaining, cursor + sizeof(uint32_t), &size)) {
            ERROR("BL1_loader: BL1 patch header truncated\n");
            FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_HEADER_TRUNCATED);
            return TFM_PLAT_ERR_BL1_LOADER_PATCH_HEADER_TRUNCATED;
        }
        cursor += sizeof(uint32_t) * 2;

        if (size == 0) {
            ERROR("BL1_loader: BL1 patch size is zero\n");
            FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_SIZE_ZERO);
            return TFM_PLAT_ERR_BL1_LOADER_PATCH_SIZE_ZERO;
        }

        if (offset > BL1_MAIN_ROM_SIZE || size > BL1_MAIN_ROM_SIZE ||
            (offset + size) > BL1_MAIN_ROM_SIZE) {
            ERROR("BL1_loader: BL1 patch out of range offset=0x%08x size=0x%08x\n",
                  offset, size);
            FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_OUT_OF_RANGE);
            return TFM_PLAT_ERR_BL1_LOADER_PATCH_OUT_OF_RANGE;
        }

        if (cursor + size > remaining) {
            ERROR("BL1_loader: BL1 patch data truncated\n");
            FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_PATCH_DATA_TRUNCATED);
            return TFM_PLAT_ERR_BL1_LOADER_PATCH_DATA_TRUNCATED;
        }

        memcpy((uint8_t *)BL1_MAIN_CODE_START + offset, (const uint8_t *)data + cursor, size);
        cursor += size;
    }

    EXTRA_BL1_LOG_INFO("BL1_loader: BL1 patches applied\n");
    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t verify_hash_in_lcs_cm(const uint8_t *computed_hash,
                                                 size_t computed_hash_size)
{
    if (computed_hash_size != bl1_main_hash_rom_len) {
        ERROR("BL1_loader: CM BL1 main hash reference size mismatch computed=0x%08lx expected=0x%08lx\n",
              (unsigned long)computed_hash_size, (unsigned long)bl1_main_hash_rom_len);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_CM_HASH_REFERENCE_SIZE_MISMATCH);
        return TFM_PLAT_ERR_BL1_LOADER_CM_HASH_REFERENCE_SIZE_MISMATCH;
    }

    if (memcmp(computed_hash, bl1_main_hash_rom, bl1_main_hash_rom_len) != 0) {
        ERROR("BL1_loader: CM BL1 main hash mismatch\n");
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_CM_HASH_MISMATCH);
        return TFM_PLAT_ERR_BL1_LOADER_CM_HASH_MISMATCH;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t verify_hash_in_lcs_non_cm(const uint8_t *computed_hash,
                                                     size_t computed_hash_size)
{
    enum lcm_error_t lcm_err;
#ifdef RSE_OTP_HAS_BL1_MAIN_HASH
    uint32_t expected_hash_words[RSE_OTP_BL1_MAIN_HASH_SIZE / sizeof(uint32_t)];
    uint8_t *expected_hash = (uint8_t *)expected_hash_words;
    const size_t expected_size = sizeof(expected_hash_words);
#endif

    EXTRA_BL1_LOG_INFO("BL1_loader: bl1_main_hash area valid=%d offset=0x%08x size=0x%08x\n",
                       (int)P_RSE_OTP_BL1_MAIN_HASH_IS_VALID,
                       (unsigned)P_RSE_OTP_HEADER->bl1_main_hash_area_info.offset,
                       (unsigned)P_RSE_OTP_HEADER->bl1_main_hash_area_info.size);

    if (!P_RSE_OTP_BL1_MAIN_HASH_IS_VALID) {
        ERROR("BL1_loader: BL1 main hash area info invalid\n");
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_AREA_INFO_INVALID);
        return TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_AREA_INFO_INVALID;
    }

    lcm_err = lcm_otp_read(&LCM_DEV_S, OTP_OFFSET(P_RSE_OTP_BL1_MAIN_HASH->bl1_main_hash),
                        expected_size, expected_hash);
    if (lcm_err != LCM_ERROR_NONE) {
        ERROR("BL1_loader: Failed to read BL1 main hash from OTP %d\n", lcm_err);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_READ_FAILED);
        return TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_READ_FAILED;
    }

    if (computed_hash_size != expected_size) {
        ERROR("BL1_loader: non-CM BL1 main hash size mismatch computed=0x%08lx expected=0x%08lx\n",
              (unsigned long)computed_hash_size, (unsigned long)expected_size);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_SIZE_MISMATCH);
        return TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_SIZE_MISMATCH;
    }

    if (memcmp(computed_hash, expected_hash, expected_size) != 0) {
        ERROR("BL1_loader: non-CM BL1 main hash mismatch\n");
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_MISMATCH);
        return TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_MISMATCH;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t verify_bl1_main(void)
{
    enum tfm_plat_err_t plat_err;
    psa_status_t status;
    const enum lcm_lcs_t lcs = bl1_loader_lcs;

    EXTRA_BL1_LOG_INFO("BL1_loader: verify_bl1_main lcs=0x%08x msp=0x%08x rom_size=0x%08lx\n",
                       (unsigned)lcs, __get_MSP(), (unsigned long)BL1_MAIN_ROM_SIZE);

#if defined(__DCACHE_PRESENT) && (__DCACHE_PRESENT == 1U)
    /* Ensure hardware hashing sees the freshly copied/patched BL1 main bytes. */
    SCB_CleanDCache_by_Addr((void *)BL1_MAIN_CODE_START, BL1_MAIN_ROM_SIZE);
    __DSB();
    __ISB();
#endif

    status = psa_hash_compute(PSA_ALG_SHA_384,
                              (const uint8_t *)BL1_MAIN_CODE_START,
                              BL1_MAIN_ROM_SIZE,
                              bl1_main_hash,
                              sizeof(bl1_main_hash),
                              &bl1_main_hash_size);
    EXTRA_BL1_LOG_INFO("BL1_loader: hash status=%d out_size=0x%08lx\n",
                       status, (unsigned long)bl1_main_hash_size);
    if (status != PSA_SUCCESS) {
        ERROR("BL1_loader: BL1 main hash compute failed %d\n", status);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_HASH_COMPUTE_FAILED);
        return TFM_PLAT_ERR_BL1_LOADER_HASH_COMPUTE_FAILED;
    }

    if (bl1_main_hash_size != sizeof(bl1_main_hash)) {
        ERROR("BL1_loader: BL1 main hash size mismatch %lu\n",
              (unsigned long)bl1_main_hash_size);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_HASH_SIZE_MISMATCH);
        return TFM_PLAT_ERR_BL1_LOADER_HASH_SIZE_MISMATCH;
    }

    if (lcs == LCM_LCS_CM) {
        plat_err = verify_hash_in_lcs_cm(bl1_main_hash, bl1_main_hash_size);
    } else {
        plat_err = verify_hash_in_lcs_non_cm(bl1_main_hash, bl1_main_hash_size);
    }
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    EXTRA_BL1_LOG_INFO("BL1_loader: BL1 main hash verified\n");

    if (bl1_main_hash_size <= sizeof(RSE_PERSISTENT_DATA->bl1_data.bl1_main_hash)) {
        memcpy(RSE_PERSISTENT_DATA->bl1_data.bl1_main_hash,
               bl1_main_hash, bl1_main_hash_size);
        RSE_PERSISTENT_DATA->bl1_data.bl1_main_hash_size = bl1_main_hash_size;
        RSE_PERSISTENT_DATA->bl1_data.bl1_main_hash_valid = true;
    } else {
        WARN("BL1_loader: BL1 main hash too large to persist\n");
        RSE_PERSISTENT_DATA->bl1_data.bl1_main_hash_size = 0;
        RSE_PERSISTENT_DATA->bl1_data.bl1_main_hash_valid = false;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t copy_bl1_main_image(void)
{
    if (BL1_MAIN_ROM_SIZE > BL1_MAIN_CODE_SIZE) {
        ERROR("BL1_loader: BL1 main ROM size 0x%lx > reserved 0x%lx\n",
              (unsigned long)BL1_MAIN_ROM_SIZE, (unsigned long)BL1_MAIN_CODE_SIZE);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_IMAGE_TOO_LARGE);
        return TFM_PLAT_ERR_BL1_LOADER_IMAGE_TOO_LARGE;
    }

    EXTRA_BL1_LOG_INFO("BL1_loader: Copy BL1 main 0x%08lx -> 0x%08lx (0x%lx)\n",
                        (unsigned long)BL1_MAIN_ROM_ADDR, (unsigned long)BL1_MAIN_CODE_START,
                        (unsigned long)BL1_MAIN_ROM_SIZE);

    #if defined(__DCACHE_PRESENT) && (__DCACHE_PRESENT == 1U)
        /* Ensure hardware hashing sees the fresh BL1 main bytes */
        SCB_CleanDCache_by_Addr((void *)BL1_MAIN_CODE_START, BL1_MAIN_ROM_SIZE);
        __DSB();
        __ISB();
    #endif

    memcpy((void *)BL1_MAIN_CODE_START, (const void *)BL1_MAIN_ROM_ADDR, BL1_MAIN_ROM_SIZE);

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t bl1_loader_prepare_bl1_main(void)
{
    enum tfm_plat_err_t plat_err;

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
        bl1_main_hash_area_info = P_RSE_OTP_HEADER->bl1_main_hash_area_info;
        zc_err = rse_zc_region_check_zero_count(RSE_BL1_PATCH_ZC_REGION, false);
        if (zc_err != TFM_PLAT_ERR_SUCCESS) {
            ERROR("BL1_loader: BL1 patch area zero-count check failed 0x%08x\n", zc_err);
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

#ifdef RSE_ENABLE_BRINGUP_HELPERS
static bool bl1_loader_is_rse_debug_enabled(void)
{
    enum lcm_error_t lcm_err;
    uint32_t dcu_state[LCM_DCU_WIDTH_IN_BYTES / sizeof(uint32_t)];

    lcm_err = lcm_dcu_get_enabled(&LCM_DEV_S, (uint8_t *)&dcu_state);
    if (lcm_err != LCM_ERROR_NONE) {
        return false;
    }

    return ((dcu_state[0] & DCU_RSE_DEBUG_MASK_REG0) != 0) ||
           ((dcu_state[1] & DCU_RSE_DEBUG_MASK_REG1) != 0) ||
           ((dcu_state[2] & DCU_RSE_DEBUG_MASK_REG2) != 0) ||
           ((dcu_state[3] & DCU_RSE_DEBUG_MASK_REG3) != 0);
}
#endif /* RSE_ENABLE_BRINGUP_HELPERS */

static enum tfm_plat_err_t bl1_loader_platform_init(void)
{
    enum lcm_error_t lcm_err;
    enum lcm_lcs_t lcs;
    enum lcm_tp_mode_t tp_mode;
    enum lcm_bool_t sp_enable;
    enum rse_sam_init_setup_t sam_setup_mode;
    enum tfm_plat_err_t plat_err;
    uint32_t sam_err;

    wait_for_vm_erase_to_finish_and_enable_cache();

    /* Initialize LCM and verify permanent disable status. */
    lcm_err = lcm_init(&LCM_DEV_S);
    if (lcm_err != LCM_ERROR_NONE) {
        ERROR("BL1_loader: LCM init failed %d\n", lcm_err);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_LCM_INIT_FAILED);
        return TFM_PLAT_ERR_BL1_LOADER_LCM_INIT_FAILED;
    }

    if ((P_RSE_OTP_HEADER->device_status & RSE_OTP_DEVICE_STATUS_ERROR_MASK) != 0) {
        ERROR("BL1_loader: device status invalid 0x%08x\n",
              (unsigned)P_RSE_OTP_HEADER->device_status);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_DEVICE_STATUS_INVALID);
        return TFM_PLAT_ERR_BL1_LOADER_DEVICE_STATUS_INVALID;
    }

    rse_setup_persistent_data();
    RSE_PERSISTENT_DATA->bl1_data.bl1_main_hash_valid = false;
    RSE_PERSISTENT_DATA->bl1_data.bl1_main_hash_size = 0;

    /* Apply debug enablement vector and invalidate HW keys if required. */
    plat_err = b1_1_platform_debug_init();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        ERROR("BL1_loader: debug init failed 0x%08x\n", plat_err);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_DEBUG_INIT_FAILED);
        return TFM_PLAT_ERR_BL1_LOADER_DEBUG_INIT_FAILED;
    }

    /* Enable system reset requests for CPU0 during early boot. */
    struct rse_sysctrl_t *rse_sysctrl = (void *)RSE_SYSCTRL_BASE_S;
    rse_sysctrl->reset_mask |= (1U << 8U);

    /* Raise a bus error on security violations instead of RAZ/WI. */
    struct rse_sacfg_t *sacfg = (struct rse_sacfg_t *)RSE_SACFG_BASE_S;
    sacfg->secrespcfg |= CMSDK_SECRESPCFG_BUS_ERR_MASK;

    lcm_err = lcm_get_tp_mode(&LCM_DEV_S, &tp_mode);
    if (lcm_err != LCM_ERROR_NONE || tp_mode == LCM_TP_MODE_INVALID) {
        ERROR("BL1_loader: TP mode read failed err=%d tp_mode=0x%08x\n",
              lcm_err, (unsigned)tp_mode);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_TP_MODE_INVALID);
        return TFM_PLAT_ERR_BL1_LOADER_TP_MODE_INVALID;
    }

#ifdef RSE_ENABLE_BRINGUP_HELPERS
    if (bl1_loader_is_rse_debug_enabled()) {
        rse_run_bringup_helpers_if_requested();
    }
#endif /* RSE_ENABLE_BRINGUP_HELPERS */

    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE || lcs == LCM_LCS_INVALID) {
        ERROR("BL1_loader: LCS read failed err=%d lcs=0x%08x\n",
              lcm_err, (unsigned)lcs);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_LCS_INVALID);
        return TFM_PLAT_ERR_BL1_LOADER_LCS_INVALID;
    }
    bl1_loader_lcs = lcs;

    lcm_err = lcm_get_sp_enabled(&LCM_DEV_S, &sp_enable);
    if (lcm_err != LCM_ERROR_NONE) {
        ERROR("BL1_loader: SP enabled read failed %d\n", lcm_err);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_SP_ENABLED_READ_FAILED);
        return TFM_PLAT_ERR_BL1_LOADER_SP_ENABLED_READ_FAILED;
    }

    sam_setup_mode = ((lcs == LCM_LCS_SE) || (sp_enable == LCM_TRUE)) ?
                     RSE_SAM_INIT_SETUP_HANDLERS_ONLY :
                     RSE_SAM_INIT_SETUP_FULL;
    sam_err = rse_sam_init(sam_setup_mode);
    if (sam_err != 0) {
        ERROR("BL1_loader: SAM init failed 0x%08x\n", sam_err);
        FATAL_ERR(TFM_PLAT_ERR_BL1_LOADER_SAM_INIT_FAILED);
        return TFM_PLAT_ERR_BL1_LOADER_SAM_INIT_FAILED;
    }

#if defined(RSE_USE_LOCAL_UART) || defined(RSE_HAS_EXPANSION_PERIPHERALS)
    stdio_init();
    INFO("BL1_loader: Platform init done\n");
#endif

    return TFM_PLAT_ERR_SUCCESS;
}

__attribute__((noreturn))
int main(void)
{
    enum tfm_plat_err_t plat_err;

    plat_err = bl1_loader_platform_init();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        bl1_loader_panic();
    }

    plat_err = bl1_loader_prepare_bl1_main();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        bl1_loader_panic();
    }

    INFO("BL1_Loader: Jumping to BL1 main\n");
    boot_platform_start_next_image((struct boot_arm_vector_table *)BL1_MAIN_CODE_START);

    /* This should never happen */
    while (1) {
        __NOP();
    }
}
