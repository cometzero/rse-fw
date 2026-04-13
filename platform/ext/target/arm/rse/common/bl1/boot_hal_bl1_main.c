/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */
#include <string.h>
#include "boot_hal.h"
#include "region.h"
#include "device_definition.h"
#include "Driver_Flash.h"
#include "flash_layout.h"
#include "host_base_address.h"
#include "region_defs.h"
#include "platform_base_address.h"
#include "uart_stdout.h"
#include "tfm_plat_otp.h"
#include "kmu_drv.h"
#include "platform_regs.h"
#include "tfm_log.h"
#include "fih.h"
#include "cc3xx_drv.h"
#include "cmsis_compiler.h"
#ifdef RSE_USE_HOST_FLASH
#include "fip_parser.h"
#include "host_flash_atu.h"
#include "plat_def_fip_uuid.h"
#endif
#include "tfm_plat_nv_counters.h"
#include "tfm_plat_provisioning.h"
#include "rse_kmu_keys.h"
#include "mpu_armv8m_drv.h"
#include "tfm_hal_device_header.h"
#include "dpa_hardened_word_copy.h"
#include "rse_clocks.h"
#include "rse_sam_config.h"
#include "rse_bl1_main_helpers.h"
#include "rse_debug.h"
#include "sku_se_dev.h"
#include "tfm_utils.h"
#include "rse_postcodes.h"
#ifdef RSE_SUBPLATFORM_BOOT_HAL_HOOKS
#include "rse_boot_hal_bl1_main.h"
#endif /* RSE_SUBPLATFORM_BOOT_HAL_HOOKS */
#include "tfm_plat_shared_measurement_data.h"
#include "lcm_drv.h"
#ifdef TFM_MEASURED_BOOT_API
#include "tfm_boot_measurement.h"
#include "tfm_boot_status.h"
#endif /* TFM_MEASURED_BOOT_API */
#ifdef RSE_HAS_CALIPTRA
#include "caliptra_drv.h"
#endif /* RSE_HAS_CALIPTRA */
#include "psa/crypto.h"

#define __CONCAT_(a, b) a##b
#define _CONCAT(a, b)  __CONCAT_(a, b)

/* Fails to compile when (expr) is false (i.e., "assert") */
#define CASSERT(expr) \
    typedef char _CONCAT(static_assertion_, __LINE__)[(expr) ? 1 : -1]

#if defined(RSE_USE_HOST_FLASH) && defined(BL2)
#define HOST_FLASH_IMAGE_LOAD_UUID (UUID_RSE_FIRMWARE_BL2)
#elif defined(RSE_USE_HOST_FLASH)
#define HOST_FLASH_IMAGE_LOAD_UUID (UUID_RSE_FIRMWARE_S)
#endif /* defined(RSE_USE_HOST_FLASH) && defined(BL2) */

#if (LOG_LEVEL > LOG_LEVEL_NONE) || defined(TEST_BL1_MAIN)
#define LOGGING_ENABLED
#endif /* (LOG_LEVEL > LOG_LEVEL_NONE) || defined(TEST_BL1_MAIN) */

#if !(defined(LOGGING_ENABLED) && defined(RSE_USE_HOST_UART))
#include "atu_config.h"
#include "atu_rse_lib.h"
#endif

#if RSE_HAS_LSIO_ATU
extern const struct atu_region_map_t lsio_atu_regions[];
extern const uint8_t lsio_atu_regions_count;
#endif /* RSE_HAS_LSIO_ATU */

#ifdef RSE_USE_HOST_FLASH
/* Needed to store the offset of primary and secondary slot of the BL2 firmware */
static uint32_t image_offsets[2];
#endif /* RSE_USE_HOST_FLASH */

/* Flash device name must be specified by target */
extern ARM_DRIVER_FLASH FLASH_DEV_NAME;

/* List the MPU regions to be configured */
enum {
#if !(defined(LOGGING_ENABLED) && defined(RSE_USE_HOST_UART))
    ATU_WINDOW_REGION_CFG_NR = 0, /*!< Required for ATU config, not always present */
#endif
    ROM_REGION_CFG_NR             /*!< Always configured last as it's required to disable ROM exec */
};

REGION_DECLARE(Image$$, ARM_LIB_STACK, $$ZI$$Base);

#ifdef RSE_USE_HOST_FLASH
uint32_t bl1_image_get_flash_offset(uint32_t image_id)
{
    switch (image_id) {
    case 0:
        return HOST_FLASH0_IMAGE0_BASE_S - FLASH_BASE_ADDRESS + image_offsets[0];
    case 1:
        return HOST_FLASH0_IMAGE1_BASE_S - FLASH_BASE_ADDRESS + image_offsets[1];
    default:
        FIH_PANIC;
    }
}
#endif

#if !(defined(LOGGING_ENABLED) && defined(RSE_USE_HOST_UART))
static int32_t init_mpu_region_for_atu(void)
{
    static struct mpu_armv8m_dev_t dev_mpu_s = { MPU_BASE };
    int32_t rc;

    /* Set entire RSE ATU window to device memory to prevent caching */
    struct mpu_armv8m_region_cfg_t atu_window_region_config = {
        .region_nr = ATU_WINDOW_REGION_CFG_NR,
        .region_base = HOST_ACCESS_BASE_NS,
        .region_limit = HOST_ACCESS_LIMIT_S,
        .region_attridx = MPU_ARMV8M_MAIR_ATTR_DEVICE_IDX,
        .attr_exec = MPU_ARMV8M_XN_EXEC_NEVER,
        .attr_access = MPU_ARMV8M_AP_RW_PRIV_UNPRIV,
        .attr_sh = MPU_ARMV8M_SH_NONE,
#ifdef TFM_PXN_ENABLE
        .attr_pxn = MPU_ARMV8M_PRIV_EXEC_NEVER,
#endif
    };

    rc = mpu_armv8m_region_enable(&dev_mpu_s, &atu_window_region_config);
    if (rc != 0) {
        return rc;
    }

    return mpu_armv8m_enable(&dev_mpu_s, PRIVILEGED_DEFAULT_ENABLE, HARDFAULT_NMI_ENABLE);
}

#endif /* !(defined(LOGGING_ENABLED) && defined(RSE_USE_HOST_UART)) */

static enum tfm_plat_err_t rse_caliptra_init(void)
{
#ifdef RSE_HAS_CALIPTRA
    bool caliptra_available;
    enum caliptra_error_t caliptra_err;

    /* Check if Caliptra exists and is sku enabled */
    caliptra_err = caliptra_is_available(&CALIPTRA_DEV_S, &caliptra_available);
    if (caliptra_err != CALIPTRA_ERROR_NONE) {
        return (enum tfm_plat_err_t)caliptra_err;
    }

    if (caliptra_available) {
        caliptra_err = caliptra_init(&CALIPTRA_DEV_S);
        if (caliptra_err != CALIPTRA_ERROR_NONE) {
            return (enum tfm_plat_err_t)caliptra_err;
        }
    }
#endif /* RSE_HAS_CALIPTRA */

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t rse_should_setup_dm_keys(bool *setup_dm_keys)
{
    *setup_dm_keys = true;

#if defined(RSE_BOOT_IN_DM_LCS)
    enum lcm_lcs_t lcs;
    enum lcm_error_t lcm_err;

    lcm_err = lcm_get_lcs(&LCM_DEV_S, &lcs);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    if (lcs == LCM_LCS_DM) {
        *setup_dm_keys = false;
    }
#endif /* RSE_BOOT_IN_DM_LCS */

    return TFM_PLAT_ERR_SUCCESS;
}

__attribute__((naked)) void boot_jump_to_next_image(uint32_t reset_handler_addr)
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

__NO_RETURN void boot_platform_error_state(uint32_t error)
{
    ERROR("Fatal boot error 0x%x (0x%x)\r\n",
          error, fih_ret_decode_zero_equality((fih_ret)error));
    while (1) {}
}

#ifdef TFM_MEASURED_BOOT_API
static int boot_add_data_to_shared_area(uint8_t major_type,
                                        uint16_t minor_type,
                                        size_t size,
                                        const uint8_t *data)
{
    struct shared_data_tlv_entry tlv_entry = {0};
    struct tfm_boot_data *boot_data;
    uintptr_t tlv_end, offset;
    const uintptr_t data_base = tfm_plat_get_shared_measurement_data_base();
    const size_t data_size = tfm_plat_get_shared_measurement_data_size();

    if (data == NULL) {
        return -1;
    }

    boot_data = (struct tfm_boot_data *)data_base;

    if ((boot_data->header.tlv_magic != SHARED_DATA_TLV_INFO_MAGIC) ||
        (boot_data->header.tlv_tot_len > data_size)) {
        memset((void *)data_base, 0, data_size);
        boot_data->header.tlv_magic = SHARED_DATA_TLV_INFO_MAGIC;
        boot_data->header.tlv_tot_len = SHARED_DATA_HEADER_SIZE;
    }

    tlv_end = data_base + boot_data->header.tlv_tot_len;
    offset = data_base + SHARED_DATA_HEADER_SIZE;

    while (offset < tlv_end) {
        memcpy(&tlv_entry, (const void *)offset, SHARED_DATA_ENTRY_HEADER_SIZE);
        if (GET_MAJOR(tlv_entry.tlv_type) == major_type &&
            GET_MINOR(tlv_entry.tlv_type) == minor_type) {
            return -1;
        }

        offset += SHARED_DATA_ENTRY_SIZE(tlv_entry.tlv_len);
    }

    tlv_entry.tlv_type = SET_TLV_TYPE(major_type, minor_type);
    tlv_entry.tlv_len = size;

    if (SHARED_DATA_ENTRY_SIZE(size) >
        (UINT16_MAX - boot_data->header.tlv_tot_len)) {
        return -1;
    } else if ((SHARED_DATA_ENTRY_SIZE(size) + boot_data->header.tlv_tot_len) >
               data_size) {
        return -1;
    }

    offset = tlv_end;
    memcpy((void *)offset, &tlv_entry, SHARED_DATA_ENTRY_HEADER_SIZE);

    offset += SHARED_DATA_ENTRY_HEADER_SIZE;
    memcpy((void *)offset, data, size);

    boot_data->header.tlv_tot_len += SHARED_DATA_ENTRY_SIZE(size);

    return 0;
}

int boot_store_measurement(uint8_t index,
                           const uint8_t *measurement,
                           size_t measurement_size,
                           const struct boot_measurement_metadata *metadata,
                           bool lock_measurement)
{
    uint16_t minor_type;
    uint8_t claim;
    int rc;

    if (index >= BOOT_MEASUREMENT_SLOT_MAX) {
        return -1;
    }

    minor_type = SET_MBS_MINOR(index, SW_MEASURE_METADATA);
    rc = boot_add_data_to_shared_area(TLV_MAJOR_MBS,
                                      minor_type,
                                      sizeof(struct boot_measurement_metadata),
                                      (const uint8_t *)metadata);
    if (rc) {
        return rc;
    }

    claim = lock_measurement ? SW_MEASURE_VALUE_NON_EXTENDABLE
                             : SW_MEASURE_VALUE;
    minor_type = SET_MBS_MINOR(index, claim);
    return boot_add_data_to_shared_area(TLV_MAJOR_MBS,
                                        minor_type,
                                        measurement_size,
                                        measurement);
}
#endif /* TFM_MEASURED_BOOT_API */

/* bootloader platform-specific hw initialization */
int32_t rse_bl1_main_platform_init(void)
{
    int32_t result;
    enum tfm_plat_err_t plat_err;

    rse_set_major_postcode(RSE_MAJOR_POSTCODE_BL1_MAIN_EXECUTION_START);

    /* Initialize stack limit register */
    uint32_t msp_stack_bottom =
            (uint32_t)&REGION_NAME(Image$$, ARM_LIB_STACK, $$ZI$$Base);

    __set_MSPLIM(msp_stack_bottom);

    plat_err = tfm_plat_otp_init();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    /* Early clock config to speed up boot */
    result = rse_clock_config();
    if (result != 0) {
        return result;
    }
    SystemCoreClockUpdate();
    plat_err = rse_caliptra_init();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    plat_err = tfm_plat_init_nv_counter();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

#if !(defined(LOGGING_ENABLED) && defined(RSE_USE_HOST_UART))
    enum atu_error_t atu_err;
    /**
     * If logging is disabled, or the RSE is not using a UART
     * from the system memory map, then BL1_loader will not have initialised
     * the MPU for the ATU window. We therefore need to initialise the
     * MPU here and configure the whole ATU window to be device
     * memory to avoid CPU caching
     */
    result = init_mpu_region_for_atu();
    if (result != 0) {
        return result;
    }

    /* Initialize ATU driver */
    atu_err = atu_rse_drv_init(&ATU_LIB_S, &ATU_DEV_S, ATU_DOMAIN_ROOT,
                               atu_regions_static, atu_stat_count);
    if (atu_err != ATU_ERR_NONE) {
        return (enum tfm_plat_err_t)atu_err;
    }

#endif /* !(defined(LOGGING_ENABLED) && defined(RSE_USE_HOST_UART)) */

#ifdef LOGGING_ENABLED
    stdio_init();
#endif /* LOGGING_ENABLED */

#ifdef RSE_HAS_LSIO_ATU
    const enum atu_error_t atu_lsio_init_err = atu_rse_drv_init(&ATU_LIB_LSIO_S, &ATU_DEV_LSIO_S,
                                                                ATU_DOMAIN_ROOT, lsio_atu_regions,
                                                                lsio_atu_regions_count);
    if (atu_lsio_init_err != ATU_ERR_NONE) {
        return (enum tfm_plat_err_t)atu_lsio_init_err;
    }
#endif /* RSE_HAS_LSIO_ATU */

    result = FLASH_DEV_NAME.Initialize(NULL);
    if (result != ARM_DRIVER_OK) {
        return result;
    }

    rse_set_major_postcode(RSE_MAJOR_POSTCODE_BL1_MAIN_FLASH_INIT_COMPLETE);

    return 0;
}

int32_t rse_bl1_main_platform_post_init(void)
{
    enum tfm_plat_err_t plat_err;
    bool setup_dm_keys;

    uint32_t vhuk_seed[8 * RSE_AMOUNT];
    size_t vhuk_seed_len;

    plat_err = rse_apply_sku_se_dev_overrides();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    plat_err = rse_derive_vhuk_seed(vhuk_seed, sizeof(vhuk_seed), &vhuk_seed_len);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    plat_err = rse_setup_vhuk((uint8_t *)vhuk_seed, vhuk_seed_len);
    if (plat_err) {
        return plat_err;
    }

    /* Derive IAK_SEED from HUK in the KMU */
    plat_err = rse_setup_iak_seed(NULL, 0);
    if (plat_err) {
        return plat_err;
    }

#ifdef RSE_BOOT_KEYS_CCA
    plat_err = rse_setup_dak_seed();
    if (plat_err) {
        return plat_err;
    }
#endif
#ifdef RSE_BOOT_KEYS_DPE
    plat_err = rse_setup_rot_cdi();
    if (plat_err) {
        return plat_err;
    }
#endif

#ifdef RSE_BOOT_KEYS_BINDING
    plat_err = rse_setup_image_binding_key();
    if (plat_err) {
        return plat_err;
    }
#endif /* RSE_BOOT_KEYS_BINDING */

    plat_err = rse_setup_cm_authentication_key();
    if (plat_err) {
        return plat_err;
    }

    plat_err = rse_should_setup_dm_keys(&setup_dm_keys);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    if (setup_dm_keys) {
        plat_err = rse_setup_dm_authentication_key();
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }
    }

#ifdef RSE_OTP_HAS_CM_IMAGE_ENCRYPTION_KEYS
    plat_err = rse_setup_cm_image_encryption_keys();
    if (plat_err) {
        return plat_err;
    }
#endif /* RSE_OTP_HAS_CM_IMAGE_ENCRYPTION_KEYS */

#ifdef RSE_OTP_HAS_DM_IMAGE_ENCRYPTION_KEYS
    if (setup_dm_keys) {
        plat_err = rse_setup_dm_image_encryption_keys();
        if (plat_err != TFM_PLAT_ERR_SUCCESS) {
            return plat_err;
        }
    }
#endif /* RSE_OTP_HAS_DM_IMAGE_ENCRYPTION_KEYS */

#ifdef RSE_SUBPLATFORM_BOOT_HAL_HOOKS
    plat_err = bl1_main_rse_subplatform_post_init();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }
#endif /* RSE_SUBPLATFORM_BOOT_HAL_HOOKS */

    return 0;
}

#ifndef RSE_SUBPLATFORM_FLASH_READY_HOOK
bool rse_bl1_main_is_flash_ready(void)
{
    return true;
}
#endif /* RSE_SUBPLATFORM_FLASH_READY_HOOK */

/* Directly program the MPU registers without calling the driver
 * as that won't be runnable from ROM once we disable the ROM
 * execution
 */
static void disable_rom_execution(void)
{
    const struct mpu_armv8m_region_cfg_t rom_region_cfg = {
        .region_nr = ROM_REGION_CFG_NR,
        .region_base = ROM_BASE_S,
        .region_limit = ROM_BASE_S + ROM_SIZE - 1,
        .region_attridx = MPU_ARMV8M_MAIR_ATTR_CODE_IDX,
        .attr_exec = MPU_ARMV8M_XN_EXEC_NEVER,
        .attr_access = MPU_ARMV8M_AP_RO_PRIV_ONLY,
        .attr_sh = MPU_ARMV8M_SH_NONE,
#ifdef TFM_PXN_ENABLE
        .attr_pxn = MPU_ARMV8M_PRIV_EXEC_NEVER,
#endif
    };

    /* Validate both base and limit are aligned to 32-byte boundaries,
     * i.e. base[4:0] = 0b00000 and limit[4:1] = 0b11111
     */
    CASSERT((rom_region_cfg.region_base  & ~MPU_RBAR_BASE_Msk)  == 0);
    CASSERT((rom_region_cfg.region_limit & ~MPU_RLAR_LIMIT_Msk) == 0x1F);

    /* Region enable */
    MPU->CTRL = 0x0UL;

    MPU->RNR = rom_region_cfg.region_nr & MPU_RNR_REGION_Msk;
    MPU->RBAR = (rom_region_cfg.region_base & MPU_RBAR_BASE_Msk) |
        ((rom_region_cfg.attr_sh << MPU_RBAR_SH_Pos) & MPU_RBAR_SH_Msk) |
        ((rom_region_cfg.attr_access << MPU_RBAR_AP_Pos) & MPU_RBAR_AP_Msk) |
        ((rom_region_cfg.attr_exec << MPU_RBAR_XN_Pos) & MPU_RBAR_XN_Msk);
    MPU->RLAR = (rom_region_cfg.region_limit & MPU_RLAR_LIMIT_Msk) |
        ((rom_region_cfg.region_attridx << MPU_RLAR_AttrIndx_Pos) & MPU_RLAR_AttrIndx_Msk) |
#ifdef TFM_PXN_ENABLE
        ((rom_region_cfg.attr_pxn << MPU_RLAR_PXN_Pos) & MPU_RLAR_PXN_Msk) |
#endif
        MPU_RLAR_EN_Msk;

    /* Enable with PRIVILEGED_DEFAULT_ENABLE, HARDFAULT_NMI_ENABLE*/

    MPU->MAIR0 = (MPU_ARMV8M_MAIR_ATTR_DEVICE_VAL << MPU_MAIR0_Attr0_Pos) |
                 (MPU_ARMV8M_MAIR_ATTR_CODE_VAL << MPU_MAIR0_Attr1_Pos) |
                 (MPU_ARMV8M_MAIR_ATTR_DATA_VAL << MPU_MAIR0_Attr2_Pos);
    MPU->MAIR1 = 0x0;
    MPU->CTRL = MPU_CTRL_PRIVDEFENA_Msk | MPU_CTRL_HFNMIENA_Msk | MPU_CTRL_ENABLE_Msk;

    __DSB();
    __ISB();
}

void rse_bl1_main_start_next_image(struct boot_arm_vector_table *vt)
{
    /* Clang at O0, stores variables on the stack with SP relative addressing.
     * When manually set the SP then the place of reset vector is lost.
     * Static variables are stored in 'data' or 'bss' section, change of SP has
     * no effect on them.
     */
    static struct boot_arm_vector_table *vt_cpy;
    int32_t result;

    mbedtls_psa_crypto_free();

    rse_sam_finish();

    result = FLASH_DEV_NAME.Uninitialize();
    if (result != ARM_DRIVER_OK) {
        while (1){}
    }

#ifdef LOGGING_ENABLED
    stdio_uninit();
#endif /* LOGGING_ENABLED */

    (void)fih_delay();

    disable_rom_execution();

    vt_cpy = vt;
#if defined(__ARM_ARCH_8M_MAIN__) || defined(__ARM_ARCH_8M_BASE__) \
 || defined(__ARM_ARCH_8_1M_MAIN__)
    /* Restore the Main Stack Pointer Limit register's reset value
     * before passing execution to runtime firmware to make the
     * bootloader transparent to it.
     */
    __set_MSPLIM(0);
#endif /* defined(__ARM_ARCH_8M_MAIN__) || defined(__ARM_ARCH_8M_BASE__) \
       || defined(__ARM_ARCH_8_1M_MAIN__) */

    __set_MSP(vt_cpy->msp);
    __DSB();
    __ISB();

    boot_jump_to_next_image(vt_cpy->reset);
}

void rse_bl1_main_error_state(uint32_t error)
{
    boot_platform_error_state(error);
}

int rse_bl1_main_pre_load(uint32_t image_id)
{
    (void)fih_delay();
    (void)image_id;

#ifdef RSE_USE_HOST_FLASH
    enum tfm_plat_err_t plat_err;

    plat_err = host_flash_atu_free_input_image_regions();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }

    plat_err = host_flash_atu_setup_image_input_slots(HOST_FLASH_IMAGE_LOAD_UUID, image_offsets);
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return plat_err;
    }
#endif

    return 0;
}

int rse_bl1_main_post_load(uint32_t image_id)
{
    int rc;

#ifdef PLATFORM_PSA_ADAC_SECURE_DEBUG
    enum tfm_plat_err_t plat_err = handle_debug_request_from_runtime();
    if (plat_err != TFM_PLAT_ERR_SUCCESS) {
        return (int)plat_err;
    }
#endif /* PLATFORM_PSA_ADAC_SECURE_DEBUG */

    rc = kmu_invalidate_hardware_keys(&KMU_DEV_S);
    if (rc != 0) {
        return rc;
    }

    return 0;
}

int rse_bl1_main_initiate_recovery_mode(uint32_t image_id)
{
    (void)image_id;

    /* Unconditionally perform provisioning. This function
     * will check if provisioning is actually allowed/required */
    tfm_plat_provisioning_request_recovery_mode();
    return tfm_plat_provisioning_perform();
}
