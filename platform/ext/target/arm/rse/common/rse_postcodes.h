/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_POSTCODES_H__
#define __RSE_POSTCODES_H__

#include <stdint.h>
#include <assert.h>

#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
#include "platform_base_address.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
#define DCSU_BOOT_INFO_OFFSET   0xF4
#define DCSU_BOOT_INFO          (*(volatile uint32_t *)(DCSU_BASE_S + DCSU_BOOT_INFO_OFFSET))
#define DCSU_SW_DEFINED1_OFFSET 0xFC
#define DCSU_SW_DEFINED1        (*(volatile uint32_t *)(DCSU_BASE_S + DCSU_SW_DEFINED1_OFFSET))
#endif

/* BOOT_INFO[31:24] is POSTCODE_MAJ */
#define POSTCODE_MAJ_OFFSET 24
#define POSTCODE_MAJ_MASK 0xFF

/* BOOT_INFO[23:0] is POSTCODE_MIN */
#define POSTCODE_MIN_OFFSET 0
#define POSTCODE_MIN_MASK 0xFFFFFF

/**
 * \brief Generic RSE major postcodes.
 *
 * Hardware-configured postcodes are reserved. Software may only set values
 * from ::RSE_MAJOR_POSTCODE_ROM_BOOT_START. These are generic postcode values
 * that can be used within subplatform code.
 */
enum rse_major_postcode_t {
    RSE_MAJOR_POSTCODE_RESET = 0x0,
    /* Set by HW, must not be used by SW */
    RSE_MAJOR_POSTCODE_OTP_READY,
    /* Set by HW, must not be used by SW */
    RSE_MAJOR_POSTCODE_LCS_VALID,
    /* Set by DMA ICS, must not be used by SW */
    RSE_MAJOR_POSTCODE_DMA_FLOW_END,
    /* First SW postcode */
    RSE_MAJOR_POSTCODE_ROM_BOOT_START,
    RSE_MAJOR_POSTCODE_UART_INIT_COMPLETE,
    RSE_MAJOR_POSTCODE_CRYPTO_INIT_COMPLETE,
    RSE_MAJOR_POSTCODE_ROM_SELF_TEST_PASS,
    RSE_MAJOR_POSTCODE_BL1_MAIN_LOAD_START,
    RSE_MAJOR_POSTCODE_BL1_MAIN_LOAD_COMPLETE,
    RSE_MAJOR_POSTCODE_BL1_MAIN_HASH_CHECK_COMPLETE,
    RSE_MAJOR_POSTCODE_BL1_MAIN_EXECUTION_START,
    RSE_MAJOR_POSTCODE_BL1_MAIN_FLASH_INIT_COMPLETE,
    RSE_MAJOR_POSTCODE_BL2_LOAD_START,
    RSE_MAJOR_POSTCODE_BL2_LOAD_COMPLETE,
    RSE_MAJOR_POSTCODE_BL2_AUTH_SUCCESS,
    RSE_MAJOR_POSTCODE_SCP_IMAGE_DOWNLOAD_START,
    RSE_MAJOR_POSTCODE_SCP_IMAGE_DOWNLOAD_COMPLETE,
    RSE_MAJOR_POSTCODE_SCP_IMAGE_AUTH_SUCCESS,
    RSE_MAJOR_POSTCODE_SCP_RELEASED,
    RSE_MAJOR_POSTCODE_MCP_IMAGE_DOWNLOAD_START,
    RSE_MAJOR_POSTCODE_MCP_IMAGE_DOWNLOAD_COMPLETE,
    RSE_MAJOR_POSTCODE_MCP_IMAGE_AUTH_SUCCESS,
    RSE_MAJOR_POSTCODE_MCP_TO_MCP_LINK_SUCCESS,
    RSE_MAJOR_POSTCODE_MCP_TO_BMC_LINK_SUCCESS,
    RSE_MAJOR_POSTCODE_LCP_IMAGE_DOWNLOAD_START,
    RSE_MAJOR_POSTCODE_LCP_IMAGE_DOWNLOAD_COMPLETE,
    RSE_MAJOR_POSTCODE_LCP_IMAGE_AUTH_SUCCESS,
    RSE_MAJOR_POSTCODE_SECURE_IMAGE_DOWNLOAD_START,
    RSE_MAJOR_POSTCODE_SECURE_IMAGE_DOWNLOAD_COMPLETE,
    RSE_MAJOR_POSTCODE_SECURE_IMAGE_AUTH_SUCCESS,
    RSE_MAJOR_POSTCODE_AP_BL1_IMAGE_DOWNLOAD_START,
    RSE_MAJOR_POSTCODE_AP_BL1_IMAGE_DOWNLOAD_COMPLETE,
    RSE_MAJOR_POSTCODE_AP_BL1_IMAGE_DOWNLOAD_SUCCESS,
    /* Major postcode is 8 bit value */
    _RSE_MAJOR_POSTCODE_PAD = UINT8_MAX
};

_Static_assert(sizeof(enum rse_major_postcode_t) == sizeof(uint8_t),
               "Major postcode values must not be larger than 1 byte");

/**
 * \brief Minor postcodes for early BL1 startup.
 *
 * These values mark milestones from reset through the handoff into BL1 main.
 */
enum rse_startup_minor_postcode_t {
    RSE_MINOR_POSTCODE_RESET = 0x0,
    RSE_MINOR_POSTCODE_RESET_HANDLER_START,
    RSE_MINOR_POSTCODE_TRAM_SETUP_DONE,
    RSE_MINOR_POSTCODE_VM_ERASE_DONE,
    RSE_MINOR_POSTCODE_STACK_LIMIT_SET,
    RSE_MINOR_POSTCODE_SYSTEM_INIT_DONE,
    RSE_MINOR_POSTCODE_PREMAIN_DONE,

    _RSE_MINOR_POSTCODE_MAX = RSE_MINOR_POSTCODE_PREMAIN_DONE,
};

_Static_assert(_RSE_MINOR_POSTCODE_MAX <= POSTCODE_MIN_MASK,
               "Minor postcode values must fit in the 24-bit BOOT_INFO field");

/**
 * \brief This function sets the major postcode value.
 *
 * \param[in] postcode  The major postcode to write.
 */
static inline __attribute__ ((always_inline))
void rse_set_major_postcode(uint8_t postcode)
{
#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
    /* Postcode major cannot be one of the
     * HW or DMA ICS reserved values
     */
    assert(postcode >= RSE_MAJOR_POSTCODE_ROM_BOOT_START);

    DCSU_BOOT_INFO = (DCSU_BOOT_INFO & ~(POSTCODE_MAJ_MASK << POSTCODE_MAJ_OFFSET))
                        | ((postcode & POSTCODE_MAJ_MASK) << POSTCODE_MAJ_OFFSET);
#else
    (void)postcode;
#endif /* RSE_ENABLE_DCSU_PROVISIONING_COMMS */
}

/**
 * \brief This function sets the minor postcode value.
 *
 * Platforms can use this to indicate their own custom
 * locations within the RSE boot.
 *
 * \param[in] postcode  The minor postcode to write.
 */
static inline __attribute__ ((always_inline))
void rse_set_minor_postcode(uint32_t postcode)
{
#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
    assert(postcode <= POSTCODE_MIN_MASK);

    DCSU_BOOT_INFO = (DCSU_BOOT_INFO & ~(POSTCODE_MIN_MASK << POSTCODE_MIN_OFFSET))
                        | ((postcode & POSTCODE_MIN_MASK) << POSTCODE_MIN_OFFSET);
#else
    (void)postcode;
#endif /* RSE_ENABLE_DCSU_PROVISIONING_COMMS */
}

/**
 * \brief This function reports the latest BL1 error code.
 *
 * The error code is written to the DCSU sw_defined1 register. sw_defined0 is
 * reserved for other platform status.
 *
 * \param[in] error  The error code to write.
 */
static inline __attribute__((always_inline))
void rse_report_error_code(uint32_t error)
{
#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
    DCSU_SW_DEFINED1 = error;
#else
    (void)error;
#endif /* RSE_ENABLE_DCSU_PROVISIONING_COMMS */
}

#ifdef __cplusplus
}
#endif

#endif /* __RSE_POSTCODES_H__ */
