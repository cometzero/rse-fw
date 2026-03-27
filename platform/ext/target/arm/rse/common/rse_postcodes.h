/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_POSTCODES_H__
#define __RSE_POSTCODES_H__

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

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
 * \brief This function sets the major postcode value.
 *
 * \param[in] major_postcode  The major postcode to write.
 */
void rse_set_major_postcode(uint8_t major_postcode);

/**
 * \brief This function sets the minor postcode value.
 *
 * Platforms can use this to indicate their own custom
 * locations within the RSE boot.
 *
 * \param[in] minor_postcode  The minor postcode to write.
 */
void rse_set_minor_postcode(uint32_t minor_postcode);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_POSTCODES_H__ */
