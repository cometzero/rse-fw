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

/**
 * \brief Generic RSE major postcodes.
 *
 * Hardware-configured postcodes are reserved. Software may only set values
 * from ::RSE_MAJOR_POSTCODE_ROM_BOOT_START. Platform-specific headers define
 * the encoded BOOT_INFO values for these postcode names.
 */
#define RSE_POSTCODE_VALUE_INVALID UINT8_MAX

#include "rse_postcode_values.h"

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

#define POSTCODE_MAJ_OFFSET RSE_POSTCODE_MAJ_OFFSET
#define POSTCODE_MAJ_MASK ((1UL << RSE_POSTCODE_MAJ_WIDTH) - 1UL)
#define POSTCODE_MIN_OFFSET RSE_POSTCODE_MIN_OFFSET
#define POSTCODE_MIN_MASK ((1UL << RSE_POSTCODE_MIN_WIDTH) - 1UL)

/**
 * \brief This function sets the major postcode value.
 *
 * \param[in] postcode  The major postcode to write.
 */
static inline __attribute__ ((always_inline))
void rse_set_major_postcode(uint32_t postcode)
{
#ifdef RSE_ENABLE_DCSU_PROVISIONING_COMMS
    if (postcode == RSE_POSTCODE_VALUE_INVALID) {
        return;
    }

    assert(postcode <= POSTCODE_MAJ_MASK);
    /* Postcode major cannot be one of the
     * HW or DMA ICS reserved values
     */
    assert((postcode != RSE_MAJOR_POSTCODE_RESET) &&
           (postcode != RSE_MAJOR_POSTCODE_OTP_READY) &&
           (postcode != RSE_MAJOR_POSTCODE_LCS_VALID) &&
           (postcode != RSE_MAJOR_POSTCODE_HW_INTEGRITY_DONE));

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
