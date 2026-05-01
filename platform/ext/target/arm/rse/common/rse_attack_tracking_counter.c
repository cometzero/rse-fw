/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */


#include "rse_attack_tracking_counter.h"

#include "device_definition.h"
#include "tfm_hal_platform.h"
#include "rse_otp_dev.h"

#define MINOR_ATTACK_TRACKING_COUNTER_MAX 128
#define MAJOR_LFT_COUNTER_WORD_SIZE (sizeof(P_RSE_OTP_HEADER->lft_counter) / sizeof(uint32_t))

#ifdef LCM_OTPW_HAS_WRITE_ENABLE
static volatile uint32_t *get_otpw_write_enable_reg(void)
{
    return (volatile uint32_t *)(OTP_WRAPPER_BASE_S + OTPW_WRITE_ENABLE_REG_OFFSET);
}
#endif /* LCM_OTPW_HAS_WRITE_ENABLE */

void increment_attack_tracking_counter_major(void)
{
    /* Explict cast from uint8_t[] to uint32_t * so that we can iterate word-by-word */
    volatile uint32_t *ctr = (volatile uint32_t *)P_RSE_OTP_HEADER->lft_counter;
#ifdef LCM_OTPW_HAS_WRITE_ENABLE
    volatile uint32_t *otpw_write_enable_reg = get_otpw_write_enable_reg();
#endif

#ifndef NDEBUG
    /* In debug modes, catch this error to see if it is a programmer error */
    tfm_hal_system_halt();
#endif

#ifdef LCM_OTPW_HAS_WRITE_ENABLE
    *otpw_write_enable_reg = OTPW_WRITE_ENABLE_VALUE;
#endif

    for (uint32_t idx = 0; idx < MAJOR_LFT_COUNTER_WORD_SIZE; idx++) {
        const uint32_t tmp = ctr[idx] + 1;

        if (tmp > 0) {
            ctr[idx] = tmp;
            break;
        }
    }

#ifdef LCM_OTPW_HAS_WRITE_ENABLE
    *otpw_write_enable_reg = OTPW_WRITE_DISABLE_VALUE;
#endif
}

void increment_attack_tracking_counter_minor(void)
{
    /* Use the gretexreg so that the counter persists between boot stages */
    volatile uint32_t *tracking_counter = &((struct rse_sysctrl_t *)RSE_SYSCTRL_BASE_S)->gretexreg;

#ifndef NDEBUG
    /* In debug modes, catch this error to see if it is a programmer error */
    tfm_hal_system_halt();
#endif

    *tracking_counter += 1;

    if (*tracking_counter >= MINOR_ATTACK_TRACKING_COUNTER_MAX) {
        increment_attack_tracking_counter_major();
        *tracking_counter = 0;
    }
}
