/*
 * Copyright (c) 2024 Arm Limited. All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <stdbool.h>

#include "rse_clocks.h"
#include "config_tfm.h"
#ifdef RSE_SUBPLATFORM_PLL_CONFIG_HOOK
#include "rse_persistent_data.h"
#if (RSE_ILCU_VERSION == 1)
#include "device_definition.h"
#include "rse_ilcu_regs.h"
#endif
#endif
#include "tfm_hal_device_header.h"

#ifdef RSE_SUBPLATFORM_PLL_CONFIG_HOOK
/**
 * \brief Persistent RSE clock configuration state.
 */
enum rse_clk_state_t {
    /** Initial state: PLL setup has not started and RSE uses REFCLK. */
    CLK_STATE_BOOTSTRAP_RSE_REFCLK = 0u,
    /** PLL setup was started and RSE must fall back to REFCLK on reset. */
    CLK_STATE_PLL_LOCKING = 1u,
    /** PLL setup has completed and RSE may use SYSPLL. */
    CLK_STATE_PLL_READY = 2u,
    /** PLL setup failed and RSE must stay on REFCLK. */
    CLK_STATE_PLL_FAILED = 3u,
};

static enum rse_clk_state_t rse_clock_get_state(void)
{
    uint32_t state =
        RSE_GET_PERSISTENT_DATA_FLAG(RSE_PERSISTENT_DATA_FLAGS_CLK_STATE);

    if (state > CLK_STATE_PLL_FAILED) {
        return CLK_STATE_BOOTSTRAP_RSE_REFCLK;
    }

    return (enum rse_clk_state_t)state;
}

static void rse_clock_set_state(enum rse_clk_state_t state)
{
    RSE_SET_PERSISTENT_DATA_FLAG(RSE_PERSISTENT_DATA_FLAGS_CLK_STATE, state);
}

#if (RSE_ILCU_VERSION == 1)
#define RSE_CLOCK_DIVIDER_SELECT_MAX  (0x3UL)

#if (RSE_CLOCK_DIVIDER_SELECT > RSE_CLOCK_DIVIDER_SELECT_MAX)
#error "RSE_CLOCK_DIVIDER_SELECT must be in the range 0..3"
#endif

#if (CC3XX_CLOCK_DIVIDER_SELECT > RSE_CLOCK_DIVIDER_SELECT_MAX)
#error "CC3XX_CLOCK_DIVIDER_SELECT must be in the range 0..3"
#endif

#if (CALIPTRA_CLOCK_DIVIDER_SELECT > RSE_CLOCK_DIVIDER_SELECT_MAX)
#error "CALIPTRA_CLOCK_DIVIDER_SELECT must be in the range 0..3"
#endif

#define RSE_CLOCK_FIELD_PTR(reg) \
    ((volatile uint32_t *)__builtin_assume_aligned((const void *)&(reg), \
                                                   sizeof(uint32_t)))
#define RSE_CLOCK_READ_FIELD(reg, mask, pos) \
    rse_clock_read_field(RSE_CLOCK_FIELD_PTR(reg), mask, pos)
#define RSE_CLOCK_WRITE_FIELD(reg, mask, pos, value) \
    rse_clock_write_field(RSE_CLOCK_FIELD_PTR(reg), mask, pos, value)
#define RSE_CLOCK_WAIT_FOR_FIELD(reg, mask, pos, value) \
    rse_clock_wait_for_field(RSE_CLOCK_FIELD_PTR(reg), mask, pos, value)
#define RSE_CLOCK_READ_DIVIDER(reg) \
    RSE_CLOCK_READ_FIELD(reg, RSE_ILCU_CLKDIV_CUR_MSK, \
                         RSE_ILCU_CLKDIV_CUR_POS)
#define RSE_CLOCK_WRITE_DIVIDER(reg, value) \
    RSE_CLOCK_WRITE_FIELD(reg, RSE_ILCU_CLKDIV_SELECT_MSK, \
                          RSE_ILCU_CLKDIV_SELECT_POS, value)
#define RSE_CLOCK_WAIT_FOR_DIVIDER(reg, value) \
    RSE_CLOCK_WAIT_FOR_FIELD(reg, RSE_ILCU_CLKDIV_CUR_MSK, \
                             RSE_ILCU_CLKDIV_CUR_POS, value)
#define RSE_CLOCK_MUX_IS_DIVIDED_SYSPLLCLK(reg) \
    (RSE_CLOCK_READ_FIELD(reg, RSE_ILCU_CLKMUX_CLKSELECT_CUR_MSK, \
                          RSE_ILCU_CLKMUX_CLKSELECT_CUR_POS) == \
     RSE_ILCU_CLKMUX_CLKSELECT_DIVIDED_SYSPLLCLK)
#define RSE_CLOCK_WRITE_MUX_DIVIDED_SYSPLLCLK(reg) \
    RSE_CLOCK_WRITE_FIELD(reg, RSE_ILCU_CLKMUX_CLKSELECT_MSK, \
                          RSE_ILCU_CLKMUX_CLKSELECT_POS, \
                          RSE_ILCU_CLKMUX_CLKSELECT_DIVIDED_SYSPLLCLK)
#define RSE_CLOCK_WAIT_FOR_MUX_DIVIDED_SYSPLLCLK(reg) \
    RSE_CLOCK_WAIT_FOR_FIELD(reg, RSE_ILCU_CLKMUX_CLKSELECT_CUR_MSK, \
                             RSE_ILCU_CLKMUX_CLKSELECT_CUR_POS, \
                             RSE_ILCU_CLKMUX_CLKSELECT_DIVIDED_SYSPLLCLK)

static inline uint32_t rse_clock_read_field(volatile uint32_t *reg,
                                            uint32_t mask,
                                            uint32_t pos)
{
    return (*reg & mask) >> pos;
}

static inline void rse_clock_write_field(volatile uint32_t *reg,
                                         uint32_t mask,
                                         uint32_t pos,
                                         uint32_t value)
{
    *reg = (value << pos) & mask;
}

static inline void rse_clock_wait_for_field(volatile uint32_t *reg,
                                            uint32_t mask,
                                            uint32_t pos,
                                            uint32_t value)
{
    while (rse_clock_read_field(reg, mask, pos) != value) {
    }
}
#endif /* RSE_ILCU_VERSION == 1 */

static bool rse_clock_pll_config_applied(void)
{
#if (RSE_ILCU_VERSION == 1)
    rse_ilcu_t *ilcu = (rse_ilcu_t *)ILCU_BASE_S;

    /* Treat the hook path as already configured once all divider and mux
     * status fields reflect the requested divided SYSPLL selections.
     */
    return ((RSE_CLOCK_READ_DIVIDER(ilcu->rse_clock_divider_ctrl) ==
             RSE_CLOCK_DIVIDER_SELECT) &&
            (RSE_CLOCK_MUX_IS_DIVIDED_SYSPLLCLK(ilcu->rse_clock_mux_ctrl)) &&
            (RSE_CLOCK_READ_DIVIDER(ilcu->crypto_clock_divider_ctrl) ==
             CC3XX_CLOCK_DIVIDER_SELECT) &&
            (RSE_CLOCK_MUX_IS_DIVIDED_SYSPLLCLK(ilcu->crypto_clock_mux_ctrl))
#ifdef RSE_HAS_CALIPTRA
            &&
            (RSE_CLOCK_READ_DIVIDER(ilcu->caliptra_clock_divider_ctrl) ==
             CALIPTRA_CLOCK_DIVIDER_SELECT) &&
            (RSE_CLOCK_MUX_IS_DIVIDED_SYSPLLCLK(
                 ilcu->caliptra_clock_mux_ctrl))
#endif
    );
#else
    return false;
#endif /* RSE_ILCU_VERSION == 1 */
}

static void rse_clock_select_divided_syspll(void)
{
#if (RSE_ILCU_VERSION == 1)
    rse_ilcu_t *ilcu = (rse_ilcu_t *)ILCU_BASE_S;

    /* Program the ILCU divider selections before switching any consumers over
     * to the divided SYSPLL clock path.
     */
    RSE_CLOCK_WRITE_DIVIDER(ilcu->rse_clock_divider_ctrl,
                            RSE_CLOCK_DIVIDER_SELECT);
    RSE_CLOCK_WAIT_FOR_DIVIDER(ilcu->rse_clock_divider_ctrl,
                               RSE_CLOCK_DIVIDER_SELECT);

    RSE_CLOCK_WRITE_DIVIDER(ilcu->crypto_clock_divider_ctrl,
                            CC3XX_CLOCK_DIVIDER_SELECT);
    RSE_CLOCK_WAIT_FOR_DIVIDER(ilcu->crypto_clock_divider_ctrl,
                               CC3XX_CLOCK_DIVIDER_SELECT);

#ifdef RSE_HAS_CALIPTRA
    RSE_CLOCK_WRITE_DIVIDER(ilcu->caliptra_clock_divider_ctrl,
                            CALIPTRA_CLOCK_DIVIDER_SELECT);
    RSE_CLOCK_WAIT_FOR_DIVIDER(ilcu->caliptra_clock_divider_ctrl,
                               CALIPTRA_CLOCK_DIVIDER_SELECT);
#endif

    /* Once the divider outputs are stable, move each consumer mux to the
     * divided SYSPLL source and wait for the hardware to report the change.
     */
    RSE_CLOCK_WRITE_MUX_DIVIDED_SYSPLLCLK(ilcu->crypto_clock_mux_ctrl);
    RSE_CLOCK_WAIT_FOR_MUX_DIVIDED_SYSPLLCLK(ilcu->crypto_clock_mux_ctrl);

#ifdef RSE_HAS_CALIPTRA
    RSE_CLOCK_WRITE_MUX_DIVIDED_SYSPLLCLK(ilcu->caliptra_clock_mux_ctrl);
    RSE_CLOCK_WAIT_FOR_MUX_DIVIDED_SYSPLLCLK(ilcu->caliptra_clock_mux_ctrl);
#endif

    RSE_CLOCK_WRITE_MUX_DIVIDED_SYSPLLCLK(ilcu->rse_clock_mux_ctrl);
    RSE_CLOCK_WAIT_FOR_MUX_DIVIDED_SYSPLLCLK(ilcu->rse_clock_mux_ctrl);
#endif /* RSE_ILCU_VERSION == 1 */
}

static int rse_clock_config_with_subplatform_pll(void)
{
    enum rse_clk_state_t clk_state = rse_clock_get_state();

    /* The ILCU clock divider and mux registers are retained during secure
     * provisioning. If they already reflect the requested SYSPLL clock path,
     * leave the clock configuration untouched.
     */
    if (rse_clock_pll_config_applied()) {
        rse_clock_set_state(CLK_STATE_PLL_READY);
        return 0;
    }

    /* A previous boot started SYSPLL setup but reset before completing it.
     * Leave the ILCU muxes on their default REFCLK path and record that the
     * attempt did not complete.
     */
    if (clk_state == CLK_STATE_PLL_LOCKING) {
        rse_clock_set_state(CLK_STATE_PLL_FAILED);
        return 0;
    }

    /* SYSPLL setup already failed on an earlier attempt. Keep booting from
     * the default REFCLK path instead of retrying and risking another reset
     * loop.
     */
    if (clk_state == CLK_STATE_PLL_FAILED) {
        return 0;
    }

#ifdef RSE_SUBPLATFORM_SKIP_PLL_RELOCK_ON_COLD_RESET
    /* This opt-in assumes the subplatform SYSPLL remains configured and
     * locked across cold reset. The ILCU divider and mux selection is still
     * restored for this boot.
     */
    if (clk_state == CLK_STATE_PLL_READY) {
        rse_clock_select_divided_syspll();
        return 0;
    }
#endif

    rse_clock_set_state(CLK_STATE_PLL_LOCKING);

    if (rse_subplatform_pll_config() != 0) {
        rse_clock_set_state(CLK_STATE_PLL_FAILED);
        return 0;
    }

    if (rse_subplatform_post_pll_clock_config() != 0) {
        rse_clock_set_state(CLK_STATE_PLL_FAILED);
        return 0;
    }

    rse_clock_select_divided_syspll();
    rse_clock_set_state(CLK_STATE_PLL_READY);
    return 0;
}
#endif /* RSE_SUBPLATFORM_PLL_CONFIG_HOOK */

#ifndef RSE_SUBPLATFORM_PLL_CONFIG_HOOK
static int rse_clock_config_default(void)
{
    struct rse_sysctrl_t *sysctrl = (struct rse_sysctrl_t *)RSE_SYSCTRL_BASE_S;

    uint32_t sysclkstatus = (sysctrl->clk_cfg1 & CLK_CFG1_SYSCLKCFGSTATUS_MASK)
                            >> CLK_CFG1_SYSCLKCFGSTATUS_POS;
    uint32_t sysclkcfg = (sysctrl->clk_cfg1 & CLK_CFG1_SYSCLKCFG_MASK)
                         >> CLK_CFG1_SYSCLKCFG_POS;

    /* Check that the targeted CLKCFGSTATUS field matches its associated CLKCFG
     * value before the write occurs.
     */
    if (sysclkstatus != sysclkcfg) {
        return -1;
    }

    /* Configure SYSCLK. CPU0CLK is tied to SYSCLK. */
    sysctrl->clk_cfg1 = (SYSCLKCFG_VAL << CLK_CFG1_SYSCLKCFG_POS)
                        & CLK_CFG1_SYSCLKCFG_MASK;

    /* After writing to each CLKCFG field, poll the associated CLKCFGSTATUS
     * field until CLKCFGSTATUS is the same as CLKCFG before doing any other
     * operations.
     */
    do {
        sysclkstatus = (sysctrl->clk_cfg1 & CLK_CFG1_SYSCLKCFGSTATUS_MASK)
                       >> CLK_CFG1_SYSCLKCFGSTATUS_POS;
        sysclkcfg = (sysctrl->clk_cfg1 & CLK_CFG1_SYSCLKCFG_MASK)
                    >> CLK_CFG1_SYSCLKCFG_POS;
    } while (sysclkstatus != sysclkcfg);

    return 0;
}
#endif /* !RSE_SUBPLATFORM_PLL_CONFIG_HOOK */

int rse_clock_config(void)
{
#ifdef RSE_SUBPLATFORM_PLL_CONFIG_HOOK
    return rse_clock_config_with_subplatform_pll();
#else
    return rse_clock_config_default();
#endif
}

uint32_t rse_get_sysclk(void)
{
    /* Secure SysTick calibration value. CPU0CFGSSTCALIB[23:0] TENMS: Integer
     * value to compute a 10ms (100Hz) delay from the CPU0CLK.
     */
    uint32_t calib = SysTick->CALIB & SysTick_CALIB_TENMS_Msk;

    /* Calculate CPU0CLK as 100 * calibration value if available, otherwise
     * use statically-defined SYSCLK value. CPU0CLK is tied to SYSCLK.
     */
    return (calib == 0) ? SYSCLK : (100 * calib);
}
