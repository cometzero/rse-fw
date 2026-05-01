/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "lfsr_delay.h"
#include "rse_persistent_data.h"
#include <assert.h>
#include <stdbool.h>
#include "cmsis_compiler.h"
#ifndef LFSR_DELAY_NO_RESEED
#include "psa/crypto.h"
#endif /* !LFSR_DELAY_NO_RESEED */

#include <stdint.h>
#include <string.h>

/* Fixed non-zero seed for deterministic pseudo-random sequence. */
#define LFSR_DELAY_DEFAULT_STATE 0x9E3779B9U

/* Galois LFSR feedback mask for x^32 + x^22 + x^2 + x + 1. */
#define LFSR_DELAY_FEEDBACK_MASK 0x80200003U

#ifndef LFSR_DELAY_RESEED_INTERVAL
#define LFSR_DELAY_RESEED_INTERVAL 1024U
#endif /* LFSR_DELAY_RESEED_INTERVAL */

#ifndef LFSR_DELAY_NO_RESEED
static bool reseed_in_progress;
static uint32_t reseed_suspend_count;
#endif /* !LFSR_DELAY_NO_RESEED */

static struct rse_lfsr_delay_state_t *get_delay_state(void)
{
    return &RSE_PERSISTENT_DATA->bl1_data.lfsr_delay_state;
}

static void set_delay_state(struct rse_lfsr_delay_state_t *delay_state,
                            uint32_t state)
{
    if (state == 0U) {
        state = LFSR_DELAY_DEFAULT_STATE;
    }

    delay_state->state = state;
    delay_state->count = 0U;
}

static uint32_t seed_to_state(const uint8_t *seed, size_t seed_len)
{
    uint32_t state = 0U;
    size_t offset = 0U;

    while (offset < seed_len) {
        uint32_t word = 0U;
        size_t copy_len = seed_len - offset;

        if (copy_len > sizeof(word)) {
            copy_len = sizeof(word);
        }

        memcpy(&word, seed + offset, copy_len);
        state ^= word;
        offset += copy_len;
    }

    return state;
}

static uint32_t lfsr_next(struct rse_lfsr_delay_state_t *delay_state)
{
    uint32_t state = delay_state->state;

    if (state == 0U) {
        state = LFSR_DELAY_DEFAULT_STATE;
    }

    if ((state & 1U) != 0U) {
        state = (state >> 1) ^ LFSR_DELAY_FEEDBACK_MASK;
    } else {
        state >>= 1;
    }

    delay_state->state = state;

    return state;
}

static void reseed_delay_state(struct rse_lfsr_delay_state_t *delay_state)
{
#ifdef LFSR_DELAY_NO_RESEED
    assert(false);
    delay_state->count = 0U;
#else
    uint32_t seed;
    psa_status_t status;

    /* The PSA random path can use hardened copies, which also add delays. */
    reseed_in_progress = true;
    delay_state->count = 0U;
    status = psa_generate_random((uint8_t *)&seed, sizeof(seed));
    reseed_in_progress = false;

    assert(status == PSA_SUCCESS);
    if (status == PSA_SUCCESS) {
        set_delay_state(delay_state, seed);
    } else {
        delay_state->count = 0U;
    }
#endif /* LFSR_DELAY_NO_RESEED */
}

void lfsr_delay_suspend_reseed(void)
{
#ifndef LFSR_DELAY_NO_RESEED
    reseed_suspend_count++;
#endif /* !LFSR_DELAY_NO_RESEED */
}

void lfsr_delay_resume_reseed(void)
{
#ifndef LFSR_DELAY_NO_RESEED
    assert(reseed_suspend_count > 0U);
    if (reseed_suspend_count > 0U) {
        reseed_suspend_count--;
    }
#endif /* !LFSR_DELAY_NO_RESEED */
}

/* Insert a pseudo-random delay.
 *
 * The delay count is limited to 5 bits, so the busy-wait loop runs
 * for 0 to 31 iterations. This keeps the delay bounded and aligned
 * with the KMU 32-cycle random-delay fallback.
 */
void lfsr_delay_random(void)
{
    struct rse_lfsr_delay_state_t *delay_state = get_delay_state();
    volatile uint32_t n = lfsr_next(delay_state) & 0x1FU;

#ifdef LFSR_DELAY_NO_RESEED
    delay_state->count++;
    if (delay_state->count >= LFSR_DELAY_RESEED_INTERVAL) {
        reseed_delay_state(delay_state);
    }
#else
    if (!reseed_in_progress) {
        delay_state->count++;
        if ((delay_state->count >= LFSR_DELAY_RESEED_INTERVAL) &&
            (reseed_suspend_count == 0U)) {
            reseed_delay_state(delay_state);
        }
    }
#endif /* LFSR_DELAY_NO_RESEED */

    while (n-- != 0U) {
        __NOP();
    }
}

void lfsr_delay_seed(const uint8_t *seed, size_t seed_len)
{
    uint32_t state;

    if ((seed == NULL) || (seed_len == 0U)) {
        set_delay_state(get_delay_state(), LFSR_DELAY_DEFAULT_STATE);
        return;
    }

    state = seed_to_state(seed, seed_len);
    set_delay_state(get_delay_state(), state);
}
