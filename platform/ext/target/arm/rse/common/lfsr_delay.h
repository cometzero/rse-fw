/*
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef RSE_LFSR_DELAY_H
#define RSE_LFSR_DELAY_H

#include <stddef.h>
#include <stdint.h>

/**
 * @brief Seed the LFSR delay generator state
 *
 * Stores the delay generator state in RSE persistent data. If the supplied
 * seed is NULL, empty, or resolves to an all-zero internal state, a built-in
 * non-zero default seed is used instead.
 *
 * @param[in] seed      Buffer containing seed bytes
 * @param[in] seed_len  Size in bytes of the @p seed buffer
 */
void lfsr_delay_seed(const uint8_t *seed, size_t seed_len);

/**
 * @brief Defer PSA-based delay reseeding in unsafe call paths
 *
 * Delay count still advances while reseeds are suspended. The next
 * unsuspended delay performs the pending reseed.
 */
void lfsr_delay_suspend_reseed(void);
void lfsr_delay_resume_reseed(void);

/**
 * @brief Insert a bounded pseudo-random delay
 *
 * Advances the internal generator state and inserts a short busy-wait delay
 * derived from it.
 */
void lfsr_delay_random(void);

#endif /* RSE_LFSR_DELAY_H */
