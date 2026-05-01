/*
 * Copyright (c) 2024, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_ATTACK_TRACKING_COUNTER_H__
#define __RSE_ATTACK_TRACKING_COUNTER_H__

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief Increment the major attack tracking counter.
 *
 * \details The major counter tracks persistent attack events that must
 *          survive resets. Implementations may escalate or halt if the
 *          counter cannot be updated.
 *
 * \note    This function directly access the LFT counter in OTP without
 *          going through the OTP driver abstraction to ensure the less
 *          possible overhead
 */
void increment_attack_tracking_counter_major(void);

/**
 * \brief Increment the minor attack tracking counter.
 *
 * \details The minor counter is intended for transient attack events within the current
 *          execution context. Once its threshold is reached, it rolls over by
 *          incrementing the major attack tracking counter.
 */
void increment_attack_tracking_counter_minor(void);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_ATTACK_TRACKING_COUNTER_H__ */
