/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_BL1_RANDOM_H__
#define __RSE_BL1_RANDOM_H__

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int32_t rse_bl1_random_generate_fast(uint8_t *output, size_t output_size);
int32_t rse_bl1_random_generate_noise(uint8_t *output, size_t output_size);
void rse_bl1_random_set_noise_source_config(void);
void rse_bl1_random_set_sp800_90b_continuous_health_tests_thresholds(void);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_BL1_RANDOM_H__ */
