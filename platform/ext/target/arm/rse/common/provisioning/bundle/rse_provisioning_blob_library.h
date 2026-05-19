/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_PROVISIONING_BLOB_LIBRARY_H__
#define __RSE_PROVISIONING_BLOB_LIBRARY_H__

#include <stddef.h>
#include <stdint.h>

#include "lcm_drv.h"
#include "rse_otp_layout.h"
#include "rse_permanently_disable_device.h"
#include "rse_provisioning_values.h"
#include "tfm_plat_defs.h"
#include "tfm_plat_nv_counters.h"

#define OTP_AREA_OFFSET_FROM_VALUES(values, area) ((values)->area##_area_info.offset)
#define OTP_AREA_SIZE_FROM_VALUES(values, area)   ((values)->area##_area_info.size)

#ifdef __cplusplus
extern "C" {
#endif

enum tfm_plat_err_t rse_blob_encrypt_area(const uint8_t *input, size_t input_size, uint8_t *output,
                                          size_t output_size, uint32_t area_offset,
                                          const uint8_t *key, size_t key_size);

enum tfm_plat_err_t rse_blob_check_area_is_empty(const uint8_t *area, size_t area_size);

enum tfm_plat_err_t rse_blob_write_area_zero_count(const uint8_t *area, size_t area_size,
                                                   volatile const uint32_t *zero_count_field);

enum tfm_plat_err_t rse_blob_generate_random_key(uint8_t *key_buf, size_t key_size);

enum tfm_plat_err_t rse_blob_erase_buffer_with_lfsr_random(uint8_t *buf, size_t buf_size);

#ifdef RSE_ENABLE_CHIP_OUTPUT_DATA
enum tfm_plat_err_t rse_blob_generate_cod(struct rse_non_secret_cm_provisioning_values_t *values,
                                          uint32_t *huk_buf, size_t huk_size);
#endif /* RSE_ENABLE_CHIP_OUTPUT_DATA */

enum tfm_plat_err_t rse_blob_aes_ctr_encrypt(const uint8_t *input, size_t input_size,
                                             const uint32_t *key, size_t key_size,
                                             const uint8_t *iv, size_t iv_size, uint8_t *output,
                                             size_t output_size);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_PROVISIONING_BLOB_LIBRARY_H__ */
