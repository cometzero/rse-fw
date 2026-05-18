/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stddef.h>
#include <stdint.h>

#include "caliptra_fuse_map.h"
#include "device_definition.h"
#include "lcm_drv.h"
#include "rse_otp_dev.h"
#include "rse_zero_count.h"
#include "tfm_utils.h"

#define CALIPTRA_PROT_FIELD_OFFSET(member_) \
    ((uint32_t)offsetof(struct rse_otp_caliptra_area_t, member_))

_Static_assert(CALIPTRA_OTP_OFFSET_S + sizeof(struct rse_otp_caliptra_area_t) <= RSE_OTP_SIZE,
    "Caliptra OTP area exceeds OTP size");

struct zero_count_caliptra_region_details_t {
    uint32_t protected_area_offset;  /**< Offset of the region start in OTP */
    uint32_t protected_area_end;     /**< Offset of the region end in OTP */
    uint32_t zero_count_area_offset; /**< Offset of the zero count */
    uint32_t zero_count_bit_shift;   /**< Bit offset of the zero-count field */
    uint32_t zero_count_bit_mask;    /**< Mask of the zero-count field */
};

static const struct zero_count_caliptra_region_details_t
    caliptra_zc_region_details_map[] = {
    {
        .protected_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region1.uds_seed),
        .protected_area_end = CALIPTRA_PROT_FIELD_OFFSET(region1.zero_count),
        .zero_count_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region1.zero_count),
        .zero_count_bit_shift = 0,
        .zero_count_bit_mask = 0x1FF,
    },
    {
        .protected_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region2.field_entropy0),
        .protected_area_end = CALIPTRA_PROT_FIELD_OFFSET(region2.field_entropy1),
        .zero_count_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region2.zero_count),
        .zero_count_bit_shift = 0,
        .zero_count_bit_mask = 0x7F,
    },
    {
        .protected_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region2.field_entropy1),
        .protected_area_end = CALIPTRA_PROT_FIELD_OFFSET(region2.zero_count),
        .zero_count_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region2.zero_count),
        .zero_count_bit_shift = 16,
        .zero_count_bit_mask = 0x7F,
    },
    {
        .protected_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region3.vendor_pk_hash),
        .protected_area_end = CALIPTRA_PROT_FIELD_OFFSET(region3.zero_count),
        .zero_count_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region3.zero_count),
        .zero_count_bit_shift = 0,
        .zero_count_bit_mask = 0x7FF,
    },
    {
        .protected_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region4.owner_pk_hash),
        .protected_area_end = CALIPTRA_PROT_FIELD_OFFSET(region4.policy),
        .zero_count_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region4.zero_count),
        .zero_count_bit_shift = 0,
        .zero_count_bit_mask = 0x1FF,
    },
    {
        .protected_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region4.policy),
        .protected_area_end = CALIPTRA_PROT_FIELD_OFFSET(region4.zero_count),
        .zero_count_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region4.zero_count),
        .zero_count_bit_shift = 16,
        .zero_count_bit_mask = 0x1F,
    },
    {
        .protected_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region6.noise_source_ring_select),
        .protected_area_end = CALIPTRA_PROT_FIELD_OFFSET(region6.zero_count),
        .zero_count_area_offset = CALIPTRA_PROT_FIELD_OFFSET(region6.zero_count),
        .zero_count_bit_shift = 0,
        .zero_count_bit_mask = 0xFF,
    },
};

static enum tfm_plat_err_t rse_zc_caliptra_region_write_zero_count(const uint8_t *caliptra_fuse_map,
                                                                   const struct zero_count_caliptra_region_details_t *region)
{
    enum lcm_error_t lcm_err;
    enum tfm_plat_err_t res;
    uint32_t zero_count;
    uint32_t stored_zero_count;
    const uint32_t *zero_count_ptr = (const uint32_t *)(caliptra_fuse_map +
                                                        region->zero_count_area_offset);

    /* Zero count area must be clear */
    if ((*zero_count_ptr >> region->zero_count_bit_shift) & region->zero_count_bit_mask) {
        return TFM_PLAT_ERR_INVALID_INPUT;
    }

    res = rse_count_zero_bits(((uint8_t *)caliptra_fuse_map + region->protected_area_offset),
                              region->protected_area_end - region->protected_area_offset,
                              &zero_count);
    if (res != TFM_PLAT_ERR_SUCCESS) {
        return res;
    }

    stored_zero_count = *zero_count_ptr;
    stored_zero_count |=
        (zero_count & region->zero_count_bit_mask) << region->zero_count_bit_shift;

    lcm_err = lcm_otp_write(&LCM_DEV_S,
                            CALIPTRA_OTP_OFFSET_S + region->zero_count_area_offset,
                            sizeof(stored_zero_count),
                            (const uint8_t *)&stored_zero_count);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_zc_caliptra_set_all_zero_counts(void)
{
    for (uint8_t region_id = 0;
         region_id < ARRAY_SIZE(caliptra_zc_region_details_map);
         region_id++) {

        enum tfm_plat_err_t res =
            rse_zc_caliptra_region_write_zero_count((const uint8_t *)OTP_CALIPTRA_BASE_S,
                                                    &caliptra_zc_region_details_map[region_id]);
        if (res != TFM_PLAT_ERR_SUCCESS) {
            return res;
        }
    }

    return TFM_PLAT_ERR_SUCCESS;
}
