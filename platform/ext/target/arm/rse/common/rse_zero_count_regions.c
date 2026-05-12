/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#include <stdint.h>
#include <string.h>

#include "device_definition.h"
#include "fatal_error.h"
#include "lcm_drv.h"
#include "rse_otp_dev.h"
#ifdef RSE_OTP_AREA_AUTHENTICATION
#include "rse_otp_area_auth.h"
#endif /* RSE_OTP_AREA_AUTHENTICATION */
#include "rse_zero_count.h"
#include "rse_zero_count_regions.h"
#include "tfm_plat_otp.h"
#ifdef RSE_OTP_AREA_AUTHENTICATION
#include "crypto_opaque_key_ids.h"
#include "psa/crypto.h"
#endif /* RSE_OTP_AREA_AUTHENTICATION */

struct zero_count_region_details_t {
    uint32_t region_start_offset; /**< Offset of the region start in OTP */
    uint32_t region_size;         /**< Size of the region in bytes */
    uint32_t zero_count_offset;   /**< Offset of the zero-count field */
    bool skip_write_if_empty;     /**< Skip writing zero count if area is empty */

#ifdef RSE_OTP_AREA_AUTHENTICATION
    psa_key_id_t key_id;          /**< Key used for authentication */

    /**
     * Cached copy of the region start.
     *
     * \note CMAC computation may perform unaligned accesses to the OTP.
     *       Therefore, the region is copied into a scratch buffer where
     *       the CMAC tag can be computed safely.
     */
    uint8_t *cached_region_start;
#endif /* RSE_OTP_AREA_AUTHENTICATION */
};

#if defined(RSE_OTP_AREA_AUTHENTICATION) && defined(RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION)
static uint8_t cm_security_characterization_cache[
    sizeof(P_RSE_OTP_CM->security_characterization) -
    sizeof(P_RSE_OTP_CM->security_characterization.cm_char_zc)];
#endif /* RSE_OTP_AREA_AUTHENTICATION && RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION */

static enum tfm_plat_err_t reload_region_area_info(enum zero_count_regions_t region_id)
{
    if ((region_id >= ZC_OTP_CM_ROTPK_AREA_R0) && (region_id <= ZC_OTP_CM_ROTPK_AREA_RMAX)) {
        region_id = ZC_OTP_CM_ROTPK_AREA;
    } else if ((region_id >= ZC_OTP_DM_ROTPK_AREA_R0) && (region_id <= ZC_OTP_DM_ROTPK_AREA_RMAX)) {
        region_id = ZC_OTP_DM_ROTPK_AREA;
    }

    switch (region_id) {
    case ZC_OTP_CM_AREA:
    case ZC_OTP_CM_SECURITY_CHARACTERIZATION:
    case ZC_OTP_CM_ROTPK_AREA:
        cm_area_info.raw_data = P_RSE_OTP_HEADER->cm_area_info.raw_data;
        if (!P_RSE_OTP_CM_IS_VALID) {
            FATAL_ERR(TFM_PLAT_ERR_ZERO_COUNT_REGIONS_CM_AREA_INVALID);
            return TFM_PLAT_ERR_ZERO_COUNT_REGIONS_CM_AREA_INVALID;
        }

        if (region_id == ZC_OTP_CM_ROTPK_AREA) {
            cm_rotpk_area_info.offset = cm_area_info.offset + cm_area_info.size -
                                        sizeof(P_RSE_OTP_CM->rotpk_areas);
            cm_rotpk_area_info.size = sizeof(struct rse_otp_cm_rotpk_area_t);
        }
        break;

    case ZC_OTP_BL1_PATCH_AREA:
        bl1_patch_area_info.raw_data = P_RSE_OTP_HEADER->bl1_patch_area_info.raw_data;
        if (!P_RSE_OTP_BL1_PATCH_IS_VALID) {
            FATAL_ERR(TFM_PLAT_ERR_ZERO_COUNT_REGIONS_BL1_PATCH_AREA_INVALID);
            return TFM_PLAT_ERR_ZERO_COUNT_REGIONS_BL1_PATCH_AREA_INVALID;
        }
        break;

    case ZC_OTP_DM_AREA:
    case ZC_OTP_DM_ROTPK_AREA:
        dm_area_info.raw_data = P_RSE_OTP_HEADER->dm_area_info.raw_data;
        if (!P_RSE_OTP_DM_IS_VALID) {
            FATAL_ERR(TFM_PLAT_ERR_ZERO_COUNT_REGIONS_DM_AREA_INVALID);
            return TFM_PLAT_ERR_ZERO_COUNT_REGIONS_DM_AREA_INVALID;
        }

        if (region_id == ZC_OTP_DM_ROTPK_AREA) {
            dm_rotpk_area_info.offset = dm_area_info.offset + dm_area_info.size -
                                        sizeof(P_RSE_OTP_DM->rotpk_areas);
            dm_rotpk_area_info.size = sizeof(struct rse_otp_dm_rotpk_area_t);
        }
        break;

    default:
        break;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

static enum tfm_plat_err_t get_zero_count_region(enum zero_count_regions_t region_id,
                                                 struct zero_count_region_details_t *region_details)
{
    uint32_t rotpk_index;
    uint32_t rotpk_base_offset;

    if ((region_id >= ZC_OTP_CM_ROTPK_AREA_R0)
        && (region_id <= ZC_OTP_CM_ROTPK_AREA_RMAX)) {
        rotpk_index = region_id - ZC_OTP_CM_ROTPK_AREA_R0;
        rotpk_base_offset = cm_area_info.offset + cm_area_info.size
            - sizeof(P_RSE_OTP_CM->rotpk_areas)
            + (sizeof(struct rse_otp_cm_rotpk_area_t) * rotpk_index);
        region_details->region_start_offset = rotpk_base_offset + sizeof(uint32_t);
        region_details->region_size = sizeof(struct rse_otp_cm_rotpk_area_t) - sizeof(uint32_t);
        region_details->zero_count_offset = rotpk_base_offset;
#ifdef RSE_OTP_AREA_AUTHENTICATION
        region_details->key_id = PSA_OPAQUE_KEY_ID_CM_OTP_AREA_AUTHENTICATION_KEY;
        region_details->cached_region_start =
            (uint8_t *)&RSE_PERSISTENT_DATA->rotpk_data.cm_rotpk_area;
#endif /* RSE_OTP_AREA_AUTHENTICATION */
        return TFM_PLAT_ERR_SUCCESS;
    }

    if ((region_id >= ZC_OTP_DM_ROTPK_AREA_R0)
        && (region_id <= ZC_OTP_DM_ROTPK_AREA_RMAX)) {
        rotpk_index = region_id - ZC_OTP_DM_ROTPK_AREA_R0;
        rotpk_base_offset = dm_area_info.offset + dm_area_info.size
            - sizeof(P_RSE_OTP_DM->rotpk_areas)
            + (sizeof(struct rse_otp_dm_rotpk_area_t) * rotpk_index);
        region_details->region_start_offset = rotpk_base_offset + sizeof(uint32_t);
        region_details->region_size = sizeof(struct rse_otp_dm_rotpk_area_t) - sizeof(uint32_t);
        region_details->zero_count_offset = rotpk_base_offset;
#ifdef RSE_OTP_AREA_AUTHENTICATION
        region_details->key_id = PSA_OPAQUE_KEY_ID_DM_OTP_AREA_AUTHENTICATION_KEY;
        region_details->cached_region_start =
            (uint8_t *)&RSE_PERSISTENT_DATA->rotpk_data.dm_rotpk_area;
#endif /* RSE_OTP_AREA_AUTHENTICATION */
        return TFM_PLAT_ERR_SUCCESS;
    }

    switch (region_id)
    {
    case ZC_OTP_HEADER_CM_AREA:
        region_details->region_start_offset = offsetof(struct rse_otp_header_area_t, cm_area_info.raw_data);
        region_details->region_size = sizeof(P_RSE_OTP_HEADER->cm_area_info.raw_data);
        region_details->zero_count_offset = offsetof(struct rse_otp_header_area_t, cm_area_info_zero_count);
        break;

    case ZC_OTP_HEADER_BL1_PATCH_AREA:
        region_details->region_start_offset = offsetof(struct rse_otp_header_area_t, bl1_patch_area_info.raw_data);
        region_details->region_size = sizeof(P_RSE_OTP_HEADER->bl1_patch_area_info.raw_data);
        region_details->zero_count_offset = offsetof(struct rse_otp_header_area_t, bl1_patch_area_info_zero_count);
        break;

    case ZC_OTP_HEADER_DM_AREA:
        region_details->region_start_offset = offsetof(struct rse_otp_header_area_t, dm_area_info.raw_data);
        region_details->region_size = sizeof(P_RSE_OTP_HEADER->dm_area_info.raw_data);
        region_details->zero_count_offset = offsetof(struct rse_otp_header_area_t, dm_area_info_zero_count);
        break;

    case ZC_OTP_HEADER_DYNAMIC_AREA:
        region_details->region_start_offset = offsetof(struct rse_otp_header_area_t, dynamic_area_info.raw_data);
        region_details->region_size = sizeof(P_RSE_OTP_HEADER->dynamic_area_info.raw_data);
        region_details->zero_count_offset = offsetof(struct rse_otp_header_area_t, dynamic_area_info_zero_count);
        break;

    case ZC_OTP_HEADER_SOC_AREA:
        region_details->region_start_offset = offsetof(struct rse_otp_header_area_t, soc_area_info.raw_data);
        region_details->region_size = sizeof(P_RSE_OTP_HEADER->soc_area_info.raw_data);
        region_details->zero_count_offset = offsetof(struct rse_otp_header_area_t, soc_area_info_zero_count);
        break;

    case ZC_OTP_CM_AREA:
        region_details->region_start_offset = cm_area_info.offset +
            offsetof(struct rse_otp_cm_area_t, zero_count) + sizeof(uint32_t);
#ifdef RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION
        region_details->region_size =
            offsetof(struct rse_otp_cm_area_t, security_characterization) - sizeof(uint32_t);
#else
        region_details->region_size = cm_area_info.size - sizeof(uint32_t) -
            sizeof(P_RSE_OTP_CM->rotpk_areas);
#endif
        region_details->zero_count_offset = cm_area_info.offset +
            offsetof(struct rse_otp_cm_area_t, zero_count);
        break;

#ifdef RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION
    case ZC_OTP_CM_SECURITY_CHARACTERIZATION:
        region_details->region_start_offset = cm_area_info.offset +
            offsetof(struct rse_otp_cm_area_t,
                     security_characterization.cm_char_zc) + sizeof(uint32_t);
        region_details->region_size =
            sizeof(P_RSE_OTP_CM->security_characterization) -
            sizeof(P_RSE_OTP_CM->security_characterization.cm_char_zc);
        region_details->zero_count_offset = cm_area_info.offset +
            offsetof(struct rse_otp_cm_area_t,
                     security_characterization.cm_char_zc);
        region_details->skip_write_if_empty = true;
#ifdef RSE_OTP_AREA_AUTHENTICATION
        region_details->key_id = PSA_OPAQUE_KEY_ID_CM_OTP_AREA_AUTHENTICATION_KEY;
        region_details->cached_region_start = cm_security_characterization_cache;
#endif /* RSE_OTP_AREA_AUTHENTICATION */
        break;
#endif /* RSE_OTP_HAS_CM_SECURITY_CHARACTERIZATION */

    case ZC_OTP_CM_ROTPK_AREA:
        region_details->region_start_offset = cm_rotpk_area_info.offset + offsetof(struct rse_otp_cm_rotpk_area_t, zero_count) + sizeof(uint32_t);
        region_details->region_size = cm_rotpk_area_info.size - sizeof(uint32_t);
        region_details->zero_count_offset = cm_rotpk_area_info.offset + offsetof(struct rse_otp_cm_rotpk_area_t, zero_count);
#ifdef RSE_OTP_AREA_AUTHENTICATION
        region_details->key_id = PSA_OPAQUE_KEY_ID_CM_OTP_AREA_AUTHENTICATION_KEY;
        region_details->cached_region_start =
            (uint8_t *)&RSE_PERSISTENT_DATA->rotpk_data.cm_rotpk_area;
#endif /* RSE_OTP_AREA_AUTHENTICATION */
        break;

    case ZC_OTP_BL1_PATCH_AREA:
        region_details->region_start_offset = bl1_patch_area_info.offset + offsetof(struct rse_otp_bl1_patch_area_t, zero_count) + sizeof(uint32_t);
        region_details->region_size = bl1_patch_area_info.size - sizeof(uint32_t);
        region_details->zero_count_offset = bl1_patch_area_info.offset + offsetof(struct rse_otp_bl1_patch_area_t, zero_count);
        break;

    case ZC_OTP_DM_AREA:
        region_details->region_start_offset = dm_area_info.offset + offsetof(struct rse_otp_dm_area_t, zero_count) + sizeof(uint32_t);
        region_details->region_size = dm_area_info.size - sizeof(uint32_t) - sizeof(P_RSE_OTP_DM->rotpk_areas);
        region_details->zero_count_offset = dm_area_info.offset + offsetof(struct rse_otp_dm_area_t, zero_count);
        break;

    case ZC_OTP_DM_ROTPK_AREA:
        region_details->region_start_offset = dm_rotpk_area_info.offset + offsetof(struct rse_otp_dm_rotpk_area_t, zero_count) + sizeof(uint32_t);
        region_details->region_size = dm_rotpk_area_info.size - sizeof(uint32_t);
        region_details->zero_count_offset = dm_rotpk_area_info.offset + offsetof(struct rse_otp_dm_rotpk_area_t, zero_count);
#ifdef RSE_OTP_AREA_AUTHENTICATION
        region_details->key_id = PSA_OPAQUE_KEY_ID_DM_OTP_AREA_AUTHENTICATION_KEY;
        region_details->cached_region_start =
            (uint8_t *)&RSE_PERSISTENT_DATA->rotpk_data.dm_rotpk_area;
#endif /* RSE_OTP_AREA_AUTHENTICATION */
        break;

#ifdef RSE_OTP_HAS_SOC_AREA
    case ZC_OTP_SOC_AREA_UID:
        region_details->region_start_offset = soc_area_info.offset + offsetof(struct rse_otp_soc_area_t, soc_id_area.unique_id);
        region_details->region_size = sizeof(P_RSE_OTP_SOC_ID->unique_id);
        region_details->zero_count_offset = soc_area_info.offset + offsetof(struct rse_otp_soc_area_t, soc_id_area.zero_count_unique_id);
        break;

    case ZC_OTP_SOC_AREA_IDS:
        region_details->region_start_offset = soc_area_info.offset + offsetof(struct rse_otp_soc_area_t, soc_id_area.family_id);
        region_details->region_size =
            sizeof(P_RSE_OTP_SOC_ID->family_id) + sizeof(P_RSE_OTP_SOC_ID->ieee_ecid);
        region_details->zero_count_offset = soc_area_info.offset + offsetof(struct rse_otp_soc_area_t, soc_id_area.zero_count_id);
        break;

    case ZC_OTP_SOC_CFG_DATA:
        region_details->region_start_offset = soc_area_info.offset + offsetof(struct rse_otp_soc_area_t, soc_cfg_area.soc_cfg_data_zc) + sizeof(uint32_t);
        region_details->region_size = sizeof(P_RSE_OTP_SOC->soc_cfg_area) - sizeof(uint32_t);
        region_details->zero_count_offset = soc_area_info.offset + offsetof(struct rse_otp_soc_area_t, soc_cfg_area.soc_cfg_data_zc);
        break;
#endif /* RSE_OTP_HAS_SOC_AREA */
#ifdef RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER
    case ZC_OTP_SOC_AREA_UID:
        region_details->region_start_offset =
            offsetof(struct rse_otp_header_area_t, soc_id_area.unique_id);
        region_details->region_size = sizeof(P_RSE_OTP_SOC_ID->unique_id);
        region_details->zero_count_offset =
            offsetof(struct rse_otp_header_area_t, soc_id_area.zero_count_unique_id);
        break;

    case ZC_OTP_SOC_AREA_IDS:
        region_details->region_start_offset =
            offsetof(struct rse_otp_header_area_t, soc_id_area.family_id);
        region_details->region_size =
            sizeof(P_RSE_OTP_SOC_ID->family_id) + sizeof(P_RSE_OTP_SOC_ID->ieee_ecid);
        region_details->zero_count_offset =
            offsetof(struct rse_otp_header_area_t, soc_id_area.zero_count_id);
        break;
#endif /* RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER */
    default:
        FATAL_ERR(TFM_PLAT_ERR_ZERO_COUNT_REGIONS_REGION_ID_UNSUPPORTED);
        return TFM_PLAT_ERR_ZERO_COUNT_REGIONS_REGION_ID_UNSUPPORTED;
    }
    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_zc_region_write_zero_count(enum zero_count_regions_t region_id)
{
    struct zero_count_region_details_t region_details = {0};
    enum tfm_plat_err_t res;
    enum lcm_error_t lcm_err;
    uint32_t zero_count;
    uint32_t stored_zero_count;

    res = reload_region_area_info(region_id);
    if (res != TFM_PLAT_ERR_SUCCESS) {
        return res;
    }

    res = get_zero_count_region(region_id, &region_details);
    if (res != TFM_PLAT_ERR_SUCCESS) {
        return res;
    }

    res = rse_count_zero_bits((uint8_t *)((uintptr_t)OTP_BASE_S + region_details.region_start_offset),
                              region_details.region_size, &zero_count);
    if (res != TFM_PLAT_ERR_SUCCESS) {
        return res;
    }

    if (region_details.skip_write_if_empty &&
        (zero_count == (region_details.region_size * 8U))) {
        return TFM_PLAT_ERR_SUCCESS;
    }

    stored_zero_count = zero_count;

#ifdef RSE_OTP_AREA_AUTHENTICATION
    if (region_details.key_id != PSA_KEY_ID_NULL) {
        const uint8_t *area_data =
            (uint8_t *)((uintptr_t)OTP_BASE_S + region_details.region_start_offset);

        /* CMAC computation may perform unaligned accesses to the OTP.
         * Therefore, copy the region into a scratch buffer where the
         * CMAC tag can be computed safely.
         */
        if (region_details.cached_region_start != NULL) {
            memcpy(region_details.cached_region_start,
                   area_data,
                   region_details.region_size);

            area_data = region_details.cached_region_start;
        }

        res = rse_otp_area_auth_pack_zero_count(region_details.key_id,
                                                area_data,
                                                region_details.region_size,
                                                zero_count, &stored_zero_count);
        if (res != TFM_PLAT_ERR_SUCCESS) {
            return res;
        }
    }
#endif /* RSE_OTP_AREA_AUTHENTICATION */

    lcm_err = lcm_otp_write(&LCM_DEV_S, region_details.zero_count_offset,
                            sizeof(stored_zero_count), (uint8_t *)&stored_zero_count);
    if (lcm_err != LCM_ERROR_NONE) {
        return (enum tfm_plat_err_t)lcm_err;
    }

    return TFM_PLAT_ERR_SUCCESS;
}

enum tfm_plat_err_t rse_zc_region_check_zero_count(enum zero_count_regions_t region_id, bool pass_empty)
{
    struct zero_count_region_details_t region_details = {0};
    enum tfm_plat_err_t res;
    uint32_t *p_zero_count;
    uint32_t zero_count;

    res = get_zero_count_region(region_id, &region_details);
    if (res != TFM_PLAT_ERR_SUCCESS) {
        return res;
    }

    p_zero_count = (uint32_t *)((uintptr_t)OTP_BASE_S + region_details.zero_count_offset);
    if (pass_empty && (*p_zero_count == 0)) {
        return TFM_PLAT_ERR_SUCCESS;
    }

    zero_count = *p_zero_count;

#ifdef RSE_OTP_AREA_AUTHENTICATION
    if (region_details.key_id != PSA_KEY_ID_NULL) {
        zero_count = RSE_OTP_AREA_PACKED_ZERO_COUNT(*p_zero_count);
    }
#endif /* RSE_OTP_AREA_AUTHENTICATION */

    return rse_check_zero_bit_count((uint8_t *)((uintptr_t)OTP_BASE_S + region_details.region_start_offset),
                                   region_details.region_size,
                                   zero_count);
}
