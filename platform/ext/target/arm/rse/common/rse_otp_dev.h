/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_OTP_DEV_H__
#define __RSE_OTP_DEV_H__

#include <assert.h>
#if defined(RSE_OTP_HAS_CALIPTRA)
#include "caliptra_fuse_map.h"
#endif /* RSE_OTP_HAS_CALIPTRA */
#include "device_definition.h"
#include "rse_otp_layout.h"
#include "rse_persistent_data.h"

#ifdef __cplusplus
extern "C" {
#endif

extern struct rse_otp_area_info_t cm_area_info;
extern struct rse_otp_area_info_t cm_rotpk_area_info;
extern struct rse_otp_area_info_t bl1_patch_area_info;
extern struct rse_otp_area_info_t dm_area_info;
extern struct rse_otp_area_info_t dm_rotpk_area_info;
#ifdef RSE_OTP_HAS_DYNAMIC_AREA
extern struct rse_otp_area_info_t dynamic_area_info;
#endif
#ifdef RSE_OTP_HAS_SOC_AREA
extern const struct rse_otp_area_info_t soc_area_info;
#endif

#define OTP_BASE_S (LCM_BASE_S + 0x1000)

#ifdef RSE_OTP_HAS_CALIPTRA
#define OTP_CALIPTRA_BASE_S (OTP_BASE_S + CALIPTRA_OTP_OFFSET_S)
#endif /* RSE_OTP_HAS_CALIPTRA */

#define OTP_OFFSET(x) (((uintptr_t)&x) - OTP_BASE_S)

#if LCM_VERSION == 1
#define LCM_OTPW_HAS_WRITE_ENABLE
#endif

/**
 * @brief Offset of the OTPW write-enable control register from
 *        \ref OTP_WRAPPER_BASE_S.
 */
#define OTPW_WRITE_ENABLE_REG_OFFSET 0x0904u

/**
 * @brief Magic value written to the OTPW write-enable register to permit
 *        OTP writes.
 */
#define OTPW_WRITE_ENABLE_VALUE      0x0FA1AFE1u

/**
 * @brief Value written to the OTPW write-enable register to block OTP
 *        writes.
 */
#define OTPW_WRITE_DISABLE_VALUE     0x00000000u

/**
 * @brief Returns the OTPW write-enable register address.
 *
 * @return Pointer to the OTPW write-enable register when present;
 *         otherwise NULL.
 */
static inline volatile uint32_t *otpw_write_enable_reg_get(void)
{
#ifdef LCM_OTPW_HAS_WRITE_ENABLE
    static uint32_t g_dummy_lock = OTPW_WRITE_DISABLE_VALUE; /* FixMe: Remove once the FVP models the OTPW_WRITE_ENABLE_REG */
    return &g_dummy_lock; /* (volatile uint32_t *)(OTP_WRAPPER_BASE_S + OTPW_WRITE_ENABLE_REG_OFFSET); */
#else
    return NULL;
#endif
}

/**
 * \brief Blocks OTP writes through the OTPW write-enable register.
 */
static inline void otpw_write_lock(void)
{
#ifdef LCM_OTPW_HAS_WRITE_ENABLE
    *otpw_write_enable_reg_get() = OTPW_WRITE_DISABLE_VALUE;
#endif
}

/**
 * \brief Permits OTP writes through the OTPW write-enable register.
 */
static inline void otpw_write_unlock(void)
{
#ifdef LCM_OTPW_HAS_WRITE_ENABLE
    *otpw_write_enable_reg_get() = OTPW_WRITE_ENABLE_VALUE;
#endif
}

/**
 * \brief Checks whether the provided area pointer is valid.
 *
 * Validity is determined by checking that both the \c offset and \c size
 * fields in the \c area_info structure are non-zero.
 *
 * \param[in] area_info Pointer to a struct rse_otp_area_info_t containing
 *                      area configuration (offset and size).
 *
 * \return true if both offset and size are non-zero; false otherwise.
 */
static inline bool __area_ptr_is_valid(const struct rse_otp_area_info_t *area_info)
{
    return area_info->offset != 0 && area_info->size != 0;
}

/**
 * \brief Returns a pointer to the memory area described by the area info.
 *
 * This function validates the provided area information and, if valid,
 * returns a pointer to the corresponding memory-mapped OTP region.
 * If the area information is invalid, the function triggers an assertion
 * failure and returns NULL.
 *
 * \param[in] area_info Pointer to a struct rse_otp_area_info_t containing
 *                      the offset to compute the area base address.
 *
 * \return A pointer to the corresponding memory area if valid; otherwise, NULL.
 */
static inline volatile const void *__get_area_info_ptr(const struct rse_otp_area_info_t *area_info)
{
    if (!__area_ptr_is_valid(area_info)) {
        assert(0);
        return NULL;
    }

    return (volatile const void *)(OTP_BASE_S + area_info->offset);
}

#define AREA_PTR_VALID(name) \
    (__area_ptr_is_valid(&name ## _area_info))

#define RSE_OTP_BL1_MAIN_HASH_OFFSET_IN_PATCH \
    offsetof(struct rse_otp_bl1_patch_area_t, bl1_main_hash)
#define RSE_OTP_BL1_MAIN_HASH_SIZE_IN_PATCH \
    sizeof(((struct rse_otp_bl1_patch_area_t *)(0))->bl1_main_hash)

static inline struct rse_otp_area_info_t rse_get_bl1_main_hash_area_info(void)
{
    struct rse_otp_area_info_t area_info = {0};

    if (!AREA_PTR_VALID(bl1_patch) ||
        bl1_patch_area_info.size <
            (RSE_OTP_BL1_MAIN_HASH_OFFSET_IN_PATCH + RSE_OTP_BL1_MAIN_HASH_SIZE_IN_PATCH)) {
        return area_info;
    }

    area_info.offset = bl1_patch_area_info.offset + RSE_OTP_BL1_MAIN_HASH_OFFSET_IN_PATCH;
    area_info.size = RSE_OTP_BL1_MAIN_HASH_SIZE_IN_PATCH;

    return area_info;
}

static inline bool rse_bl1_main_hash_area_is_valid(void)
{
    struct rse_otp_area_info_t area_info = rse_get_bl1_main_hash_area_info();

    return __area_ptr_is_valid(&area_info);
}

#define P_RSE_OTP_CM_IS_VALID        AREA_PTR_VALID(cm)
#define P_RSE_OTP_BL1_PATCH_IS_VALID AREA_PTR_VALID(bl1_patch)
#define P_RSE_OTP_DM_IS_VALID        AREA_PTR_VALID(dm)
#define P_RSE_OTP_DYNAMIC_IS_VALID   AREA_PTR_VALID(dynamic)
#define P_RSE_OTP_SOC_IS_VALID       AREA_PTR_VALID(soc)

#define P_RSE_OTP_CM_ROTPK_IS_VALID AREA_PTR_VALID(cm_rotpk)
#define P_RSE_OTP_DM_ROTPK_IS_VALID AREA_PTR_VALID(dm_rotpk)

/**
 * \brief Checks if the specified OTP area is valid.
 *
 * This macro evaluates to a predefined validity flag for a given OTP area.
 * It is typically used to determine whether a specific OTP memory region
 * is available or properly configured.
 *
 * \param name The name of the OTP area to check. Valid values include:
 *        - \c CM
 *        - \c BL1_PATCH
 *        - \c DM
 *        - \c DYNAMIC
 *        - \c SOC
 *        - \c CM_ROTPK
 *        - \c DM_ROTPK
 *
 * \return A boolean-like value indicating whether the specified OTP area is valid.
 */
#define IS_RSE_OTP_AREA_VALID(name) P_RSE_OTP_ ## name ## _IS_VALID

#define AREA_PTR(name) \
    ((volatile const struct rse_otp_ ## name ## _area_t *)__get_area_info_ptr(&name ## _area_info))

#define P_RSE_OTP_HEADER   ((volatile struct rse_otp_header_area_t *)(OTP_BASE_S))

#define P_RSE_OTP_CM                AREA_PTR(cm)
#define P_RSE_OTP_BL1_PATCH         AREA_PTR(bl1_patch)
#define P_RSE_OTP_DM                AREA_PTR(dm)
#define P_RSE_OTP_DYNAMIC           AREA_PTR(dynamic)
#define P_RSE_OTP_SOC               AREA_PTR(soc)

#if defined(RSE_OTP_HAS_SOC_AREA)
#define P_RSE_OTP_SOC_ID            (&(P_RSE_OTP_SOC->soc_id_area))
#elif defined(RSE_OTP_HAS_SOC_ID_AREA_IN_HEADER)
#define P_RSE_OTP_SOC_ID            (&(P_RSE_OTP_HEADER->soc_id_area))
#endif /* RSE_OTP_HAS_SOC_AREA */

#define P_RSE_OTP_CM_ROTPK \
    ((volatile const struct rse_otp_cm_rotpk_area_t *)&RSE_PERSISTENT_DATA->rotpk_data.cm_rotpk_area)
#define P_RSE_OTP_DM_ROTPK \
    ((volatile const struct rse_otp_dm_rotpk_area_t *)&RSE_PERSISTENT_DATA->rotpk_data.dm_rotpk_area)

#ifdef __cplusplus
}
#endif

#endif /* __RSE_OTP_DEV_H__ */
