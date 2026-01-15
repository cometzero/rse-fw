/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __ATU_RSE_LIB_H__
#define __ATU_RSE_LIB_H__

#include <stdint.h>
#include "atu_rse_drv.h"
#include "atu_rse_region_map.h"
#include "atu_config.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief ATU logical address space security types
 */
enum atu_log_type_t {
    ATU_LOG_ADDR_TYPE_NON_SECURE,
    ATU_LOG_ADDR_TYPE_SECURE,
    ATU_LOG_ADDR_TYPE_MAX
};

#define ATU_DOMAIN_SECURE (1u << 0)
#define ATU_DOMAIN_NONSEC (1u << 1)
#define ATU_DOMAIN_ROOT   (1u << 2)
#define ATU_DOMAIN_REALM  (1u << 3)

#if defined(ATU_DYN_SLOT_COUNT) && (ATU_DYN_SLOT_COUNT > 0)
#define ATU_DYNAMIC_CFG_ENABLED    1
#else
#define ATU_DYNAMIC_CFG_ENABLED    0
#endif

#if ATU_DYNAMIC_CFG_ENABLED

#define ATU_DYN_BANK_COUNT         4U

/**
 * \brief ATU logical address space (LAS) context
 *
 * One instance per security domain (secure / non-secure).
 * Windows are laid out contiguously in logical address order.
 *
 * Window IDs are monotonic across all banks:
 *   window_id = sum_{b < bank_idx}(banks[b].window_amount) + window_idx
 */
struct atu_las_ctx_t {
    uint8_t  bank_cnt_max;     /*!< Number of banks in use */
    uint32_t bank_size_max;    /*!< Maximum single window size across all banks */
    uint16_t bank_align;       /*!< Alignment required (ATU page size) */

    uint32_t mem_start;        /*!< Logical address space start */
    uint32_t mem_size;         /*!< Logical address space size */

    /**
     * Per-bank configuration
     */
    struct {
        uint32_t mem_start;      /*!< Start address of this bank */
        uint32_t window_size;    /*!< Size of each window in this bank */
        uint32_t window_amount;  /*!< Number of windows in this bank */
    } banks[ATU_DYN_BANK_COUNT];

    /**
     * Per-window usage tracking (window_id indexed)
     *
     * window_refcnt:
     *   Number of active ATU slots whose logical range intersects this window
     *
     * window_manual_refcnt:
     *   Subset of window_refcnt corresponding to manually-addressed mappings
     */
    uint8_t window_refcnt[ATU_DYN_SLOT_COUNT];
    uint8_t window_manual_refcnt[ATU_DYN_SLOT_COUNT];

    /**
     * Per-slot tracking (slot-local index = hw_slot - ATU_DYN_SLOT_START)
     *
     * slot_start_win:
     *   Packed start window ID.
     *   MSB (0x80) indicates manual mapping.
     *   Lower bits encode window ID (0..ATU_DYN_SLOT_COUNT-1).
     *
     * slot_end_win:
     *   End window ID (inclusive).
     */
    uint8_t slot_start_win[ATU_DYN_SLOT_COUNT];
    uint8_t slot_end_win[ATU_DYN_SLOT_COUNT];
};

#endif /* ATU_DYNAMIC_CFG_ENABLED */

/**
 * \brief ATU library structure, wrapping the ATU device structure with
 *        additional context.
 */
struct atu_lib_t {
    struct atu_dev_t      *dev;                        /*!< ATU device */
#if ATU_DYNAMIC_CFG_ENABLED
    struct atu_las_ctx_t las[ATU_LOG_ADDR_TYPE_MAX]; /*!< Structure to store the context of
                                                          memory bank; number of atu memory bank
                                                          context depends on the Security type
                                                          (Secure/Non-Secure) */
    uint8_t               secure_domains;              /*!< Domain policy mask */
#endif /* ATU_DYNAMIC_CFG_ENABLED */
};

 /*
 * @brief API to return the page size value of the peripheral
 *
 * @param[in] atu       Pointer to ATU library structure
 *
 * @return atu_error_t  On success, ATU_ERR_NONE is returned.
 *                      On failure, appropriate error code is returned.
 *
 */
uint16_t atu_rse_get_page_size(struct atu_lib_t *atu);

/*
 * @brief API to initialize the ATU driver. Function to be called before any ATU operations
 *        in the hardware. Performs both static and dynamic initialization based on platform
 *        configuration.
 *
 * @param[out] atu                Pointer to ATU library structure
 * @param[in] dev                 Pointer to ATU device structure to wrap into "atu"
 * @param[in] secure_domains      Domains to be considered secure
 * @param[in] atu_static_cfg      Static configuration array of the driver
 * @param[in] atu_static_cfg_cnt  Number of static configuration entries of the driver
 *
 * @return atu_error_t            On success ATU_ERR_NONE is returned, On failure
 *                                appropriate error code is returned
 */
enum atu_error_t atu_rse_drv_init(struct atu_lib_t *atu, struct atu_dev_t *dev,
                                  uint8_t secure_domains,
                                  const struct atu_region_map_t atu_static_cfg[],
                                  const uint8_t atu_stat_cfg_cnt);

/*
 * @brief API to De-initialize the ATU driver
 *
 * @param[in] atu                 Pointer to ATU library structure
 * @param[in] atu_static_cfg_cnt  Number of static configuration entries of the driver
 *
 * @return atu_error_t  On success, ATU_ERR_NONE is returned.
 *                      On failure, appropriate error code is returned.
 */
enum atu_error_t atu_rse_drv_deinit(struct atu_lib_t *atu, const uint8_t atu_static_cfg_cnt);

/*
 * @brief API to create a new dynamic mapping based on the address request
 *
 * @param[in] atu          Pointer to ATU library structure
 * @param[in] phys_addr    Physical address to be mapped
 * @param[in] log_addr     Logical address to be mapped to the physical address
 * @param[in] size         Size of the requested region
 * @param[in] out_bus_attr Bus attributes
 *
 * @return atu_error_t  On success, ATU_ERR_NONE is returned.
 *                      On failure, appropriate error code is returned.
 */
enum atu_error_t atu_rse_map_addr_to_log_addr(struct atu_lib_t *atu, uint64_t phys_addr,
                                              uint32_t log_addr, uint32_t size,
                                              uint32_t out_bus_attr);

/*
 * @brief API to create a new dynamic mapping with log address selected by the driver
 *
 * @param[in] atu          Pointer to ATU library structure
 * @param[in] phys_addr    Physical address to be mapped
 * @param[in] size         Size of the requested region
 * @param[in] out_bus_attr Bus attributes
 * @param[out] log_addr    Logical address mapped to the physical address
 * @param[out] avail_size  Available size in case of error
 *
 * @return atu_error_t  On success, ATU_ERR_NONE is returned.
 *                      On failure, appropriate error code is returned.
 */
enum atu_error_t atu_rse_map_addr_automatically(struct atu_lib_t *atu, uint64_t phys_addr,
                                                uint32_t size, uint32_t out_bus_attr,
                                                uint32_t *log_addr, uint32_t *avail_size);

/*
 * @brief API to free the ATU region which has already been mapped dynamically
 *
 * @param[in] atu       Pointer to ATU library structure
 * @param[in] log_addr  corresponding Logical address to release the mapping
 *
 * @return atu_error_t  On success, ATU_ERR_NONE is returned.
 *                      On failure, appropriate error code is returned.
 */
enum atu_error_t atu_rse_free_addr(struct atu_lib_t *atu, uint32_t log_addr);

/*
 * atu_map_addr and atu_rse_free_addr declaration are intentionally added without dependency
 * on the dynamic slots to avoid warnings. ATU configuration macroes are provided by the
 * user in a custom header, thus the preprocessor can not evaluate it in this file.
 * With conditionless declaration the caller will access these functions and receive
 * linking error if the dynamic part of the library is disabled.
 */

#ifdef __cplusplus
}
#endif

#endif /* __ATU_RSE_LIB_H__ */
