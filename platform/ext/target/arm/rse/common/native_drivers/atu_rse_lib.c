/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <assert.h>

#include "atu_rse_drv_internal.h"
#include "atu_rse_drv.h"
#include "atu_rse_lib.h"
#include "fatal_error.h"

#if ATU_DYNAMIC_CFG_ENABLED

#define ATU_INVALID_U8             0xFFU
#define ATU_SLOT_FLAG_MANUAL       0x80U
#define ATU_SLOT_WIN_MASK          0x7FU

#define ATU_MAX_WINDOW_AMOUNT 32

static inline uint32_t align_down_u32(uint32_t val, uint32_t align)
{
    if (align == 0U) {
        return val;
    }
    return val & ~(align - 1U);
}

static inline uint32_t align_up_u32(uint32_t val, uint32_t align)
{
    if (align == 0U) {
        return val;
    }
    return (val + align - 1U) & ~(align - 1U);
}

/* Return greatest power-of-two <= x (x must be > 0) */
static inline uint32_t pow2_floor_u32(uint32_t x)
{
    return 1U << (31U - (uint32_t)__builtin_clz(x));
}

static inline uint32_t get_log_addr_space_size(const struct atu_dev_t *dev,
                                               enum atu_log_type_t las_type)
{
    if (ATU_LOG_ADDR_TYPE_NON_SECURE == las_type) {
        return dev->cfg->dyn_non_sec.size;
    } else if (ATU_LOG_ADDR_TYPE_SECURE == las_type) {
        return dev->cfg->dyn_sec.size;
    } else {
        return 0;
    }
}

static inline uint32_t get_log_addr_space_start(const struct atu_dev_t *dev,
                                                enum atu_log_type_t las_type)
{
    if (ATU_LOG_ADDR_TYPE_NON_SECURE == las_type) {
        return dev->cfg->dyn_non_sec.start;
    } else if (ATU_LOG_ADDR_TYPE_SECURE == las_type) {
        return dev->cfg->dyn_sec.start;
    } else {
        return 0;
    }
}

/*
 * @brief Derive security domain based on bus attributes.
 */
static enum atu_log_type_t get_las_type(const struct atu_lib_t *atu, uint32_t out_bus_attr)
{
    uint32_t nse = (out_bus_attr & ATU_ATUROBA_AXNSE_MASK) >> ATU_ATUROBA_AXNSE_OFF;
    uint32_t prot1 = (out_bus_attr & ATU_ATUROBA_AXPROT1_MASK) >> ATU_ATUROBA_AXPROT1_OFF;
    uint8_t target_domain;

    /*
     * The 2-bit ROBA fields encode overrides as:
     *   0b10 (ATU_ROBA_SET_0) = force to 0
     *   0b11 (ATU_ROBA_SET_1) = force to 1
     * Extract the actual output value from bit 0.
     */
    nse &= 1U;
    prot1 &= 1U;

    /*
     * AMBA AXI Protocol - Table A5.7: Security attribute
     * --------------------------------------------------
     * AxNSE AxPROT[1] Security attribute
     *   0       0          Secure
     *   0       1       Non-secure
     *   1       0           Root
     *   1       1          Realm
     */
    target_domain = (uint8_t)((nse << 1) | prot1);

    if (atu->secure_domains & (1U << target_domain)) {
        return ATU_LOG_ADDR_TYPE_SECURE;
    } else {
        return ATU_LOG_ADDR_TYPE_NON_SECURE;
    }
}

/*
 * @brief Determine security domain from a logical address by checking configured windows.
 */
static enum atu_log_type_t get_las_type_from_log_addr(const struct atu_dev_t *dev, uint32_t log_addr)
{
    uint32_t ns_start = dev->cfg->dyn_non_sec.start;
    uint32_t ns_size  = dev->cfg->dyn_non_sec.size;
    uint32_t s_start  = dev->cfg->dyn_sec.start;
    uint32_t s_size   = dev->cfg->dyn_sec.size;

    if ((ns_size != 0U) &&
        (log_addr >= ns_start) &&
        (log_addr < (ns_start + ns_size))) {
        return ATU_LOG_ADDR_TYPE_NON_SECURE;
    }

    if ((s_size != 0U) &&
        (log_addr >= s_start) &&
        (log_addr < (s_start + s_size))) {
        return ATU_LOG_ADDR_TYPE_SECURE;
    }

    return ATU_LOG_ADDR_TYPE_MAX;
}

/*
 * @brief API to return bank index which can hold the requested size.
 *        Uses configured per-bank window sizes; supports non-equal bank sizes.
 *
 * @return Returns the best fit bank index (clamped to [0..bank_cnt_max-1])
 */
static uint8_t find_bank_idx(const struct atu_las_ctx_t *las, uint32_t size)
{
    if (las == NULL || size == 0U || las->bank_cnt_max == 0U) {
        return 0;
    }

    for (uint8_t b = 0; b < las->bank_cnt_max; b++) {
        if (size <= las->banks[b].window_size) {
            return b;
        }
    }

    return (uint8_t)(las->bank_cnt_max - 1U);
}

static uint8_t las_window_id_from_bank_win(const struct atu_las_ctx_t *las,
                                           uint8_t bank_idx,
                                           uint8_t win_idx)
{
    uint32_t prefix = 0U;
    uint8_t win_id;

    for (uint8_t b = 0; b < bank_idx; b++) {
        prefix += las->banks[b].window_amount;
    }

    win_id = (uint8_t)(prefix + win_idx);
    /* Must fit in 7 bits */
    assert((win_id & ~ATU_SLOT_WIN_MASK) == 0);

    assert(win_id < ATU_MAX_WINDOW_AMOUNT);

    return (win_id & ~ATU_SLOT_WIN_MASK) ? ATU_INVALID_U8 : win_id;
}

static enum atu_error_t las_window_id_from_log_addr(const struct atu_las_ctx_t *las,
                                                    uint32_t log_addr,
                                                    uint8_t *win_id)
{
    if (las == NULL) {
        FATAL_ERR(ATU_ERR_LAS_WINDOW_ID_NULL_LAS);
        return ATU_ERR_LAS_WINDOW_ID_NULL_LAS;
    }

    if (win_id == NULL) {
        FATAL_ERR(ATU_ERR_LAS_WINDOW_ID_NULL_WIN_ID);
        return ATU_ERR_LAS_WINDOW_ID_NULL_WIN_ID;
    }

    if ((log_addr < las->mem_start) || (log_addr >= (las->mem_start + las->mem_size))) {
        FATAL_ERR(ATU_ERR_LAS_WINDOW_LOG_ADDR_OUT_OF_RANGE);
        return ATU_ERR_LAS_WINDOW_LOG_ADDR_OUT_OF_RANGE;
    }

    for (uint8_t b = 0; b < las->bank_cnt_max; b++) {
        uint32_t bank_start = las->banks[b].mem_start;
        uint32_t bank_size = las->banks[b].window_amount * las->banks[b].window_size;
        uint32_t bank_end = bank_start + bank_size;

        if ((log_addr >= bank_start) && (log_addr < bank_end)) {
            uint32_t off = log_addr - bank_start;
            uint8_t w = (uint8_t)(off / las->banks[b].window_size);
            if (w >= (uint8_t)las->banks[b].window_amount) {
                FATAL_ERR(ATU_ERR_LAS_WINDOW_ID_WIN_IDX_OUT_OF_RANGE);
                return ATU_ERR_LAS_WINDOW_ID_WIN_IDX_OUT_OF_RANGE;
            }
            *win_id = las_window_id_from_bank_win(las, b, w);
            return ATU_ERR_NONE;
        }
    }

    FATAL_ERR(ATU_ERR_LAS_WINDOW_ID_NO_MATCHING_BANK);
    return ATU_ERR_LAS_WINDOW_ID_NO_MATCHING_BANK;
}

static void las_window_refcnt_inc(struct atu_las_ctx_t *las,
                                  uint8_t start_id,
                                  uint8_t end_id,
                                  bool manual)
{
    for (uint8_t id = start_id; id <= end_id; id++) {
        if (las->window_refcnt[id] != UINT8_MAX) {
            las->window_refcnt[id]++;
        }
        if (manual) {
            if (las->window_manual_refcnt[id] != UINT8_MAX) {
                las->window_manual_refcnt[id]++;
            }
        }
    }
}

static void las_window_refcnt_dec(struct atu_las_ctx_t *las,
                                  uint8_t start_id,
                                  uint8_t end_id,
                                  bool manual)
{
    for (uint8_t id = start_id; id <= end_id; id++) {
        if (las->window_refcnt[id] > 0U) {
            las->window_refcnt[id]--;
        }
        if (manual) {
            if (las->window_manual_refcnt[id] > 0U) {
                las->window_manual_refcnt[id]--;
            }
        }
    }
}

/*
 * @brief Allocate a logical window index within a bank (0..window_amount-1).
 *
 * Automatic allocation avoids any window with las->window_refcnt[window_id] != 0.
 */
static enum atu_error_t bank_window_alloc(struct atu_las_ctx_t *las,
                                         uint8_t bank_idx,
                                         uint8_t *win_idx)
{
    if (las == NULL) {
        FATAL_ERR(ATU_ERR_BANK_WINDOW_ALLOC_NULL_LAS);
        return ATU_ERR_BANK_WINDOW_ALLOC_NULL_LAS;
    }

    if (win_idx == NULL) {
        FATAL_ERR(ATU_ERR_BANK_WINDOW_ALLOC_NULL_WIN_ID);
        return ATU_ERR_BANK_WINDOW_ALLOC_NULL_WIN_ID;
    }
    if (bank_idx >= las->bank_cnt_max) {
        FATAL_ERR(ATU_ERR_BANK_WINDOW_ALLOC_INVALID_BANK_IDX);
        return ATU_ERR_BANK_WINDOW_ALLOC_INVALID_BANK_IDX;
    }

    uint32_t amount = las->banks[bank_idx].window_amount;

    for (uint8_t w = 0; w < (uint8_t)amount; w++) {
        uint8_t id = las_window_id_from_bank_win(las, bank_idx, w);
        if (las->window_refcnt[id] == 0U) {
            *win_idx = w;
            return ATU_ERR_NONE;
        }
    }

    NONFATAL_ERR(ATU_ERR_BANK_WINDOW_ALLOC_NO_FREE_WINDOW);
    return ATU_ERR_BANK_WINDOW_ALLOC_NO_FREE_WINDOW;
}

/*
 * @brief Allocate any free HW ATU region slot in the dynamic range.
 */
static enum atu_error_t atu_slot_alloc_any(struct atu_dev_t *dev, uint8_t *slot_idx)
{
    const struct _atu_reg_map_t *p_atu = (struct _atu_reg_map_t *)dev->cfg->base;

    if (slot_idx == NULL) {
        FATAL_ERR(ATU_ERR_SLOT_ALLOC_ANY_NULL_SLOT_IDX);
        return ATU_ERR_SLOT_ALLOC_ANY_NULL_SLOT_IDX;
    }

    for (uint8_t idx = dev->cfg->dynamic_slot_start;
         idx < (uint8_t)(dev->cfg->dynamic_slot_start + dev->cfg->number_dynamic_slots); idx++) {

        if (((p_atu->atuc >> idx) & 1U) == 0U) {
            *slot_idx = idx;
            return ATU_ERR_NONE;
        }
    }

    FATAL_ERR(ATU_ERR_SLOT_ALLOC_ANY_NO_FREE_SLOT);
    return ATU_ERR_SLOT_ALLOC_ANY_NO_FREE_SLOT;
}

/*
 * @brief Initialize dynamic las context.
 */
static enum atu_error_t atu_mem_alloc_init(struct atu_lib_t *atu)
{
    enum atu_log_type_t las_type;
    uint32_t window_amount;

    memset(atu->las, 0, sizeof(atu->las));

    for (las_type = ATU_LOG_ADDR_TYPE_NON_SECURE;
         las_type < ATU_LOG_ADDR_TYPE_MAX;
         las_type++) {

        struct atu_las_ctx_t *las = &atu->las[las_type];

        las->mem_start  = get_log_addr_space_start(atu->dev, las_type);
        las->mem_size   = get_log_addr_space_size(atu->dev, las_type);
        las->bank_align = atu_rse_get_page_size(atu);

        if (las->mem_size == 0U) {
            FATAL_ERR(ATU_ERR_MEM_INIT_ZERO_LAS_SIZE);
            return ATU_ERR_MEM_INIT_ZERO_LAS_SIZE;
        }

        if (las->bank_align == 0U) {
            FATAL_ERR(ATU_ERR_MEM_INIT_ZERO_BANK_ALIGN);
            return ATU_ERR_MEM_INIT_ZERO_BANK_ALIGN;
        }

        las->bank_cnt_max  = (uint8_t)ATU_DYN_BANK_COUNT;
        las->bank_size_max = 0U;

        /* Compute key sizes, aligned down to page size */
        uint32_t size_qtr   = align_down_u32(las->mem_size / 4U,   las->bank_align);  /* 1/4 */
        uint32_t size_1_16  = align_down_u32(las->mem_size / 16U,  las->bank_align);  /* 1/16 */
        uint32_t size_1_64  = align_down_u32(las->mem_size / 64U,  las->bank_align);  /* 1/64 */
        uint32_t size_1_128 = align_down_u32(las->mem_size / 128U, las->bank_align);  /* 1/128 */

        if ((size_qtr == 0U) || (size_1_16 == 0U) || (size_1_64 == 0U) ||
            (size_1_128 == 0U)) {
            FATAL_ERR(ATU_ERR_MEM_INIT_SCHEME_SIZE_ZERO);
            return ATU_ERR_MEM_INIT_SCHEME_SIZE_ZERO;
        }

        /*
         * Unequal allocation scheme (ATU_DYN_BANK_COUNT == 5, total windows == ATU_DYN_SLOT_COUNT):
         *  bank1: 16 windows of 1/128
         *  bank2:  8 windows of 1/64
         *  bank3:  4 windows of 1/16
         *  bank4:  2 windows of 1/4   <-- largest two windows
         *
         * Total windows: 8 + 8 + 10 + 4 + 2 = 30
         * Total reserved: mem_size (exact, subject to page alignment rounding down)
         */
        const struct {
            uint32_t window_size;
            uint32_t window_amount;
        } scheme[ATU_DYN_BANK_COUNT] = {
            { size_1_128,  16U },
            { size_1_64,   8U },
            { size_1_16,   4U },
            { size_qtr,    2U },
        };

        window_amount = 0;
        for (uint32_t idx = 0; idx < ATU_DYN_BANK_COUNT; idx++) {
            window_amount += scheme[idx].window_amount;
        }
        assert(window_amount < ATU_MAX_WINDOW_AMOUNT);
        (void)window_amount;

        /* Populate banks contiguously */
        uint32_t cur_bank_start = las->mem_start;
        uint32_t total_reserved = 0U;

        for (uint8_t b = 0; b < (uint8_t)ATU_DYN_BANK_COUNT; b++) {
            las->banks[b].mem_start     = cur_bank_start;
            las->banks[b].window_size   = scheme[b].window_size;
            las->banks[b].window_amount = scheme[b].window_amount;

            if (las->banks[b].window_size > las->bank_size_max) {
                las->bank_size_max = las->banks[b].window_size;
            }

            total_reserved += (las->banks[b].window_amount * las->banks[b].window_size);
            cur_bank_start += (las->banks[b].window_amount * las->banks[b].window_size);
        }

        if (total_reserved > las->mem_size) {
            FATAL_ERR(ATU_ERR_MEM_INIT_RESERVED_EXCEEDS_LAS);
            return ATU_ERR_MEM_INIT_RESERVED_EXCEEDS_LAS;
        }

        /* Init per-slot tracking */
        for (uint8_t s = 0; s < (uint8_t)atu->dev->cfg->number_dynamic_slots; s++) {
            las->slot_start_win[s] = ATU_INVALID_U8;
            las->slot_end_win[s] = ATU_INVALID_U8;
            las->window_refcnt[s] = 0U;
            las->window_manual_refcnt[s] = 0U;
        }
    }

    return ATU_ERR_NONE;
}

static enum atu_error_t atu_dyn_cfg_init(struct atu_lib_t *atu)
{
    return atu_mem_alloc_init(atu);
}

/*
 * @brief Compute logical address for a given (bank_idx, win_idx) and validate bounds.
 *
 * @details Based on the requested size and security type, checks whether any
 *          memory bank available to hold the size requested. If available, returns
 *          the logical address, else Returns error
 *
 * @param[in]  atu               Pointer to ATU library structure
 * @param[in]  req_size          Required logical address space
 * @param[in]  bank_idx          Bank index
 * @param[in]  win_idx           Window index
 * @param[in]  out_attr          Out bus attributes
 * @param[out] log_addr          Pointer to store the logical address, on success
 * @param[out] aligned_bank_size Pointer to store the aligned memory size, on success
 *
 * @return atu_error_t  On success, ATU_ERR_NONE is returned.
 *                      On failure, appropriate error code is returned.
 *
 * @note The function returns the requested size aligned to ATU page size. The caller
 *       programs the ATU region for that aligned size (not the full reserved window span).
 */
static enum atu_error_t atu_mem_alloc_addr(struct atu_lib_t *atu,
                                          uint32_t req_size,
                                          uint8_t bank_idx,
                                          uint8_t win_idx,
                                          uint32_t out_attr,
                                          uint32_t *log_addr,
                                          uint32_t *aligned_req_size)
{
    enum atu_log_type_t las_type;
    struct atu_las_ctx_t *las;
    uint32_t aligned_size;
    uint32_t win_span;
    uint32_t addr;

    if (atu == NULL) {
        FATAL_ERR(ATU_ERR_MEM_ALLOC_ADDR_NULL_ATU);
        return ATU_ERR_MEM_ALLOC_ADDR_NULL_ATU;
    }

    if (log_addr == NULL) {
        FATAL_ERR(ATU_ERR_MEM_ALLOC_ADDR_NULL_LOG_ADDR);
        return ATU_ERR_MEM_ALLOC_ADDR_NULL_LOG_ADDR;
    }

    if (aligned_req_size == NULL) {
        FATAL_ERR(ATU_ERR_MEM_ALLOC_ADDR_NULL_ALIGNED_REQ_SIZE);
        return ATU_ERR_MEM_ALLOC_ADDR_NULL_ALIGNED_REQ_SIZE;
    }

    las_type = get_las_type(atu, out_attr);
    if (las_type >= ATU_LOG_ADDR_TYPE_MAX) {
        FATAL_ERR(ATU_ERR_MEM_ALLOC_ADDR_INVALID_LAS_TYPE);
        return ATU_ERR_MEM_ALLOC_ADDR_INVALID_LAS_TYPE;
    }

    las = &atu->las[las_type];

    if (bank_idx >= las->bank_cnt_max) {
        FATAL_ERR(ATU_ERR_MEM_ALLOC_ADDR_INVALID_BANK_IDX);
        return ATU_ERR_MEM_ALLOC_ADDR_INVALID_BANK_IDX;
    }

    if (win_idx >= las->banks[bank_idx].window_amount) {
        FATAL_ERR(ATU_ERR_MEM_ALLOC_ADDR_INVALID_WIN_IDX);
        return ATU_ERR_MEM_ALLOC_ADDR_INVALID_WIN_IDX;
    }

    if (las->bank_align == 0U) {
        FATAL_ERR(ATU_ERR_MEM_CALC_ADDR_ZERO_BANK_ALIGN);
        return ATU_ERR_MEM_CALC_ADDR_ZERO_BANK_ALIGN;
    }

    aligned_size = (req_size + (uint32_t)las->bank_align - 1U) &
                   ~((uint32_t)las->bank_align - 1U);

    if (aligned_size == 0U) {
        FATAL_ERR(ATU_ERR_MEM_ALLOC_ADDR_ZERO_ALIGNED_SIZE);
        return ATU_ERR_MEM_ALLOC_ADDR_ZERO_ALIGNED_SIZE;
    }

    win_span = las->banks[bank_idx].window_size;
    if (aligned_size > win_span) {
        FATAL_ERR(ATU_ERR_MEM_SIZE_NOT_AVAILABLE);
        return ATU_ERR_MEM_SIZE_NOT_AVAILABLE;
    }

    addr = las->banks[bank_idx].mem_start + ((uint32_t)win_idx * win_span);

    if ((addr + aligned_size) > (las->mem_start + las->mem_size)) {
        FATAL_ERR(ATU_ERR_MEM_ALLOC_ADDR_EXCEEDS_LAS);
        return ATU_ERR_MEM_ALLOC_ADDR_EXCEEDS_LAS;
    }

    *log_addr = addr;
    *aligned_req_size = aligned_size;

    return ATU_ERR_NONE;
}

/*
 * @brief API to check if there is an active logical region that overlaps with the
 *        input area.
 */
static enum atu_error_t check_log_overlap(struct atu_dev_t *dev,
                                         uint32_t log_addr_start,
                                         uint32_t log_addr_end,
                                         uint8_t *idx)
{
    enum atu_error_t atu_err = ATU_ERR_NONE;
    const struct _atu_reg_map_t *p_atu = (struct _atu_reg_map_t *)dev->cfg->base;
    uint32_t region_log_start = 0;
    uint32_t region_log_end = 0;

    for (*idx = dev->cfg->dynamic_slot_start;
         *idx < (uint8_t)(dev->cfg->dynamic_slot_start + dev->cfg->number_dynamic_slots);
         (*idx)++) {

        if (((p_atu->atuc >> *idx) & 1U) == 0U) {
            continue;
        }

        atu_err = atu_rse_get_start_logical_address(dev, *idx, &region_log_start);
        if (ATU_ERR_NONE != atu_err) {
            return atu_err;
        }

        atu_err = atu_rse_get_end_logical_address(dev, *idx, &region_log_end);
        if (ATU_ERR_NONE != atu_err) {
            return atu_err;
        }

        if ((log_addr_start < region_log_end) && (region_log_start < log_addr_end)) {
            return ATU_ERR_NONE;
        }
    }

    *idx = ATU_INVALID_U8;
    return ATU_ERR_NONE;
}

static enum atu_error_t check_if_region_usable(struct atu_dev_t *dev,
                                              uint8_t idx,
                                              struct atu_region_map_t *addr_req)
{
    enum atu_error_t atu_err = ATU_ERR_NONE;
    const struct _atu_reg_map_t *p_atu = (struct _atu_reg_map_t *)dev->cfg->base;
    uint64_t region_add_value = 0;
    uint32_t region_log_start = 0;
    uint32_t region_log_end = 0;
    uint64_t region_phy_start = 0;
    uint64_t region_phy_end = 0;
    uint32_t region_out_bus_attr = 0;
    uint64_t request_phy_start = 0;
    uint64_t request_phy_end = 0;
    int32_t offset = 0;

    request_phy_start = addr_req->phys_addr;
    request_phy_end = addr_req->phys_addr + addr_req->size;
    addr_req->region_idx = ATU_INVALID_U8;

    if (((p_atu->atuc >> idx) & 1U) == 0U) {
        NONFATAL_ERR(ATU_ERR_CHECK_IF_REGION_USABLE_REGION_DISABLED);
        return ATU_ERR_CHECK_IF_REGION_USABLE_REGION_DISABLED;
    }

    atu_err = atu_rse_get_start_logical_address(dev, idx, &region_log_start);
    if (ATU_ERR_NONE != atu_err) {
        return atu_err;
    }

    atu_err = atu_rse_get_end_logical_address(dev, idx, &region_log_end);
    if (ATU_ERR_NONE != atu_err) {
        return atu_err;
    }

    atu_err = atu_rse_get_physical_region_offset(dev, idx, &region_add_value);
    if (ATU_ERR_NONE != atu_err) {
        return atu_err;
    }

    atu_err = atu_rse_get_bus_attributes(dev, idx, &region_out_bus_attr);
    if (ATU_ERR_NONE != atu_err) {
        return atu_err;
    }

    region_phy_start = (uint64_t)region_log_start + region_add_value;
    region_phy_end = (uint64_t)region_log_end + region_add_value;

    offset = (int32_t)(region_log_start - addr_req->log_addr);

    if (region_out_bus_attr == addr_req->out_bus_attr
#ifdef RSE_ATU_V2
        && region_atumecid == addr_req->atumecid
#endif /* RSE_ATU_V2 */
       ) {

        if ((region_phy_start <= request_phy_start) && (request_phy_start < region_phy_end)) {

            if (!addr_req->dynamically_allocate_logical_address) {
                if (region_add_value != (addr_req->phys_addr - addr_req->log_addr)) {
                    FATAL_ERR(ATU_ERR_MAPPING_REGION_OFFSET_MISMATCH);
                    return ATU_ERR_MAPPING_REGION_OFFSET_MISMATCH;
                }
            }

            if (request_phy_end <= region_phy_end) {
                addr_req->log_addr = (uint32_t)((int32_t)addr_req->log_addr + offset);
                addr_req->region_idx = idx;
                return ATU_ERR_NONE;
            }

            addr_req->log_addr = region_log_start;
            addr_req->size = (uint32_t)(region_phy_end - region_phy_start);
            FATAL_ERR(ATU_MAPPING_TOO_SMALL);
            return ATU_MAPPING_TOO_SMALL;
        }
    }

    return ATU_ERR_NONE;
}

static enum atu_error_t atu_check_mapping(struct atu_dev_t *dev,
                                         struct atu_region_map_t *addr_req)
{
    enum atu_error_t atu_err;
    const uint32_t request_log_start = addr_req->log_addr;
    const uint32_t request_log_end = addr_req->log_addr + addr_req->size;;

    addr_req->region_idx = ATU_INVALID_U8;

    if (addr_req->dynamically_allocate_logical_address == false) {
        uint8_t idx = ATU_INVALID_U8;
        atu_err = check_log_overlap(dev, request_log_start, request_log_end, &idx);
        if (atu_err != ATU_ERR_NONE) {
            return atu_err;
        }

        if (idx != ATU_INVALID_U8) {
            /* Found a region, which must be used to avoid duplicated logical addresses
             * If we can't use it that means the request can not be completed
             */
            atu_err = check_if_region_usable(dev, idx, addr_req);
            return ((atu_err == ATU_ERR_NONE) && (addr_req->region_idx == ATU_INVALID_U8)) ? ATU_MAPPING_INVALID : atu_err;
        }
    }

    for (uint32_t idx = dev->cfg->dynamic_slot_start;
         idx < dev->cfg->dynamic_slot_start + dev->cfg->number_dynamic_slots; idx++) {

        atu_err = check_if_region_usable(dev, idx, addr_req);
        switch (atu_err) {
        case ATU_ERR_CHECK_IF_REGION_USABLE_REGION_DISABLED:
            /* Skip to the next region */
            continue;
        case ATU_ERR_NONE:
            if (addr_req->region_idx == ATU_INVALID_U8) {
                continue;
            }
            return ATU_ERR_NONE;
        default:
            return atu_err;
        }
    }

    return ATU_ERR_NONE;
}

static enum atu_error_t get_dyn_cfg_slot_idx(struct atu_dev_t *dev,
                                             uint32_t log_addr,
                                             uint8_t *slot_idx)
{
    uint8_t idx = 0;
    enum atu_error_t err;
    uint32_t start_logical_address;
    uint32_t end_logical_address;

    if (slot_idx == NULL) {
        FATAL_ERR(ATU_ERR_GET_DYN_CFG_SLOT_IDX_NULL_SLOT_IDX);
        return ATU_ERR_GET_DYN_CFG_SLOT_IDX_NULL_SLOT_IDX;
    }

    *slot_idx = ATU_INVALID_U8;

    for (idx = dev->cfg->dynamic_slot_start;
         idx < (uint8_t)(dev->cfg->dynamic_slot_start + dev->cfg->number_dynamic_slots); idx++) {

        err = atu_rse_get_start_logical_address(dev, idx, &start_logical_address);
        if (ATU_ERR_NONE != err) {
            return err;
        }

        err = atu_rse_get_end_logical_address(dev, idx, &end_logical_address);
        if (ATU_ERR_NONE != err) {
            return err;
        }

        if ((log_addr >= start_logical_address) && (log_addr < end_logical_address)) {
            *slot_idx = idx;
            return ATU_ERR_NONE;
        }
    }

    /* No slot matched; report that via the ATU_INVALID_U8 sentinel in *slot_idx. */
    return ATU_ERR_NONE;
}

static enum atu_error_t atu_map_addr(struct atu_lib_t *atu,
                                     struct atu_region_map_t *addr_req)
{
    uint32_t log_addr = 0U;
    uint32_t page_aligned_size = 0U;
    uint32_t end_addr_inclusive = 0U;
    uint8_t dyn_slot_idx = 0U;
    uint8_t bank_idx = 0U;
    uint8_t win_idx = 0U;
    uint8_t start_win_id = ATU_INVALID_U8;
    uint8_t end_win_id = ATU_INVALID_U8;
    bool manual = false;
    enum atu_error_t err = ATU_ERR_UNKNOWN;
    struct atu_dev_t *dev;
    const struct _atu_reg_map_t *p_atu;
    enum atu_log_type_t las_type;
    struct atu_las_ctx_t *las;

    if (atu == NULL) {
        FATAL_ERR(ATU_ERR_MAP_ADDR_NULL_ATU);
        return ATU_ERR_MAP_ADDR_NULL_ATU;
    }

    if (addr_req == NULL) {
        FATAL_ERR(ATU_ERR_MAP_ADDR_NULL_ADDR_REQ);
        return ATU_ERR_MAP_ADDR_NULL_ADDR_REQ;
    }

    if (atu->dev == NULL) {
        FATAL_ERR(ATU_ERR_MAP_ADDR_NULL_DEV);
        return ATU_ERR_MAP_ADDR_NULL_DEV;
    }

    dev = atu->dev;
    p_atu = (struct _atu_reg_map_t *)dev->cfg->base;

    if (addr_req->size == 0U) {
        FATAL_ERR(ATU_ERR_MAP_ADDR_ZERO_SIZE);
        return ATU_ERR_MAP_ADDR_ZERO_SIZE;
    }

    las_type = get_las_type(atu, addr_req->out_bus_attr);
    if (las_type >= ATU_LOG_ADDR_TYPE_MAX) {
        FATAL_ERR(ATU_ERR_MAP_ADDR_INVALID_LAS_TYPE);
        return ATU_ERR_MAP_ADDR_INVALID_LAS_TYPE;
    }

    las = &atu->las[las_type];

    /* Always program a page-aligned size into HW */
    page_aligned_size = align_up_u32(addr_req->size, (uint32_t)las->bank_align);
    if (page_aligned_size == 0U) {
        FATAL_ERR(ATU_ERR_MAP_ADDR_ZERO_PAGE_ALIGNED_SIZE);
        return ATU_ERR_MAP_ADDR_ZERO_PAGE_ALIGNED_SIZE;
    }
    addr_req->size = page_aligned_size;

    /* Prevent overflow for end calculation */
    if ((UINT32_MAX - addr_req->log_addr) < (addr_req->size - 1U)) {
        FATAL_ERR(ATU_ERR_MAP_ADDR_END_OVERFLOW);
        return ATU_ERR_MAP_ADDR_END_OVERFLOW;
    }
    end_addr_inclusive = addr_req->log_addr + addr_req->size - 1U;

    err = atu_check_mapping(dev, addr_req);
    switch (err) {
    case ATU_ERR_NONE:
        if (addr_req->region_idx == ATU_INVALID_U8) {
            break;
        }
        err = atu_rse_set_region_general_purpose_value(dev, addr_req->region_idx,
                                                       p_atu->aturgpv[addr_req->region_idx] + 1U);
        if (err != ATU_ERR_NONE) {
            return err;
        }
        return ATU_ERR_NONE;

    case ATU_MAPPING_TOO_SMALL:
    case ATU_MAPPING_INVALID:
    case ATU_ERR_INVALID_REGION:
    case ATU_ERR_MAPPING_REGION_OFFSET_MISMATCH:
        return err;

    default:
        break;
    }

    /* Manual mapping: validate address is within this LAS and compute spanned windows */
    if (!addr_req->dynamically_allocate_logical_address) {
        manual = true;

        /* It it permitted not to be within LAS range,  */
        if (!((addr_req->log_addr < las->mem_start) ||
             ((addr_req->log_addr + addr_req->size) > (las->mem_start + las->mem_size)))) {

            err = las_window_id_from_log_addr(las, addr_req->log_addr, &start_win_id);
            if (err != ATU_ERR_NONE) {
                return err;
            }

            err = las_window_id_from_log_addr(las, end_addr_inclusive, &end_win_id);
            if (err != ATU_ERR_NONE) {
                return err;
            }
        } else {
            /* It it permitted not to be within LAS range, start_win_id will be
             * ATU_INVALID_U8
             */
        }
    } else {
        /* Automatic mapping: choose a free window (no refcount) */
        manual = false;

        for (bank_idx = find_bank_idx(las, addr_req->size);
             bank_idx < las->bank_cnt_max;
             bank_idx++) {

            err = bank_window_alloc(las, bank_idx, &win_idx);
            if (err == ATU_ERR_NONE) {
                break;
            } else if (err != ATU_ERR_BANK_WINDOW_ALLOC_NO_FREE_WINDOW) {
                return err;
            }
        }

        if (bank_idx >= las->bank_cnt_max) {
            FATAL_ERR(ATU_ERR_MAP_ADDR_NO_FREE_WINDOW);
            return ATU_ERR_MAP_ADDR_NO_FREE_WINDOW;
        }

        err = atu_mem_alloc_addr(atu, addr_req->size, bank_idx, win_idx,
                                 addr_req->out_bus_attr, &log_addr, &page_aligned_size);
        if (err != ATU_ERR_NONE) {
            return err;
        }

        addr_req->log_addr = log_addr;
        addr_req->size = page_aligned_size;

        start_win_id = las_window_id_from_bank_win(las, bank_idx, win_idx);
        end_win_id = start_win_id;
    }

    err = atu_slot_alloc_any(dev, &dyn_slot_idx);
    if (err != ATU_ERR_NONE) {
        return err;
    }

    addr_req->region_idx = dyn_slot_idx;

    err = atu_rse_initialize_region(dev,
                                   addr_req->region_idx,
                                   addr_req->log_addr,
                                   addr_req->phys_addr,
                                   addr_req->size);
    if (err != ATU_ERR_NONE) {
        return err;
    }

    err = atu_rse_set_bus_attributes(dev, addr_req->region_idx, addr_req->out_bus_attr);
    if (err != ATU_ERR_NONE) {
        (void)atu_rse_uninitialize_region(dev, addr_req->region_idx);
        return err;
    }

    /* Record per-slot span and bump per-window counters */
    {
        uint8_t local = (uint8_t)(addr_req->region_idx - dev->cfg->dynamic_slot_start);
        if (local < dev->cfg->number_dynamic_slots) {
            las->slot_start_win[local] = (uint8_t)(start_win_id | (manual ? ATU_SLOT_FLAG_MANUAL : 0U));
            las->slot_end_win[local] = end_win_id;
        }
    }

    if (start_win_id != ATU_INVALID_U8 && end_win_id != ATU_INVALID_U8) {
        las_window_refcnt_inc(las, start_win_id, end_win_id, manual);
    }

    return ATU_ERR_NONE;
}

#endif /* ATU_DYNAMIC_CFG_ENABLED */

#if ATU_STATIC_CFG_ENABLED
/*
 * @brief API to check whether any two region overlap in the given region list
 *      Compares all the region and return the status.
 */
static enum atu_error_t atu_check_addr_overlap(const struct atu_region_map_t *region,
                                               uint8_t reg_count)
{
    if (region == NULL) {
        FATAL_ERR(ATU_ERR_CHECK_ADDR_OVERLAP_NULL_REGION);
        return ATU_ERR_CHECK_ADDR_OVERLAP_NULL_REGION;
    }

    if (reg_count == 0U) {
        FATAL_ERR(ATU_ERR_CHECK_ADDR_OVERLAP_ZERO_REG_COUNT);
        return ATU_ERR_CHECK_ADDR_OVERLAP_ZERO_REG_COUNT;
    }

    /* None of the region should have zero or overflowing size */
    for (uint32_t idx_1 = 0; idx_1 < reg_count; idx_1++) {
        if (region[idx_1].size == 0U) {
            FATAL_ERR(ATU_ERR_CHECK_ADDR_OVERLAP_ZERO_REGION_SIZE);
            return ATU_ERR_CHECK_ADDR_OVERLAP_ZERO_REGION_SIZE;
        }
        if ((UINT32_MAX - region[idx_1].log_addr) < region[idx_1].size) {
            FATAL_ERR(ATU_ERR_CHECK_ADDR_OVERLAP_REGION_SIZE_OVERFLOW);
            return ATU_ERR_CHECK_ADDR_OVERLAP_REGION_SIZE_OVERFLOW;
        }
    }

    /* Test every region to every other region against overlapping */
    for (uint32_t idx_1 = 0; idx_1 < (reg_count - 1U); idx_1++) {

        const uint32_t start_addr_1 = region[idx_1].log_addr;
        const uint32_t end_addr_1 = (region[idx_1].log_addr + region[idx_1].size) - 1U;

        for (uint32_t idx_2 = (idx_1 + 1U); idx_2 < reg_count; idx_2++) {

            const uint32_t start_addr_2 = region[idx_2].log_addr;
            const uint32_t end_addr_2 = (region[idx_2].log_addr + region[idx_2].size) - 1U;

            if ((start_addr_1 <= end_addr_2) && (start_addr_2 <= end_addr_1)) {
                FATAL_ERR(ATU_ERR_CHECK_ADDR_OVERLAP_REGION_OVERLAP);
                return ATU_ERR_CHECK_ADDR_OVERLAP_REGION_OVERLAP;
            }
        }
    }

    return ATU_ERR_NONE;
}

static enum atu_error_t atu_static_cfg_init(struct atu_dev_t *dev,
                                            const struct atu_region_map_t *ptr_reg,
                                            const uint8_t stat_count)
{
    enum atu_error_t err;

    err = (stat_count > dev->cfg->number_static_slots)
              ? ATU_ERR_STAT_CFG_COUNT
              : atu_check_addr_overlap(ptr_reg, stat_count);
    if (err != ATU_ERR_NONE) {
        return err;
    }

    for (uint32_t idx = 0; idx < stat_count; idx++) {

        err = atu_rse_initialize_region(dev, (uint8_t)(idx + dev->cfg->static_slot_start),
                                        ptr_reg[idx].log_addr, ptr_reg[idx].phys_addr,
                                        ptr_reg[idx].size);
        if (err != ATU_ERR_NONE) {
            return err;
        }

        err = atu_rse_set_bus_attributes(dev, (uint8_t)(idx + dev->cfg->static_slot_start),
                                         ptr_reg[idx].out_bus_attr);
        if (err != ATU_ERR_NONE) {
            return err;
        }
    }

    return ATU_ERR_NONE;
}

static enum atu_error_t atu_static_cfg_uninit(struct atu_dev_t *dev,
                                              const uint8_t atu_stat_count)
{
    enum atu_error_t err;

    err = (atu_stat_count > dev->cfg->number_static_slots) ? ATU_ERR_STAT_CFG_COUNT : ATU_ERR_NONE;
    if (err != ATU_ERR_NONE) {
        return err;
    }

    for (uint32_t idx = 0; idx < atu_stat_count; idx++) {
        /* Pass each entry of static configuration to ATU unintialize */
        err = atu_rse_uninitialize_region(dev, (uint8_t)(idx + dev->cfg->static_slot_start));
        if (err != ATU_ERR_NONE) {
            return err;
        }
    }

    return ATU_ERR_NONE;
}
#endif /* ATU_STATIC_CFG_ENABLED */

static enum atu_error_t atu_check_slot_cfg_valid(struct atu_dev_t *dev)
{
    uint32_t stat_start;
    uint32_t dyn_start;
    uint32_t stat_end;
    uint32_t dyn_end;
    const uint8_t hw_avail_count = atu_rse_get_supported_region_count(dev);

    if ((dev->cfg->number_static_slots == 0U) || (dev->cfg->number_dynamic_slots == 0U)) {
        return ATU_ERR_NONE;
    }

    stat_start = dev->cfg->static_slot_start;
    dyn_start = dev->cfg->dynamic_slot_start;

    if (stat_start > (UINT32_MAX - dev->cfg->number_static_slots)) {
        FATAL_ERR(ATU_ERR_SLOT_CFG_STATIC_RANGE_OVERFLOW);
        return ATU_ERR_SLOT_CFG_STATIC_RANGE_OVERFLOW;
    }

    if (dyn_start > (UINT32_MAX - dev->cfg->number_dynamic_slots)) {
        FATAL_ERR(ATU_ERR_SLOT_CFG_DYNAMIC_RANGE_OVERFLOW);
        return ATU_ERR_SLOT_CFG_DYNAMIC_RANGE_OVERFLOW;
    }

    stat_end = stat_start + dev->cfg->number_static_slots;
    dyn_end = dyn_start + dev->cfg->number_dynamic_slots;

    if ((stat_start < dyn_end) && (dyn_start < stat_end)) {
        FATAL_ERR(ATU_ERR_SLOT_CFG_STATIC_DYNAMIC_OVERLAP);
        return ATU_ERR_SLOT_CFG_STATIC_DYNAMIC_OVERLAP;
    }

    if ((dev->cfg->number_static_slots + dev->cfg->number_dynamic_slots > hw_avail_count) ||
        (dyn_end > hw_avail_count) || (dev->cfg->number_dynamic_slots > ATU_DYN_MAX_NUMBER_SLOTS)) {
        FATAL_ERR(ATU_ERR_SLOT_CFG_EXCEEDS_HW_AVAIL);
        return ATU_ERR_SLOT_CFG_EXCEEDS_HW_AVAIL;
    }

    return ATU_ERR_NONE;
}

uint16_t atu_rse_get_page_size(struct atu_lib_t *atu)
{
    const struct _atu_reg_map_t *p_atu = (struct _atu_reg_map_t *)atu->dev->cfg->base;

    return (uint16_t)(0x1u << ATU_GET_ATUPS(p_atu));
}

enum atu_error_t atu_rse_drv_init(struct atu_lib_t *atu,
                                  struct atu_dev_t *dev,
                                  uint8_t secure_domains,
                                  const struct atu_region_map_t atu_static_cfg[],
                                  const uint8_t atu_stat_cfg_cnt)
{
    enum atu_error_t err = ATU_ERR_NONE;

    if (atu == NULL) {
        FATAL_ERR(ATU_ERR_DRV_INIT_NULL_ATU);
        return ATU_ERR_DRV_INIT_NULL_ATU;
    }

    if (dev == NULL) {
        FATAL_ERR(ATU_ERR_DRV_INIT_NULL_DEV);
        return ATU_ERR_DRV_INIT_NULL_DEV;
    }

    if (dev->cfg == NULL) {
        FATAL_ERR(ATU_ERR_DRV_INIT_NULL_DEV_CFG);
        return ATU_ERR_DRV_INIT_NULL_DEV_CFG;
    }

    atu->dev = dev;

    /* Ensure no overlap in slot configuration */
    err = atu_check_slot_cfg_valid(dev);
    if (err != ATU_ERR_NONE) {
        return err;
    }

#if ATU_STATIC_CFG_ENABLED
    if (atu_stat_cfg_cnt > 0U) {
        err = atu_static_cfg_init(dev, atu_static_cfg, atu_stat_cfg_cnt);
        if (err != ATU_ERR_NONE) {
            return err;
        }
    }
#endif /* ATU_STATIC_CFG_ENABLED */

#if ATU_DYNAMIC_CFG_ENABLED
    atu->secure_domains = secure_domains;
    err = atu_dyn_cfg_init(atu);
#endif /* ATU_DYNAMIC_CFG_ENABLED */

    return err;
}

enum atu_error_t atu_rse_drv_deinit(struct atu_lib_t *atu, const uint8_t atu_static_cfg_cnt)
{
    enum atu_error_t err = ATU_ERR_NONE;

    if (atu == NULL) {
        FATAL_ERR(ATU_ERR_DRV_DEINIT_NULL_ATU);
        return ATU_ERR_DRV_DEINIT_NULL_ATU;
    }

#if ATU_STATIC_CFG_ENABLED
    if (atu_static_cfg_cnt > 0U) {
        err = atu_static_cfg_uninit(atu->dev, atu_static_cfg_cnt);
        if (err != ATU_ERR_NONE) {
            return err;
        }
    }
#endif /* ATU_STATIC_CFG_ENABLED */

#if ATU_DYNAMIC_CFG_ENABLED
    memset(atu->las, 0, sizeof(atu->las));
#endif /* ATU_DYNAMIC_CFG_ENABLED */

    return err;
}

#if ATU_DYNAMIC_CFG_ENABLED

enum atu_error_t atu_rse_map_addr_to_log_addr(struct atu_lib_t *atu,
                                              uint64_t phys_addr,
                                              uint32_t log_addr,
                                              uint32_t size,
                                              uint32_t out_bus_attr)
{
    struct atu_region_map_t addr_req = {
        .log_addr = log_addr,
        .out_bus_attr = out_bus_attr,
        .phys_addr = phys_addr,
        .size = size
    };

    if (atu == NULL) {
        FATAL_ERR(ATU_ERR_MAP_ADDR_TO_LOG_ADDR_NULL_ATU);
        return ATU_ERR_MAP_ADDR_TO_LOG_ADDR_NULL_ATU;
    }

    if (atu->dev == NULL) {
        FATAL_ERR(ATU_ERR_MAP_ADDR_TO_LOG_ADDR_NULL_DEV);
        return ATU_ERR_MAP_ADDR_TO_LOG_ADDR_NULL_DEV;
    }

    return atu_map_addr(atu, &addr_req);
}

enum atu_error_t atu_rse_map_addr_automatically(struct atu_lib_t *atu,
                                                uint64_t phys_addr,
                                                uint32_t size,
                                                uint32_t out_bus_attr,
                                                uint32_t *log_addr,
                                                uint32_t *avail_size)
{
    enum atu_error_t err;
    struct atu_region_map_t addr_req = {
        .dynamically_allocate_logical_address = true,
        .out_bus_attr = out_bus_attr,
        .phys_addr = phys_addr,
        .size = size
    };

    if (atu == NULL) {
        FATAL_ERR(ATU_ERR_MAP_ADDR_AUTOMATICALLY_NULL_ATU);
        return ATU_ERR_MAP_ADDR_AUTOMATICALLY_NULL_ATU;
    }

    if (atu->dev == NULL) {
        FATAL_ERR(ATU_ERR_MAP_ADDR_AUTOMATICALLY_NULL_DEV);
        return ATU_ERR_MAP_ADDR_AUTOMATICALLY_NULL_DEV;
    }

    err = atu_map_addr(atu, &addr_req);

    if (err == ATU_ERR_NONE) {
        *log_addr = addr_req.log_addr;
        *avail_size = addr_req.size;
    }

    return err;
}

enum atu_error_t atu_rse_free_addr(struct atu_lib_t *atu, uint32_t log_addr)
{
    enum atu_error_t err;
    uint8_t atu_slot_idx = ATU_INVALID_U8;
    struct atu_dev_t *dev;
    const struct _atu_reg_map_t *p_atu;
    enum atu_log_type_t las_type;
    struct atu_las_ctx_t *las;
    uint8_t start_id;
    uint8_t end_id;
    bool manual;

    if (atu == NULL) {
        FATAL_ERR(ATU_ERR_FREE_ADDR_NULL_ATU);
        return ATU_ERR_FREE_ADDR_NULL_ATU;
    }

    if (atu->dev == NULL) {
        FATAL_ERR(ATU_ERR_FREE_ADDR_NULL_DEV);
        return ATU_ERR_FREE_ADDR_NULL_DEV;
    }

    dev = atu->dev;
    p_atu = (struct _atu_reg_map_t *)dev->cfg->base;

    err = get_dyn_cfg_slot_idx(dev, log_addr, &atu_slot_idx);
    if ((err == ATU_ERR_NONE) && (atu_slot_idx == ATU_INVALID_U8)) {
        // This region isn't mapped
        return ATU_ERR_NONE;
    } else if (err != ATU_ERR_NONE) {
        return err;
    }

    switch (p_atu->aturgpv[atu_slot_idx]) {
    case 0:
       /* The address matched an enabled dynamic slot, but the slot has no
        * recorded users. Report the inconsistent ATU bookkeeping and leave the
        * slot unchanged; callers decide whether cleanup failure is fatal.
        */
        NONFATAL_ERR(ATU_ERR_FREE_ADDR_SLOT_ZERO_USERS);
        return ATU_ERR_FREE_ADDR_SLOT_ZERO_USERS;
    case 1:
        err = atu_rse_set_region_general_purpose_value(dev, atu_slot_idx, 0U);
        if (err != ATU_ERR_NONE) {
            return err;
        }
        break;
    default:
        err = atu_rse_set_region_general_purpose_value(dev, atu_slot_idx,
                                                       p_atu->aturgpv[atu_slot_idx] - 1U);
        if (err != ATU_ERR_NONE) {
            return err;
        }
        return ATU_ERR_NONE;
    }

    las_type = get_las_type_from_log_addr(dev, log_addr);
    if (las_type >= ATU_LOG_ADDR_TYPE_MAX) {
        FATAL_ERR(ATU_ERR_FREE_ADDR_LOG_ADDR_OUTSIDE_LAS);
        return ATU_ERR_FREE_ADDR_LOG_ADDR_OUTSIDE_LAS;
    }

    las = &atu->las[las_type];

    /* Restore window span from tracking and decrement counters */
    {
        uint8_t local = (uint8_t)(atu_slot_idx - dev->cfg->dynamic_slot_start);
        if (local < dev->cfg->number_dynamic_slots) {
            start_id = (uint8_t)(las->slot_start_win[local] & ATU_SLOT_WIN_MASK);
            end_id = las->slot_end_win[local];
            manual = ((las->slot_start_win[local] & ATU_SLOT_FLAG_MANUAL) != 0U);

            if ((start_id != ATU_INVALID_U8) && (end_id != ATU_INVALID_U8) && (start_id <= end_id)) {
                las_window_refcnt_dec(las, start_id, end_id, manual);
            }

            las->slot_start_win[local] = ATU_INVALID_U8;
            las->slot_end_win[local] = ATU_INVALID_U8;
        }
    }

    err = atu_rse_uninitialize_region(dev, atu_slot_idx);
    return err;
}

#endif /* ATU_DYNAMIC_CFG_ENABLED */
