/*
* Copyright (c) 2026, Arm Limited. All rights reserved.
*
* SPDX-License-Identifier: BSD-3-Clause
*
*/

#include "ni_710ae_apu_drv.h"
#include "ni_710ae_apu_reg.h"
#include <stdbool.h>
#include <stddef.h>

/* PRID Fields */
/* ID Value Fields */
#define PRID_ID_MASK    (0xFFU)
#define PRID_ID0_OFFSET (0U)
#define PRID_ID1_OFFSET (16U)
#define PRID_ID2_OFFSET (0U)
#define PRID_ID3_OFFSET (16U)

/* Permission Fields */
#define PRID_PERM_MASK       (0x0FU)
#define PRID_PERM_ID0_OFFSET (8U)
#define PRID_PERM_ID1_OFFSET (24U)
#define PRID_PERM_ID2_OFFSET (8U)
#define PRID_PERM_ID3_OFFSET (24U)

/* PRBAR Fields */
#define PRBAR_BASEADDR_MASK      (0xFFFFFFC0U)
#define PRBAR_REGION_ENABLE_MASK (1U)
#define PRBAR_BACKGROUND_MASK    (1U << 1)
#define PRBAR_LOCK_MASK          (1U << 2)

/* PRLAR Fields */
#define PRLAR_ENDADDR_MASK    (0xFFFFFFC0U)
#define PRLAR_ID_VALID_MASK   (0xFU)
#define PRLAR_ID_VALID_OFFSET (0U)

/* APU_CTLR Fields */
#define APU_CTLR_ENABLE_MASK   (1U) /* Bit 0: APU enable */
#define APU_CTLR_FMU_ERR_MASK  (1U << 1) /* Bit 1: FMU error enable */
#define APU_CTLR_SYNC_ERR_MASK (1U << 2) /* Bit 2: Sync error enable */

enum bit_action_t { CLEAR_BIT = 0, SET_BIT = 1 };

#define APU_CTLR_REGION_4K_MASK            (1U << 3)

#define NI710AE_APU_REGION_64B_GRANULARITY   0x40ULL
#define NI710AE_APU_REGION_4KB_GRANULARITY   0x1000ULL

#define NI710AE_APU_REGION_64B_ALIGN_MASK \
    (NI710AE_APU_REGION_64B_GRANULARITY - 1ULL)

#define NI710AE_APU_REGION_4KB_ALIGN_MASK \
    (NI710AE_APU_REGION_4KB_GRANULARITY - 1ULL)

/*
 * APU Programming
 */

/**
 * \brief Set a bitfield in a 32-bit hardware register.
 *
 * This function performs a read-modify-write on a 32-bit register to update
 * a specific field defined by a bitmask and offset.
 *
 * \param[in,out] reg     Pointer to the register to modify.
 * \param[in]     mask    Bitmask for the field to modify (unshifted).
 * \param[in]     offset  Bit offset of the field within the register.
 * \param[in]     value   New value to write to the field (unshifted).
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
static inline enum ni710ae_apu_err_t set_register_bitfield(
    volatile uint32_t *reg,
    uint32_t mask,
    uint32_t offset,
    uint32_t value)
{
    if (reg == NULL) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    uint32_t reg_value = *reg;

    reg_value &= ~(mask << offset);
    reg_value |= (value & mask) << offset;

    *reg = reg_value;

    return NI710AE_APU_SUCCESS;
}

/**
 * \brief Conditionally sets or clears a bit in a register.
 *
 * \param[in,out] reg    Pointer to the target register.
 * \param[in]     mask   Bitmask of the bit to modify.
 * \param[in]     action Action -> SET_BIT or CLEAR_BIT.
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
static inline enum ni710ae_apu_err_t modify_register_bit(
    volatile uint32_t *reg,
    uint32_t mask,
    enum bit_action_t action)
{
    if (reg == NULL) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    if (action == SET_BIT) {
        *reg |= mask;
    } else if (action == CLEAR_BIT) {
        *reg &= ~mask;
    } else {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    return NI710AE_APU_SUCCESS;
}

/**
 * \brief Sets NI-710AE APU address range,
 *
 * \param[in] dev           NI-710AE APU device struct \ref ni710ae_apu_dev_t
 * \param[in] region        APU region number to be initialized
 * \param[in] base_addr     Base address of the region
 * \param[in] end_addr      End address of the region
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
static enum ni710ae_apu_err_t ni710ae_apu_set_addr_range(
    struct ni710ae_apu_dev_t *dev,
    uint8_t region,
    uint64_t base_addr,
    uint64_t end_addr)
{
    struct ni710ae_apu_reg_map_t *reg;
    uint64_t granularity;
    uint64_t align_mask;

    if ((dev == NULL) || (dev->base == (uintptr_t)NULL) ||
        (region >= dev->region_count)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    reg = (struct ni710ae_apu_reg_map_t *)dev->base;

    /*
     * APU_CTLR.apu_region_4k defines the supported address
     * region granularity:
     *  0 -> 64B granularity
     *  1 -> 4KB granularity
     */
    if ((reg->apu_ctlr & APU_CTLR_REGION_4K_MASK) != 0U) {
        granularity = NI710AE_APU_REGION_4KB_GRANULARITY;
        align_mask = NI710AE_APU_REGION_4KB_ALIGN_MASK;
    } else {
        granularity = NI710AE_APU_REGION_64B_GRANULARITY;
        align_mask = NI710AE_APU_REGION_64B_ALIGN_MASK;
    }

    /* Ensure end address is not smaller than base address */
    if (end_addr < base_addr) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    /* Prevent overflow for inclusive end address validation */
    if (end_addr == UINT64_MAX) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    /*
     * Check base alignment and inclusive end address alignment
     * based on the configured APU granularity.
     */
    if (((base_addr & align_mask) != 0ULL) ||
        (((end_addr + 1ULL) & align_mask) != 0ULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    /* Ensure region size is at least one granularity unit */
    if ((end_addr - base_addr + 1ULL) < granularity) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    /* Set base address */
    reg->region[region].prbar_high = (uint32_t)(base_addr >> 32U);
    reg->region[region].prbar_low = (uint32_t)(PRBAR_BASEADDR_MASK & base_addr);

    /* Set end address */
    reg->region[region].prlar_high = (uint32_t)(end_addr >> 32U);
    reg->region[region].prlar_low = (uint32_t)(PRLAR_ENDADDR_MASK & end_addr);

    return NI710AE_APU_SUCCESS;
}

/**
 * \brief Sets NI-710AE APU access permissions
 *
 * \param[in] dev           NI-710AE APU device struct \ref ni710ae_apu_dev_t
 * \param[in] region        APU region number to be initialized
 * \param[in] permission    Or'ing of required access permissions
 * \param[in] id_select     Specify entity id number
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
static enum ni710ae_apu_err_t ni710ae_apu_set_access_perms(
    struct ni710ae_apu_dev_t *dev,
    uint8_t region,
    uint8_t permission,
    uint32_t id_select)
{
    struct ni710ae_apu_reg_map_t *reg;
    enum ni710ae_apu_err_t status = NI710AE_APU_SUCCESS;

    if ((dev == NULL) || (dev->base == (uintptr_t)NULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    if ((permission & ~NCI_ALL_PERM) != 0U) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    reg = (struct ni710ae_apu_reg_map_t *)dev->base;

    if (region >= dev->region_count) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    switch (id_select) {
    case NCI_ID_0_SELECT:
        status = set_register_bitfield(
            &reg->region[region].prid_low,
            PRID_PERM_MASK,
            PRID_PERM_ID0_OFFSET,
            permission);
        break;
    case NCI_ID_1_SELECT:
        status = set_register_bitfield(
            &reg->region[region].prid_low,
            PRID_PERM_MASK,
            PRID_PERM_ID1_OFFSET,
            permission);
        break;
    case NCI_ID_2_SELECT:
        status = set_register_bitfield(
            &reg->region[region].prid_high,
            PRID_PERM_MASK,
            PRID_PERM_ID2_OFFSET,
            permission);
        break;
    case NCI_ID_3_SELECT:
        status = set_register_bitfield(
            &reg->region[region].prid_high,
            PRID_PERM_MASK,
            PRID_PERM_ID3_OFFSET,
            permission);
        break;
    default:
        status = NI710AE_APU_ERR_INVALID_ARG;
        break;
    }

    return status;
}

/**
 * \brief Sets NI-710AE APU lock
 *
 * \param[in] dev           NI-710AE APU device struct \ref ni710ae_apu_dev_t
 * \param[in] region        APU region number to be initialized
 * \param[in] lock          Lock or Unlock an APU region \ref
 * ni710ae_apu_lock_type_t
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
static enum ni710ae_apu_err_t ni710ae_apu_set_lock(
    struct ni710ae_apu_dev_t *dev,
    uint8_t region,
    enum ni710ae_apu_lock_type_t lock)
{
    struct ni710ae_apu_reg_map_t *reg;
    enum ni710ae_apu_err_t status = NI710AE_APU_SUCCESS;

    if ((dev == NULL) || (dev->base == (uintptr_t)NULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }
    reg = (struct ni710ae_apu_reg_map_t *)dev->base;

    if (region >= dev->region_count) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }
    if (lock == NCI_LOCK) {
        status = modify_register_bit(
            &reg->region[region].prbar_low, PRBAR_LOCK_MASK, SET_BIT);
    } else {
        status = modify_register_bit(
            &reg->region[region].prbar_low, PRBAR_LOCK_MASK, CLEAR_BIT);
    }

    return status;
}

/**
 * \brief Sets NI-710AE APU background/foreground type for a region
 *
 * \param[in] dev           NI-710AE APU device struct \ref ni710ae_apu_dev_t
 * \param[in] region        APU region number to be initialized
 * \param[in] background    Specify if the region is background or a foreground
 *                          region \ref ni710ae_apu_br_type_t
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
static enum ni710ae_apu_err_t ni710ae_apu_set_br(
    struct ni710ae_apu_dev_t *dev,
    uint8_t region,
    enum ni710ae_apu_br_type_t background)
{
    struct ni710ae_apu_reg_map_t *reg;
    enum ni710ae_apu_err_t status = NI710AE_APU_SUCCESS;

    if ((dev == NULL) || (dev->base == (uintptr_t)NULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }
    reg = (struct ni710ae_apu_reg_map_t *)dev->base;

    if (region >= dev->region_count) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }
    if (background == NCI_BACKGROUND) {
        status = modify_register_bit(
            &reg->region[region].prbar_low, PRBAR_BACKGROUND_MASK, SET_BIT);
    } else {
        status = modify_register_bit(
            &reg->region[region].prbar_low, PRBAR_BACKGROUND_MASK, CLEAR_BIT);
    }

    return status;
}

/**
 * \brief Enables NI-710AE APU region
 *
 * \param[in] dev           NI-710AE APU device struct \ref ni710ae_apu_dev_t
 * \param[in] region        APU region number to be initialized
 * \param[in] region_enable Specify if the region needs to be enabled or not.
 *                          \ref ni710ae_apu_region_enable_type_t
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
static enum ni710ae_apu_err_t ni710ae_apu_set_region_enable(
    struct ni710ae_apu_dev_t *dev,
    uint8_t region,
    enum ni710ae_apu_region_enable_type_t region_enable)
{
    struct ni710ae_apu_reg_map_t *reg;
    enum ni710ae_apu_err_t status = NI710AE_APU_SUCCESS;

    if ((dev == NULL) || (dev->base == (uintptr_t)NULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }
    reg = (struct ni710ae_apu_reg_map_t *)dev->base;

    if (region >= dev->region_count) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }
    if (region_enable == NCI_REGION_ENABLE) {
        status = modify_register_bit(
            &reg->region[region].prbar_low, PRBAR_REGION_ENABLE_MASK, SET_BIT);
    } else {
        status = modify_register_bit(
            &reg->region[region].prbar_low,
            PRBAR_REGION_ENABLE_MASK,
            CLEAR_BIT);
    }

    return status;
}

/**
 * \brief Sets NI-710AE APU id_valid for a region
 *
 * \param[in] dev           NI-710AE APU device struct \ref ni710ae_apu_dev_t
 * \param[in] region        APU region number to be initialized
 * \param[in] id_valid      Bitmap selecting which APU ID entries are enabled.
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
static enum ni710ae_apu_err_t ni710ae_apu_set_id_valid(
    struct ni710ae_apu_dev_t *dev,
    uint8_t region,
    uint32_t id_valid)
{
    struct ni710ae_apu_reg_map_t *reg;
    enum ni710ae_apu_err_t status = NI710AE_APU_SUCCESS;

    if ((dev == NULL) || (dev->base == (uintptr_t)NULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    reg = (struct ni710ae_apu_reg_map_t *)dev->base;

    if (region >= dev->region_count) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }
    status = set_register_bitfield(
        &reg->region[region].prlar_low,
        PRLAR_ID_VALID_MASK,
        PRLAR_ID_VALID_OFFSET,
        id_valid);

    return status;
}

enum ni710ae_apu_err_t ni710ae_apu_enable(struct ni710ae_apu_dev_t *dev)
{
    struct ni710ae_apu_reg_map_t *reg;
    enum ni710ae_apu_err_t status = NI710AE_APU_SUCCESS;

    if ((dev == NULL) || (dev->base == (uintptr_t)NULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }
    reg = (struct ni710ae_apu_reg_map_t *)dev->base;

    status = modify_register_bit(&reg->apu_ctlr, APU_CTLR_ENABLE_MASK, SET_BIT);

    return status;
}

enum ni710ae_apu_err_t ni710ae_apu_sync_err_enable(struct ni710ae_apu_dev_t *dev)
{
    struct ni710ae_apu_reg_map_t *reg;
    enum ni710ae_apu_err_t status = NI710AE_APU_SUCCESS;

    if ((dev == NULL) || (dev->base == (uintptr_t)NULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }
    reg = (struct ni710ae_apu_reg_map_t *)dev->base;

    status =
        modify_register_bit(&reg->apu_ctlr, APU_CTLR_SYNC_ERR_MASK, SET_BIT);

    return status;
}

enum ni710ae_apu_err_t ni710ae_apu_fmu_err_enable(struct ni710ae_apu_dev_t *dev)
{
    struct ni710ae_apu_reg_map_t *reg;

    if ((dev == NULL) || (dev->base == (uintptr_t)NULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    reg = (struct ni710ae_apu_reg_map_t *)dev->base;

    return modify_register_bit(&reg->apu_ctlr, APU_CTLR_FMU_ERR_MASK, SET_BIT);
}

/**
 * \brief Assign custom NI-710AE APU id values
 * \param[in] dev           NI-710AE APU device struct \ref ni710ae_apu_dev_t
 * \param[in] region        APU region number to be initialized
 * \param[in] id_value      New ID value
 * \param[in] id_select     Specify entity id number
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
static enum ni710ae_apu_err_t ni710ae_apu_assign_id(
    struct ni710ae_apu_dev_t *dev,
    uint8_t region,
    uint8_t id_value,
    uint32_t id_select)
{
    struct ni710ae_apu_reg_map_t *reg;
    enum ni710ae_apu_err_t status = NI710AE_APU_SUCCESS;

    if ((dev == NULL) || (dev->base == (uintptr_t)NULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }
    reg = (struct ni710ae_apu_reg_map_t *)dev->base;

    if (region >= dev->region_count) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }
    switch (id_select) {
    case NCI_ID_0_SELECT:
        status = set_register_bitfield(
            &reg->region[region].prid_low,
            PRID_ID_MASK,
            PRID_ID0_OFFSET,
            id_value);
        break;
    case NCI_ID_1_SELECT:
        status = set_register_bitfield(
            &reg->region[region].prid_low,
            PRID_ID_MASK,
            PRID_ID1_OFFSET,
            id_value);
        break;
    case NCI_ID_2_SELECT:
        status = set_register_bitfield(
            &reg->region[region].prid_high,
            PRID_ID_MASK,
            PRID_ID2_OFFSET,
            id_value);
        break;
    case NCI_ID_3_SELECT:
        status = set_register_bitfield(
            &reg->region[region].prid_high,
            PRID_ID_MASK,
            PRID_ID3_OFFSET,
            id_value);
        break;
    default:
        status = NI710AE_APU_ERR_INVALID_ARG;
        break;
    }

    return status;
}

static enum ni710ae_apu_err_t ni710ae_apu_is_enabled(
    struct ni710ae_apu_dev_t *dev,
    uint8_t *enabled)
{
    struct ni710ae_apu_reg_map_t *reg;

    if ((dev == NULL) || (enabled == NULL) || (dev->base == (uintptr_t)NULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    reg = (struct ni710ae_apu_reg_map_t *)dev->base;
    *enabled = ((reg->apu_ctlr & APU_CTLR_ENABLE_MASK) != 0U);

    return NI710AE_APU_SUCCESS;
}

static bool ni710ae_apu_region_count_valid(uint8_t count)
{
    return (count == 4U)  ||
           (count == 8U)  ||
           (count == 16U) ||
           (count == 20U) ||
           (count == 32U);
}

static enum ni710ae_apu_err_t ni710ae_apu_validate_id_config(
    const uint8_t *entity_ids,
    uint8_t id_valid)
{
    if (entity_ids == NULL) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    if ((id_valid & ~(NCI_ID_0_VALID | NCI_ID_1_VALID |
                      NCI_ID_2_VALID | NCI_ID_3_VALID)) != 0U) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    /*
     * Validate that all enabled entity IDs are unique.
     *
     * Iterate through all valid entity ID entries specified by id_valid
     * and check for duplicate entity ID assignments. Return an error if
     * any two enabled entries contain the same entity ID value.
     */
    for (uint32_t i = 0U; i < NCI_MAX_NUMBER_OF_IDS; i++) {
        if ((id_valid & (1U << i)) == 0U) {
            continue;
        }

        for (uint32_t j = i + 1U; j < NCI_MAX_NUMBER_OF_IDS; j++) {
            if (((id_valid & (1U << j)) != 0U) &&
                (entity_ids[i] == entity_ids[j])) {
                return NI710AE_APU_ERR_INVALID_ARG;
            }
        }
    }

    return NI710AE_APU_SUCCESS;
}

enum ni710ae_apu_err_t ni710ae_apu_initialize_region(
    struct ni710ae_apu_dev_t *dev,
    uint8_t region,
    uint64_t base_addr,
    uint64_t end_addr,
    enum ni710ae_apu_br_type_t background,
    const uint8_t *permissions,
    const uint8_t *entity_ids,
    uint8_t id_valid,
    enum ni710ae_apu_region_enable_type_t region_enable,
    enum ni710ae_apu_lock_type_t lock)
{
    enum ni710ae_apu_err_t status;
    uint8_t enabled;

    if ((dev == NULL) || (permissions == NULL) || (entity_ids == NULL)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    status = ni710ae_apu_is_enabled(dev, &enabled);
    if (status != NI710AE_APU_SUCCESS) {
        return status;
    }

    if (enabled) {
        return NI710AE_APU_ERR;
    }

    if (!ni710ae_apu_region_count_valid(dev->region_count)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    if ((dev->base == (uintptr_t)NULL) || (region >= dev->region_count)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    if ((lock != NCI_LOCK) && (lock != NCI_UNLOCK)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    if ((background != NCI_FOREGROUND) && (background != NCI_BACKGROUND)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    if ((region_enable != NCI_REGION_ENABLE) &&
        (region_enable != NCI_REGION_DISABLE)) {
        return NI710AE_APU_ERR_INVALID_ARG;
    }

    status = ni710ae_apu_validate_id_config(entity_ids, id_valid);
    if (status != NI710AE_APU_SUCCESS) {
        return status;
    }

    /* Program APU ID values and permissions */
    for (uint32_t id_idx = 0; id_idx < NCI_MAX_NUMBER_OF_IDS; ++id_idx) {
        status = ni710ae_apu_set_access_perms(
            dev, region, permissions[id_idx], id_idx);
        if (status != NI710AE_APU_SUCCESS) {
            return status;
        }

        status = ni710ae_apu_assign_id(dev, region, entity_ids[id_idx], id_idx);
        if (status != NI710AE_APU_SUCCESS) {
            return status;
        }
    }

    /* Program APU region start and end addresses */
    status = ni710ae_apu_set_addr_range(dev, region, base_addr, end_addr);
    if (status != NI710AE_APU_SUCCESS) {
        return status;
    }

    /* Program region background/foreground type */
    status = ni710ae_apu_set_br(dev, region, background);
    if (status != NI710AE_APU_SUCCESS) {
        return status;
    }

    /* Program valid bits for configured APU ID entries */
    status = ni710ae_apu_set_id_valid(dev, region, id_valid);
    if (status != NI710AE_APU_SUCCESS) {
        return status;
    }

    /* Enable APU region */
    status = ni710ae_apu_set_region_enable(dev, region, region_enable);
    if (status != NI710AE_APU_SUCCESS) {
        return status;
    }

    /* Program APU region lock. The region remains locked until reset */
    status = ni710ae_apu_set_lock(dev, region, lock);

    return status;
}
