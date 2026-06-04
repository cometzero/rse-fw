/*
* Copyright (c) 2026, Arm Limited. All rights reserved.
*
* SPDX-License-Identifier: BSD-3-Clause
*
*/

#ifndef NI_710AE_APU_DRV_H
#define NI_710AE_APU_DRV_H

#include <stdint.h>

/**
 * \brief NI-710AE APU device structure
 */
struct ni710ae_apu_dev_t {
    const uintptr_t base;
    uint8_t region_count;
};

/**
 * \brief NI-710AE APU background type enumerations
 */
enum ni710ae_apu_br_type_t {
    NCI_FOREGROUND = 0x0,
    NCI_BACKGROUND = 0x1,
};

/**
 * \brief NI-710AE APU access permission defines
 */
/* As per spec */
#define NCI_N_SEC_W 0x01U
#define NCI_SEC_W   0x02U
#define NCI_N_SEC_R 0x04U
#define NCI_SEC_R   0x08U

#define NCI_N_SEC_RW (NCI_N_SEC_R | NCI_N_SEC_W)
#define NCI_SEC_RW   (NCI_SEC_R | NCI_SEC_W)

#define NCI_ALL_PERM (NCI_N_SEC_RW | NCI_SEC_RW)

/**
 * \brief NI-710AE APU entity selection defines
 */
/* Program specific values */
#define NCI_ID_0_SELECT   0x0U
#define NCI_ID_1_SELECT   0x1U
#define NCI_ID_2_SELECT   0x2U
#define NCI_ID_3_SELECT   0x3U
#define NCI_ID_UNASSIGNED 0x0U

#define NCI_MAX_NUMBER_OF_IDS        0x4U
#define NCI_ID_PERMISSION_UNASSIGNED 0x0U

/**
 * \brief NI-710AE APU entity valid defines
 */
/* Program specific values */
#define NCI_ID_VALID_NONE 0x0U
#define NCI_ID_0_VALID    0x1U
#define NCI_ID_1_VALID    0x2U
#define NCI_ID_2_VALID    0x4U
#define NCI_ID_3_VALID    0x8U

/**
 * \brief NI-710AE APU error codes.
 */
enum ni710ae_apu_err_t {
    NI710AE_APU_SUCCESS = 0,
    NI710AE_APU_ERR_INVALID_ARG,
    NI710AE_APU_ERR_NO_MEM,
    NI710AE_APU_ERR,
};

/**
 * \brief NI-710AE APU lock type enumerations
 */
enum ni710ae_apu_lock_type_t {
    /* Program specific values */
    NCI_UNLOCK = 0x0,
    NCI_LOCK = 0x1,
};

/**
 * \brief NI-710AE APU region enable type enumerations
 */
enum ni710ae_apu_region_enable_type_t {
    /* Program specific values */
    NCI_REGION_DISABLE = 0x0,
    NCI_REGION_ENABLE = 0x1,
};

/**
 * \brief Enables NI-710AE APU
 *
 * \param[in] dev NI-710AE APU device structure.
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
enum ni710ae_apu_err_t ni710ae_apu_enable(struct ni710ae_apu_dev_t *dev);

/**
 * \brief Enables NI-710AE APU SLVERR response.
 *
 * \param[in] dev NI-710AE APU device structure.
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
enum ni710ae_apu_err_t ni710ae_apu_sync_err_enable(
    struct ni710ae_apu_dev_t *dev);

/**
 * \brief Enables NI-710AE APU FMU error reporting.
 *
 * Enables forwarding of APU fault events to the Fault Management Unit (FMU)
 * by setting the FMU error enable control bit in the APU control register.
 *
 * \param[in] dev NI-710AE APU device structure.
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
enum ni710ae_apu_err_t ni710ae_apu_fmu_err_enable(
    struct ni710ae_apu_dev_t *dev);

/**
 * \brief Initialize NI-710AE APU
 *
 * \param[in] dev NI-710AE APU device structure.
 * \param[in] region APU region number to be initialized.
 * \param[in] base_addr Base address of the region.
 * \param[in] end_addr End address of the region.
 * \param[in] background Specify if the region is background or foreground.
 * \param[in] permissions Array of OR'ed access permissions.
 * \param[in] entity_ids Array of entity IDs.
 * \param[in] id_valid OR'ed entity IDs where these IDs are valid.
 * \param[in] region_enable Specify if the region needs to be enabled.
 * \param[in] lock Lock or unlock an APU region.
 *
 * \return NI710AE_APU_SUCCESS on success, otherwise an error code.
 */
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
    enum ni710ae_apu_lock_type_t lock);

#endif /* NI_710AE_APU_DRV_H */
