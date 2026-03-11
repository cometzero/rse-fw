/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __BL1_MAIN_IMAGE_OPS_H__
#define __BL1_MAIN_IMAGE_OPS_H__

/** @brief Selects the active BL1 main image. */
#define bl1_main_select_image           bl1_2_select_image
/** @brief Rolls back the BL1 main image selection to the previous image. */
#define bl1_main_rollback_image         bl1_2_rollback_image
/** @brief Stores the BL1 main image binding data. */
#define bl1_main_do_image_binding       bl1_2_do_image_binding
/** @brief Validates the stored BL1 main image binding data. */
#define bl1_main_validate_image_binding bl1_2_validate_image_binding
/** @brief Copies the BL1 main image header into memory. */
#define bl1_main_copy_image_header      bl1_2_copy_image_header

#endif /* __BL1_MAIN_IMAGE_OPS_H__ */
