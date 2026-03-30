/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_BOOT_HAL_BL1_MAIN_H__
#define __RSE_BOOT_HAL_BL1_MAIN_H__

#include "platform_error_codes.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief On a specific RSE subplatform, extend the common BL1 main
 *        boot_platform_post_init() function that is shared by all RSE
 *        subplatforms. Runs at the end of said boot_platform_post_init().
 *
 * \return Returns TFM_PLAT_ERR_SUCCESS on success, and a different TFM
 *         platform error code otherwise.
 */

enum tfm_plat_err_t bl1_main_rse_subplatform_post_init(void);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_BOOT_HAL_BL1_MAIN_H__ */
