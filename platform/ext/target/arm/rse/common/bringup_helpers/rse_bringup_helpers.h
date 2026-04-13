/*
 * Copyright (c) 2023, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_BRINGUP_HELPERS_H__
#define __RSE_BRINGUP_HELPERS_H__

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief   Run the platform bringup-helper flow if a bringup mode is requested.
 *
 * This helper checks the platform-defined bringup selectors and, if requested,
 * transfers execution to an unauthenticated image in SRAM. Platform bringup
 * flows may either boot an image already resident in SRAM or copy an image
 * from flash into SRAM before transferring control. It is intended for early
 * board bringup.
 *
 * \note    This function must not be called if the LCM is in PCI TP mode.
 */
void rse_run_bringup_helpers_if_requested(void);

#ifdef __cplusplus
}
#endif

#endif /* __RSE_BRINGUP_HELPERS_H__ */
