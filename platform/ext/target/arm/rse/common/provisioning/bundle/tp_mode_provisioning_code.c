/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "rse_provisioning_message_handler.h"
#include "tfm_plat_defs.h"

/* This is a stub to make the linker happy */
void __Vectors(void) {}

__attribute__((section("DO_PROVISION"))) enum tfm_plat_err_t do_provision(void)
{
    message_provisioning_finished(PROVISIONING_REPORT_STEP_RUN_BLOB);

    return TFM_PLAT_ERR_SUCCESS;
}
