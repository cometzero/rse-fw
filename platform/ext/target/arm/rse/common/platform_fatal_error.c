/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */


#include "fatal_error.h"

#include "rse_security_state.h"

static bool prevent_recursion = false;

bool log_error_permissions_check(uint32_t err, bool is_fatal)
{
    bool secure_state = true;

    /* Avoid issues where one of the following functions also throws a fatal
     * error.
     */
    if (prevent_recursion) {
        return false;
    }

    prevent_recursion = true;

    if (rse_is_in_secure_state(&secure_state) != TFM_PLAT_ERR_SUCCESS) {
        prevent_recursion = false;
        return false;
    }

    if (!secure_state) {
        prevent_recursion = false;
        return true;
    }

    prevent_recursion = false;

    return false;
}
