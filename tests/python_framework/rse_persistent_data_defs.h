/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * Minimal dependencies for test-side parsing of struct rse_persistent_data.
 */

#ifndef __TEST_RSE_PERSISTENT_DATA_DEFS_H__
#define __TEST_RSE_PERSISTENT_DATA_DEFS_H__

#include <stdint.h>

#include "rse_otp_config.h"
#include "rse_provisioning_message.h"
#include "region_defs.h"

#ifdef RSE_SUBPLATFORM_PAL_PERSISTENT_DATA
#include "rse_subplatform_persistent_data.h"
#endif

struct test_rse_debug_request {
    uint32_t certified_debug_vector[4];
    uint32_t mac_tag[4];
    uint32_t cookie;
};

#endif
