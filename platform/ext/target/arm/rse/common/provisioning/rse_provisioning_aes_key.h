/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_PROVISIONING_AES_KEY_H__
#define __RSE_PROVISIONING_AES_KEY_H__

#include <stdbool.h>
#include <stdint.h>
#include "platform_error_codes.h"
#include "rse_provisioning_message.h"

enum tfm_plat_err_t rse_provisioning_setup_blob_decryption_key(
    const struct rse_provisioning_authentication_header_t *header, uint32_t *key_id);

enum tfm_plat_err_t
rse_provisioning_setup_master_key(const struct rse_provisioning_authentication_header_t *header);

bool rse_provisioning_master_key_is_setup(void);

#endif /* __RSE_PROVISIONING_AES_KEY_H__ */
