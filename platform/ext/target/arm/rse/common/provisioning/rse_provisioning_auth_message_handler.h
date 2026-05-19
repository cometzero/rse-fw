/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_PROVISIONING_BLOB_HANDLER_H__
#define __RSE_PROVISIONING_BLOB_HANDLER_H__

#include "rse_provisioning_message.h"
#include "tfm_plat_defs.h"
#include "rse_kmu_slot_ids.h"

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum tfm_plat_err_t (*setup_blob_decryption_key_func_t)(
    const struct rse_provisioning_authentication_header_t *, uint32_t *);
typedef enum tfm_plat_err_t (*blob_pre_run_hook_func_t)(
    const struct rse_provisioning_authentication_header_t *);
typedef enum tfm_plat_err_t (*get_rotpk_func_t)(
    const struct rse_provisioning_authentication_header_t *,
    struct rse_provisioning_public_key_t *, bool *);

struct default_blob_authenticated_data_handler_ctx_t {
    setup_blob_decryption_key_func_t setup_blob_decryption_key;
    blob_pre_run_hook_func_t blob_pre_run_hook;
    get_rotpk_func_t get_rotpk;
    bool message_is_chainloaded;
};

enum tfm_plat_err_t default_blob_handler(const struct rse_provisioning_message_blob_t *blob,
                                         size_t msg_size, const void *ctx);


enum tfm_plat_err_t default_authenticated_plain_data_handler(const struct rse_provisioning_message_authenticated_plain_t *auth_plain,
                                                            size_t msg_size, const void *ctx);


#ifdef __cplusplus
}
#endif

#endif /* __RSE_PROVISIONING_BLOB_HANDLER_H__ */
