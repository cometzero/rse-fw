/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __PS_OBJECT_TABLE_DEFS_H__
#define __PS_OBJECT_TABLE_DEFS_H__

#include <stdint.h>
#include "config_tfm.h"

#ifdef PS_ENCRYPTION
#include "crypto/ps_crypto_interface.h"
#endif

/*!
 * \struct ps_obj_table_info_t
 *
 * \brief Object table information structure.
 */
struct ps_obj_table_entry_t {
#ifdef PS_ENCRYPTION
    uint8_t tag[PS_TAG_LEN_BYTES];  /*!< MAC value of AEAD object */
#if PS_AES_KEY_USAGE_LIMIT != 0
    uint32_t num_blocks;            /*!< blocks encrypted/decrypted with current key */
#endif
#else
    uint32_t version;               /*!< File version */
#endif
    psa_storage_uid_t uid;          /*!< Object UID */
    int32_t client_id;              /*!< Client ID */
};

/* Specifies number of entries in the table. The number of entries is the
 * number of assets, defined in asset_defs.h, plus one extra entry to store
 * a new object when the code processes a change in a file.
 */

#ifndef ALIASED_ITS_PARTITION_IS_BEING_BUILT /* Non-aliasing case + ITS aliasing case PS partition */
#define PS_OBJ_TABLE_ENTRIES (PS_NUM_ASSETS + 1)
#else /* ITS aliasing case ITS partition */
#define PS_CLIENT_ASSET_LIMIT (PS_NUM_ASSETS + 3) /* 3 because PS temporary object, active + scratch PS partition object table */
#define NON_PS_CLIENT_ASSET_LIMIT (ITS_NUM_ASSETS + 1) /* 1 because ITS temporary object */
#define PS_OBJ_TABLE_ENTRIES (PS_CLIENT_ASSET_LIMIT + NON_PS_CLIENT_ASSET_LIMIT)
#endif /* ALIASED_ITS_PARTITION_IS_BEING_BUILT */

/*!
 * \struct ps_obj_table_t
 *
 * \brief Object table structure.
 */
struct ps_obj_table_t {
#ifdef PS_ENCRYPTION
  union ps_crypto_t crypto;      /*!< Crypto metadata. */
#endif

  uint8_t version;               /*!< PS object system version. */

#if (!PS_ROLLBACK_PROTECTION)
  uint8_t swap_count;            /*!< Swap counter to distinguish 2 different
                                  *   object tables.
                                  */
#endif /* PS_ROLLBACK_PROTECTION */

  struct ps_obj_table_entry_t obj_db[PS_OBJ_TABLE_ENTRIES]; /*!< Table's
                                                             *   entries
                                                             */
};

/* Object table size */
#define PS_OBJ_TABLE_SIZE            sizeof(struct ps_obj_table_t)

#endif /* __PS_OBJECT_TABLE_DEFS_H__ */
