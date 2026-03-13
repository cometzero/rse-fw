/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __CONFIG_PARTITION_PS_H__
#define __CONFIG_PARTITION_PS_H__

#include "config_tfm.h"
#ifdef ALIASED_PS_PARTITION_IS_BEING_BUILT /* ITS aliasing */
#include "ps_object_defs.h"
#include "ps_object_table_defs.h"
#endif /* ALIASED_PS_PARTITION_IS_BEING_BUILT */

/* Check invalid configs. */
#if PS_ROLLBACK_PROTECTION && PLATFORM_NV_COUNTER_MODULE_DISABLED
#error "Invalid config: PS_ROLLBACK_PROTECTION and PLATFORM_NV_COUNTER_MODULE_DISABLED!"
#endif

#if PS_ROLLBACK_PROTECTION && (!defined(PS_ENCRYPTION))
#error "Invalid config: PS_ROLLBACK_PROTECTION and NOT PS_ENCRYPTION!"
#endif

#if (!PS_ROLLBACK_PROTECTION) && defined(PS_ENCRYPTION) && \
    (defined(PS_CRYPTO_AEAD_ALG_GCM) || defined(PS_CRYPTO_AEAD_ALG_CCM))
#error "Invalid config: NOT PS_ROLLBACK_PROTECTION and PS_ENCRYPTION and PSA_ALG_GCM or PSA_ALG_CCM!"
#endif

#if defined(PS_ENCRYPTION) && !defined(PS_CRYPTO_KEY_DERIVATION_ALG_HKDF) && \
   !defined(PS_CRYPTO_KEY_DERIVATION_ALG_CMAC)
#error "Invalid config: PS_ENCRYPTION and NOT PS_CRYPTO_KEY_DERIVATION_ALG_HKDF and NOT PS_CRYPTO_KEY_DERIVATION_ALG_CMAC!"
#endif

/*
 * ITS_VALIDATE_METADATA_FROM_FLASH shall be enabled when PS_VALIDATE_METADATA_FROM_FLASH is
 * enabled
 */
#if PS_VALIDATE_METADATA_FROM_FLASH && (!ITS_VALIDATE_METADATA_FROM_FLASH)
#error "Invalid config: ITS_VALIDATE_METADATA_FROM_FLASH shall be enabled when PS_VALIDATE_METADATA_FROM_FLASH is enabled"
#endif

#ifdef ALIASED_PS_PARTITION_IS_BEING_BUILT /* ITS aliasing */
_Static_assert(ITS_MAX_ASSET_SIZE >= (PS_MAX_ASSET_SIZE + PS_OBJECT_HEADER_SIZE), "Invalid config: ITS_MAX_ASSET_SIZE shall be greater than or equal to PS_MAX_ASSET_SIZE + PS_OBJECT_HEADER_SIZE when ITS aliasing is enabled");
_Static_assert(ITS_MAX_ASSET_SIZE >= PS_OBJ_TABLE_SIZE, "Invalid config: ITS_MAX_ASSET_SIZE shall be greater than or equal to PS_OBJ_TABLE_SIZE when ITS aliasing is enabled");
#endif /* ALIASED_PS_PARTITION_IS_BEING_BUILT */

#endif /* __CONFIG_PARTITION_PS_H__ */
