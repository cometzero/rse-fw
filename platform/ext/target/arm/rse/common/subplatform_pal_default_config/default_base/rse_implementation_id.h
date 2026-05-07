/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_IMPLEMENTATION_ID_DEFAULT_CONFIG_H__
#define __RSE_IMPLEMENTATION_ID_DEFAULT_CONFIG_H__

/*
 * The Implementation ID claim uniquely identifies the platform implementation.
 * It is composed from the SOC_ID, STEP, and VERSION fields of SOC_INFO.
 *
 * NOTE: This value is used only at build time to create CoRIM reference values.
 *       It must match the value returned by tfm_plat_get_implementation_id().
 */
#define RSE_PLATFORM_IMPLEMENTATION_ID 0xADDE0F0E

#endif /* __RSE_IMPLEMENTATION_ID_DEFAULT_CONFIG_H__ */
