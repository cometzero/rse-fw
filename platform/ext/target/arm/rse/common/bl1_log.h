/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __RSE_BL1_LOG_H__
#define __RSE_BL1_LOG_H__

#include "tfm_log.h"

#ifdef RSE_BL1_EXTRA_DEBUG_LOGS
#define EXTRA_BL1_LOG_INFO(...) INFO(__VA_ARGS__)
#else
#define EXTRA_BL1_LOG_INFO(...)
#endif

#endif /* __RSE_BL1_LOG_H__ */
