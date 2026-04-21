/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef __RSE_ILCU_REGS_H__
#define __RSE_ILCU_REGS_H__

#if (RSE_ILCU_VERSION == 0)
#include "rse_ilcu_regs_rse_1_5.h"
#elif (RSE_ILCU_VERSION == 1)
#include "rse_ilcu_regs_rse_1_6.h"
#else
#error "Unsupported RSE_ILCU_VERSION value"
#endif

#endif /* __RSE_ILCU_REGS_H__ */
