/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __SCMI_PLAT_LOG_H__
#define __SCMI_PLAT_LOG_H__

#ifdef SCMI_COMMS_FOR_BL2_POLLING_MODE

#include "bootutil/bootutil_log.h"

#define BL2_LOG_PREFIX "BL2: "

#define SCMI_PLAT_LOG_INF(...) BOOT_LOG_INF(BL2_LOG_PREFIX __VA_ARGS__)
#define SCMI_PLAT_LOG_DBG(...) BOOT_LOG_DBG(BL2_LOG_PREFIX __VA_ARGS__)
#define SCMI_PLAT_LOG_ERR(...) BOOT_LOG_ERR(BL2_LOG_PREFIX __VA_ARGS__)
/* using BOOT_LOG_INF as there is no BOOT_LOG_NOT */
#define SCMI_PLAT_LOG_NOT(...) BOOT_LOG_INF(BL2_LOG_PREFIX __VA_ARGS__)

#endif
#ifdef SCMI_COMMS_FOR_RUNTIME_IRQ_NOTIFICATIONS

#include "tfm_log.h"

#define INF_LOG_PREFIX "[INF][SCMI] "
#define DBG_LOG_PREFIX "[DBG][SCMI] "
#define ERR_LOG_PREFIX "[ERR][SCMI] "
#define NOT_LOG_PREFIX "[NOT][SCMI] "
#define NEWLINE_SUFFIX "\r\n"

#define SCMI_PLAT_LOG_INF(fmt, ...) INFO_RAW(INF_LOG_PREFIX fmt NEWLINE_SUFFIX, ##__VA_ARGS__)
#define SCMI_PLAT_LOG_DBG(fmt, ...) VERBOSE_RAW(DBG_LOG_PREFIX fmt NEWLINE_SUFFIX, ##__VA_ARGS__)
#define SCMI_PLAT_LOG_ERR(fmt, ...) ERROR_RAW(ERR_LOG_PREFIX fmt NEWLINE_SUFFIX, ##__VA_ARGS__)
#define SCMI_PLAT_LOG_NOT(fmt, ...) NOTICE_RAW(NOT_LOG_PREFIX fmt NEWLINE_SUFFIX, ##__VA_ARGS__)

#endif

#endif /* __SCMI_PLAT_LOG_H__ */
