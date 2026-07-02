/*
 * Copyright (c) 2021-2022, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __BUILD_CONFIG_CHECK__
#define __BUILD_CONFIG_CHECK__

/*
 * This file checks whether the build configurations is set correctly or not.
 * Also sets necessary toolchain-specific configurations.
 */

/* Check isolation levels. */
#ifndef TFM_ISOLATION_LEVEL
#error TFM_ISOLATION_LEVEL is not defined.
#elif (TFM_ISOLATION_LEVEL != 1) && (TFM_ISOLATION_LEVEL != 2) && (TFM_ISOLATION_LEVEL != 3)
#error Invalid TFM_ISOLATION_LEVEL value. The possible values are 1, 2 and 3.
#endif

/* Check if there are unsupported thread priority. */
#include "load/spm_load_api.h"
#include "thread.h"

#if (TO_THREAD_PRIORITY(PARTITION_PRI_HIGHEST) != THRD_PRIOR_HIGHEST) ||  \
    (TO_THREAD_PRIORITY(PARTITION_PRI_HIGH)    != THRD_PRIOR_HIGH)    ||  \
    (TO_THREAD_PRIORITY(PARTITION_PRI_NORMAL)  != THRD_PRIOR_MEDIUM)  ||  \
    (TO_THREAD_PRIORITY(PARTITION_PRI_LOW)     != THRD_PRIOR_LOW)     ||  \
    (TO_THREAD_PRIORITY(PARTITION_PRI_LOWEST)  != THRD_PRIOR_LOWEST)
#error "Partition priority converting to thread priority error!"
#endif

#endif /* __BUILD_CONFIG_CHECK__ */
