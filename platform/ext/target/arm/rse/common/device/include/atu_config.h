/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/**
 * \file    atu_config.h
 * \brief   ATU configuration for RSE
 */

#ifndef _ATU_CONFIG_H_
#define _ATU_CONFIG_H_

#include "atu_rse_region_map.h"
#include "platform_base_address.h"

extern const struct atu_region_map_t atu_regions_static[];
extern const uint8_t atu_stat_count;

#define ATU_STATIC_CFG_ENABLED  1
#define ATU_DYNAMIC_CFG_ENABLED 1

#endif /* _ATU_CONFIG_H_ */
