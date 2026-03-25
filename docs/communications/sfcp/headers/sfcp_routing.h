/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#ifndef __SFCP_ROUTING_H__
#define __SFCP_ROUTING_H__

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

enum sfcp_routing_priority {
    SFCP_ROUTING_PRIORITY_MIN = 0,
    SFCP_ROUTING_PRIORITY_NORMAL = UINT32_MAX / 2,
    SFCP_ROUTING_PRIORITY_MAX = UINT32_MAX,
};

typedef uint8_t sfcp_node_id_t;
typedef uint8_t sfcp_link_id_t;

typedef sfcp_link_id_t sfcp_routing_table_t[];

sfcp_link_id_t sfcp_get_route(sfcp_node_id_t node, enum sfcp_routing_priority priority);

#ifdef __cplusplus
}
#endif

#endif /* __SFCP_ROUTING_H__ */
