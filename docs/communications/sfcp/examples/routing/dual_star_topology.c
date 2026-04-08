/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */


#define AMOUNT_OF_NODES 8

#include "../../headers/rse_comms_routing.h"

/* docs_anchor:dual_star_topology_example_decl:start */
rse_comms_routing_table_t hub_routing_table[2] = {
    {0, 2, 3, 4, 1, 1, 1, 1},
    {1, 1, 1, 1, 0, 2, 3, 4},
};

rse_comms_routing_table_t spoke_routing_table = {1, 1, 1, 1, 1, 1, 1, 1};

link_id_t rse_comms_get_route(node_id_t node)
{
    if (node >= AMOUNT_OF_NODES) {
        return 0;
    }

    uint32_t rse_id = get_rse_id();

    assert(node != rse_id);

    if (is_spoke_rse(rse_id)) {
        return spoke_routing_table[node];
    }

    if (rse_id == 0) {
        return rse_comms_routing_table_t[0];
    } else {
        return rse_comms_routing_table_t[1];
    }
}
/* docs_anchor:dual_star_topology_example_decl:end */
