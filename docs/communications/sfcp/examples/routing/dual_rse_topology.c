/*
 * SPDX-License-Identifier: BSD-3-Clause
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 */

#define AMOUNT_OF_NODES 2
#define AMOUNT_OF_RSES 2

#include "../../headers/rse_comms_routing.h"

/* docs_anchor:dual_rse_topology_example_decl:start */
rse_comms_routing_table_t rse_routing_tables[AMOUNT_OF_RSES] = {
    [0] = {0, 1},
    [1] = {1, 0},
};

link_id_t rse_comms_get_route(node_id_t node)
{
    if (node >= AMOUNT_OF_NODES) {
        return 0;
    }

    uint32_t rse_id = get_rse_id();

    assert(node != rse_id);

    return rse_routing_tables[rse_id][node];
}
/* docs_anchor:dual_rse_topology_example_decl:end */
