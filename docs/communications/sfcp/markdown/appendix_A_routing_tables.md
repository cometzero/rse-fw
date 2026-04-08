Appendix A: Example routing implementation
==========================================

In this implementation of `sfcp_get_route`, the routing table is static, and is
provisioned into each Node. If the topology of the system is known at the time
that ``BL1_2`` is provisioned, then the RSE routing table MUST be provisioned as
part of the ``BL1_2`` code. If the system topology is not know at that time (for
example, due to ``BL1_2`` being provisioned onto a chiplet before it is known
what system that chiplet will be attached to) then the RSE routing table MUST be
provisioned as part of the DM OTP section.

Routing tables for non-RSE nodes is expected to be provided in their code image.

A routing table is an array of (``uint8_t``) ``sfcp_link_id_t``s, one for each Node
in the system.

``` {.C}
!include`snippetStart="/* docs_anchor:sfcp_link_id_decl:start */", snippetEnd="/* docs_anchor:sfcp_link_id_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_link_defs.h
```

It is valid to either:
 1. Provision a specific routing table to each Node
 2. Provision an array of routing tables to a node, then select the correct table
    from that array.

The second option is often preferable, since it avoid different provisioning
blobs/Code Images for each RSE/Node.

In the case where the routing table is being provisioned into DM OTP, a further
option is to have a single provisioning blob select the correct specific routing
table when it is run on the node.

### Topology Map

The routing table is generated from a Topology Map. A Topology Map is an
undirected graph. Topology maps are stored in [Trivial Graph Format
(TGF)](https://en.wikipedia.org/wiki/Trivial_Graph_Format).

Nodes in the graph correspond to comms Nodes, and indices of the nodes in the
graph MUST correspond to comms Node IDs. Nodes MAY be labelled in order to
improve readability. The ID of the TGF node MUST be the same as the Node ID

Edges in the graph correspond to the ability for a node to message another node,
whether via a direct link or via a shared bus. TGF Edges MUST:

 * Have the label ``Node <a> Link <x> Node <b> Link <y>`` where ``x`` is the
   Link ID that Node ``a`` should use to send a message to Node ``b``, and the
   ``y`` is the Link ID that Node ``b`` will receive the message on (and use to
   reply).

Examples
--------

### Dual-RSE

For example, the following Topology Map

``` {.tgf}
!include ../examples/routing/dual_rse_topology.tgf
```

Describes a system where there are two RSEs and no other comms Nodes. Each RSE
sends messages to the other on link 1, and receives messages on link 1.

![Dual-RSE topology diagram](../diagrams/dual_rse_topology.png)

The example above uses the following routing tables and ``sfcp_get_route``
implementation:

``` {.c}
!include`snippetStart="/* docs_anchor:dual_rse_topology_example_decl:start */", snippetEnd="/* docs_anchor:dual_rse_topology_example_decl:end */"` ../examples/routing/dual_rse_topology.c
```

For example, if RSE 1 wanted to message RSE 0, it would call
``sfcp_get_route(0, ...)``. This function would first look up its own routing
table ``routing_tables[1]``, and would then index that table with the Node ID of
RSE 1 ``routing_tables[1][0]`` finding that the Link ID required is `1`

### Single Bus

For example, the following Topology Map

``` {.tgf}
!include ../examples/routing/single_bus_topology.tgf
```
Describes a system where there are three RSEs and a BMC, all connected via a
single bus (for example I3C). All Nodes send all messages on Link 1, and receive
all messages on Link 1. In this case, the Link transport protocol must handle
tracking Sender and Receiver addresses.

![Single-bus topology diagram](../diagrams/single_bus_topology.png)

The example above uses the following routing tables and ``sfcp_get_route``
implementation:

``` {.c}
!include`snippetStart="/* docs_anchor:single_bus_topology_example_decl:start */", snippetEnd="/* docs_anchor:single_bus_topology_example_decl:end */"` ../examples/routing/single_bus_topology.c
```

For example, if the BMC wanted to message RSE 1, it would call
``sfcp_get_route(1, ...)``. This function would index its table with the Node ID
of RSE 1 ``bmc_routing_table[1]`` finding that the Link ID required is `1`.

Note that the BMC table is not included in the RSE tables array, as they would
be provisioned with separate firmware, so there would be no reason to include
the RSE tables in the BMC firmware or vice-versa.

### Dual Star

For example, the following Topology Map

``` {.tgf}
!include ../examples/routing/dual_star_topology.tgf
```

Describes a system where there two "hub" RSEs, which each connect to three
"spoke" RSEs and to each other. In this example it is not possible for Node 2 to
send a message directly to Node 6, it must be forwarded twice, first by Node 0
and then by Node 4.

![Dual-star topology diagram](../diagrams/dual_star_topology.png)

The example above uses the following routing tables and ``sfcp_get_route``
implementation

``` {.c}
!include`snippetStart="/* docs_anchor:dual_star_topology_example_decl:start */", snippetEnd="/* docs_anchor:dual_star_topology_example_decl:end */"` ../examples/routing/dual_star_topology.c
```

In this example space is saved in the routing table by using a single table for
all spoke RSEs, as they must route all messages to their hub RSE and they all
use the same Link ID for this route.

The hub RSEs then have their own routing tables, routing messages either
directly to their spoke RSEs or via the other hub RSE.

For example, if RSE 2 wanted to message RSE 6, it would call
``sfcp_get_route(6, ...)``. This function would use the spoke routing table and
look up ``spoke_routing_table[6]``, and would find that the Link ID required is
`1`. RSE 2 would then send its message via link 1, and it would be received by
RSE 0.

RSE 0 would read the message, find that the intended recipient was not Node 0,
and would therefore decide to forward the message. It would then look up its
routing table ``hub_routing_table[0]`` and the Link ID for Node 6
``hub_routing_table[0][6]``, finding that it should forward the message via Link
1

RSE 4 would read the message, find that the intended recipient was not Node 4,
and would therefore decide to forward the message. It would then look up its
routing table ``hub_routing_table[1]`` and the Link ID for Node 6
``hub_routing_table[1][6]``, finding that it should forward the message via Link
1, where it would be received by RSE 6. The reply would follow the same path by
looking up the Sender ID in the routing table at each hop.
