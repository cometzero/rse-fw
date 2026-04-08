Routing
=======

Messages are routed based on a Sender and Receiver Node IDs. A Node ID is a
``uint8_t`` 8-bit unsigned integer. There can be a maximum of 256 nodes in a
system.

``` {.C}
!include`snippetStart="/* docs_anchor:sfcp_node_id_decl:start */", snippetEnd="/* docs_anchor:sfcp_node_id_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_link_defs.h
```

Links are identified by a ``uint8_t`` 8-bit unsigned Link ID. There can be a
maximum of 255 Links per node. Each node does not need to have the same number
of links. Each link ID does not need to correspond to the same type of link on
each Node. Link ID 0 is reserved.

``` {.C}
!include`snippetStart="/* docs_anchor:sfcp_link_id_decl:start */", snippetEnd="/* docs_anchor:sfcp_link_id_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_link_defs.h
```

When sending a message, the Sender calls ``sfcp_send_message`` with the
``receiver`` argument being the Node they wish the message to be sent to. The
comms routing implementation must then translate the Receiver ID into a Link ID
using ``sfcp_get_route``.

``` {.C}
!include`snippetStart="/* docs_anchor:sfcp_hal_get_route_decl:start */", snippetEnd="/* docs_anchor:sfcp_hal_get_route_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_link_hal.h
```

This function MUST return either a valid Link ID which corresponds to either a
direct link to the target Node, or a valid link ID which links to a Node which
has the ability to forward the message to the target Node, or ``0`` if:

1. There is no possible route to the Node
2. The Node ID is otherwise invalid.

Calling this function with the Node ID of the current node is UNDEFINED, and
MUST NOT be performed. Implementations SHOULD flag this as a programmer error,
e.g. by using ``assert``.

``sfcp_send_message`` must check that the returned Link ID is not ``0``
before continuing to send the message. If the Link ID is ``0`` it MUST return an
error.

This function MAY return different Links depending on the priority value.

A suggested implementation of this function based on routing tables can be found
in [Appendix A](#appendix-a-example-routing-implementation)

Message Forwarding
------------------

The link returned by ``sfcp_get_route`` may or may not deliver the message
directly to the Receiver to the node depending on the topology (see [Dual Star
Topology example](#dual-star)). If a Node receives a message for which it is not
the Receiver, it MUST either:

1. Return an ``SFCP_ERROR_FORWARDING_NOT_SUPPORTED`` error if it does not
   support sending forwarding protocol messages or if it does not have a route
   to the Recipient.
2. Send it onwards to the next-hop for the Receiver. The message MUST NOT be
   altered in any way.

Unlike other forwarding protocols, no Time-To-Live (TTL) mechanism is
implemented, Loops MUST be prevented when the routing logic is designed.
