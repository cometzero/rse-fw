Protocol requirements
=====================

<!-- docs_anchor:protocol_requirements_core_section:start -->
Endianness
----------

Data field values of size > 1 byte MUST be encoded in little-endian format

Data size
---------

The message protocol does not deal with message/reply sizes. Those are handled
at the Link layer.

Data reception
--------------

The Sender SHOULD assume that it might never receive a Reply, as there is no
guarantee that the Receiver (or any forwarding Node) has not crashed. SFCP does
not guarantee a timeout within the protocol, so the Sender may not receive an
error response in the case that the Message cannot be delivered to the sender.
The Sender SHOULD implement a timeout mechanism.

Link uniqueness
---------------
<!-- docs_anchor:protocol_requirements_core_section:end -->

At a single point in time, a Node MUST route all Packets to another Node via a
single Link. Replies to a Message MUST be routed via the same Link as that the
message was Received on. Routing logic MAY be updated to changes which Link is
used to route Packets if and only if routing logic in all Nodes which have
altered routes are updated:

* While there are no outstanding Messages which have not been replied to
* Before any Messages are sent using the updated routes

If two physical Nodes share multiple links (for example where one link is used
as a higher priority link) either:

* One of the two links MUST NOT be used.
* One of the physical Nodes MUST be partitioned into multiple logical Nodes

Where a physical Node with multiple Links is partitioned into multiple logical
Nodes, it is not permitted for:

* The logical Nodes which share a physical node to send messages to each other.
* The logical Nodes to send messages unless the amount of threads of execution
  is greater than the number of logical Nodes which are receiving in Handler
  mode.

This is in order to prevent deadlocks where one logical Node is sending a
multi-frame message to another Node, while that Node is in the process of
sending a message to the other logical Node hosted on the Physical Node.
In this scenario:

1. Logical Node 1A would transmit the first link frame of it's message, waiting
   for Node 2 to read and acknowledge so further frames could be sent.
2. Simultaneously Node 2 would transmit the first link frame to Node 1B, waiting
   for Node 1B to read and acknowledge so further frames could be sent.
3. Because link transmissions do not feature a timeout, and it's not possible
   for separate links to be aware of the deadlock, all 3 Nodes will remain in
   this state.

This situation may also occur between two Physical Nodes if they Simultaneously
send messages to each other, and is dealt with via Link contention handling.
