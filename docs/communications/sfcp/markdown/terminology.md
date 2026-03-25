Terminology
===========

Node
----

A *Node* is either Physical Node, a Subsystem inside or System outside the Soc
capable of sending a message to the RSE, or a Logical Node.

A Logical Node is a partition of a physical Node such that it is possible that
the RSE can guarantee that it is communicating with that partition. It is
anticipated that this differentiation will be done in line with Arm CCA Physical
Address Space (PAS) partitioning, because this allows for guarantees that
messages from that logical node have the privilege level to access that PAS.
This would be implemented by restricting the Link hardware to that PAS.

Inside a PAS, the link to RSE MUST only be available to the most trusted
software running in that Logical Node. Less-trusted software may access the RSE
as a Client where the more-trusted software performs access control, as the RSE
is not able to perform access-control at the level of granularity where (for
example) it can determine what memory a Linux process is allowed to access.

Where Node is used without specifying if it is physical or logical, it may be
either.

Link
----

A *Link* is a physical medium capable of transporting a message, combined with
software to encode and decode information over that medium. This usually
involves both a hardware driver for the Link, as well as a link-layer protocol
which adds and reads link-specific metadata to a message. A Link implements OSI
layers 1 and 2. Links may fragment a message into multiple Link Frames.


Sender
------

A *Sender* is the Node which sends the ``sfcp_msg_t`` and then receives the
``sfcp_reply_t`` in response.

Receiver
--------

A *Receiver* is the Node which receives the ``sfcp_msg_t`` and then sends
the ``sfcp_reply_t`` in response.

Packet
-------

A *Packet* is an ``sfcp_packet_t``. It can be either a Message or a Reply
depending on whether it is initiating an exchange or is response to a Message.

Message
-------

A *Message* is a Packet sent from the Sender to the Receiver.

Reply
-------

A *Reply* is a Packet sent from the Receiver to the Sender.

Handler
-------

A *Handler* is a function which performs actions based on a received message,
they are used when a message is received asynchronously.
