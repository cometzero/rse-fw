Datastructures
==============

``sfcp_header_t``
-----------------

```c
!include`snippetStart="/* docs_anchor:sfcp_header_decl:start */", snippetEnd="/* docs_anchor:sfcp_header_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_defs.h
```

<!-- docs_anchor:sfcp_header_description_section:start -->
* ``metadata.packet_type`` specifies the type of the Packet. It MUST be an
  element of `sfcp_packet_type_t`.
  * `SFCP_PACKET_TYPE_MSG_NEEDS_REPLY` specifies a Message to which
    the Receiver MUST send a Reply. Forwarding Nodes MUST forward this message
    towards the Receiver.
  * `SFCP_PACKET_TYPE_MSG_NO_REPLY` specifies a Message to which the
    Receiver MUST NOT send a reply. The Sender MUST NOT wait for a reply.
    Forwarding Nodes MUST forward this Packet towards the Receiver.
  * `SFCP_PACKET_TYPE_REPLY` specifies a Reply to a Message which has been
    successfully delivered to the Receiver. Forwarding Nodes MUST forward this
    Packet towards the Sender.
  * `SFCP_PACKET_TYPE_ERROR_REPLY` specifies a Reply to a Message which
    cannot be successfully delivered to the Receiver. Forwarding Nodes MUST
    forward this Packet towards the Sender. This type of Packet cannot be
    encrypted.

* ``metadata.uses_cryptography`` specifies if the Packet uses cryptography for
  authentication and encryption. If this bit is set, the ``.cryptography_used``
  union field MUST be used. More information can be found in [The cryptography
  section.](#cryptography)

* ``metadata.uses_id_extension`` specifies if the Packet uses the ID extension.
  If this bit is set, the ``.id_extension_used`` union field MUST be used,
  and the Application ID and Client ID MUST be read from their respective
  fields. If the bit is not set, the Client ID MUST be assumed to be 0, the
  Application ID MUST be assumed to be 0, and the ``.id_extension_not_used``
  union field MUST be used. More information can be found in [The ID extension
  section.](#id-extension)

* ``metadata.reserved`` is reserved space for future protocol versions. This
  MUST be `0b0` for Packets complying to the protocol specified in this
  document.

* ``metadata.protocol_version`` specifies the version of the communications
  protocol used. This MUST be `0b10` for Packets complying to the protocol
  specified in this document. If a Packet is received which does not have
  `protocol_version == 0b10`, then the Receiver MUST immediately cease
  processing the Packet.

* ``sender_id`` specifies the Node ID of the Sender. This is the Node which
  will send the Message and then receive the Reply.

* ``sender_id`` specifies the Node ID of the Receiver. This is the Node which
  will receive the Message and then send the Reply.

* ``message_id`` specifies the ID of the message. Any message ID may be used,
  but a message ID must not be reused until the Reply to the Message which
  used that message ID has been received. If the client ID extension is
  used, it is permissible to reuse the same message ID with a different
  client ID, as long as the `(message_id, client_id)` pair is not reused.
<!-- docs_anchor:sfcp_header_description_section:end -->

``rse_packet_t``
----------------

```c
!include`snippetStart="/* docs_anchor:sfcp_packet_decl:start */", snippetEnd="/* docs_anchor:sfcp_packet_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_defs.h
```

<!-- docs_anchor:sfcp_packet_description_section:start -->
This structure defines the Packet. Different members of the unions are used
depending on the value of the `header`.

* `.cryptography_used` is used if
  `packet_type != SFCP_PACKET_TYPE_PROTOCOL_ERROR_REPLY` and
  `uses_cryptography == 1`

* `.cryptography_not_used` is used if
  `packet_type != SFCP_PACKET_TYPE_PROTOCOL_ERROR_REPLY` and
  `uses_cryptography == 0`

* `id_extension_used` is used if
  `packet_type != SFCP_PACKET_TYPE_PROTOCOL_ERROR_REPLY` and
  `uses_id_extension == 1`

* `.id_extension_not_used` is used if
  `packet_type != SFCP_PACKET_TYPE_PROTOCOL_ERROR_REPLY` and
  `uses_id_extension == 0`

* `.error_reply` is used if
  `packet_type == SFCP_PACKET_TYPE_PROTOCOL_ERROR_REPLY`

No matter the structure of the Packet, the fields retain the same values (if
they are used):

* `payload` is the application payload which will be delivered to the
  application specified by `application_id`

* `client_id` is the ID of the client on behalf of which the Sender is sending
  the Message. More information can be found in [The ID extension
  section.](#id-extension)

* `application_id` is the ID of the application running on the Receiver to which
  the Message should be delivered. More information can be found in [The ID
  extension section.](#id-extension)

* `cryptography_metadata` metadata used in order to ensure confidentiality and
  authenticity of the Message. More information can be found in [The cryptography
  section.](#cryptography)

* `protocol_error` is an `enum sfcp_protocol_error_t` which specifies which
  error has caused the Message to not be deliverable to the Receiver or the
  Reply to not be deliverable to the Sender (though the `ERROR_REPLY` will still
  always be delivered to the Sender, the `payload` may be lost).
<!-- docs_anchor:sfcp_packet_description_section:end -->
