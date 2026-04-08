ID extension
============

A *Client* is a thread of execution within a Node. This is (for example) a CCA
Realm VM where the CCA RMM would control the link for the Realm PAS Logical
Node.

Different Clients have segregated resources within the RSE runtime (for example,
they cannot access each others keys in the crypto partition).

Client ID
---------

A Packet may optionally include a Client ID. This is indicated by setting
the `.uses_id_extension` bit in the `.header`.

``` {.c}
!include`snippetStart="/* docs_anchor:sfcp_id_extension_payload_decl:start */", snippetEnd="/* docs_anchor:sfcp_id_extension_payload_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_defs.h
```

If this bit is set, a ``uint16_t client_id`` field is added to the Packet
between the cryptography metadata and the payload.

<!-- docs_anchor:sfcp_client_id_section:start -->
If the `uses_id_extension` bit is not set, then the Packet MUST be treated as
if the Client ID is 0.

Client ID 0 MUST correspond to the Sender itself.

A Reply MUST use the same client ID as the original Message. This allows it to
be routed to the correct caller.

The Client ID space MAY be subdivided where multiple layers of hierarchy occur.
For example, The NS PAS Logical Node might be a hypervisor, which would then
split the Client ID space into 3 bytes per Linux OS, with each Linux OS able to
have 2^12 Linux process clients. The division of bits in this mapping MAY be
varied on a per-node basis.

Client IDs MUST NOT be reused for a different client as this might expose secret
data stored by that client in RSE.
<!-- docs_anchor:sfcp_client_id_section:end -->

Application ID
--------------

A Packet may optionally include a Application ID. This is indicated by
setting the `.uses_id_extension` bit in the `.header`.

``` {.c}
!include`snippetStart="/* docs_anchor:sfcp_id_extension_payload_decl:start */", snippetEnd="/* docs_anchor:sfcp_id_extension_payload_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_defs.h
```

If this bit is set, a ``uint16_t application_id`` field is added to the Packet
between the cryptography metadata and the payload.

<!-- docs_anchor:sfcp_application_id_section:start -->
If the `uses_id_extension` bit is not set, then the Packet MUST be treated as
if the Application ID is 0.

The Receiver MUST route the handling of the Message based on the Application ID.

The Receiver MUST have at least one Handler, which is used when the Application
ID is 0. If the Application ID value is larger than the amount of handlers, the
Receiver MUST return an ``SFCP_PROTOCOL_ERROR_INVALID_APPLICATION_ID``
Error Reply.

A Reply MUST use the same Application ID as the original Message.
<!-- docs_anchor:sfcp_application_id_section:end -->
