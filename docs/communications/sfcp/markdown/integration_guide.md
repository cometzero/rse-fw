Integration
===========

Integrating the SFCP library
---------------------------------

### Routing

#### ``sfcp_get_route``

The integrator MUST implement ``sfcp_get_route``

``` {.C}
!include`snippetStart="/* docs_anchor:sfcp_hal_get_route_decl:start */", snippetEnd="/* docs_anchor:sfcp_hal_get_route_decl:end */"` ../../../../platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_link_hal.h
```

This function MUST return either a valid Link ID which corresponds to either a
direct link to the target Node, or a valid link ID which links to a Node which
has the ability to forward the message to the target Node, or ``0`` if:

1. There is no possible route to the Node
2. The Node ID is otherwise invalid.

Calling this function with the Node ID of the current node is UNDEFINED, and
MUST NOT be performed. Implementations SHOULD flag this as a programmer error,
e.g. by using ``assert``.

### Link layer

TODO

Implementing the SFCP API
------------------------------

An SFCP integrator must implement the following functions, complying with the
[requirements](#rfc2119) strictly. Not complying with the requirements MAY invalidate any
security claims that are made in the SFCP threat model^[Fixme add a thread model].

### `sfcp_init_msg`

```c
!include`snippetStart="/* docs_anchor:sfcp_init_msg_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_init_msg_decl_docs:end */"` ../../../../platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

### `sfcp_send_msg`

```c
!include`snippetStart="/* docs_anchor:sfcp_send_msg_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_send_msg_decl_docs:end */"` ../../../../platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

### `sfcp_receive_reply`

```c
!include`snippetStart="/* docs_anchor:sfcp_receive_reply_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_receive_reply_decl_docs:end */"` ../../../../platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

If `buf_len` is smaller that the size of the Reply, the implementation MUST
return `SFCP_ERROR_BUFFER_TOO_SMALL`.

If the sender implements a timeout-retry mechanism, it MUST increment the
sequence number between Messages, store the `metadata` from the previous messages,
and check for Messages corresponding to all of the handles, in case a previous
Message is merely delayed.

### `sfcp_pop_reply_from_buffer`

```c
!include`snippetStart="/* docs_anchor:sfcp_pop_reply_from_buffer_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_pop_reply_from_buffer_decl_docs:end */"` ../../../../platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

The implementation of `sfcp_pop_reply_from_buffer` MUST perform any
required decryption, authentication and access control checks and return an
error if any of them fail.

The implementation of `sfcp_pop_reply_from_buffer` MUST remove the Reply
from the Reply buffer if it will return success. If it will not return success,
it MUST NOT remove the Reply.

The amount of buffering done is implementation-defined. The simplest option is a
single buffer which allows only a single outstanding Reply at a time (and
therefore wouldn't store any data in the `buffer_handle`, where a more complex
implementation might allow buffering multiple Reply or even having multiple
buffers for different applications to prevent resource starvation.

### `sfcp_receive_msg`

```c
!include`snippetStart="/* docs_anchor:sfcp_receive_msg_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_receive_msg_decl_docs:end */"` ../../../../platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

### `sfcp_pop_msg_from_buffer`

```c
!include`snippetStart="/* docs_anchor:sfcp_pop_msg_from_buffer_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_pop_msg_from_buffer_decl_docs:end */"` ../../../../platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

The handler MUST be able to send an Error Reply in the case that the internal
handler buffer is too small, using some other memory. Note that in the case that
it is a Reply which triggered this forwarding error, the Error Reply will still
be sent to the Sender, not the Receiver.

The implementation of `sfcp_pop_msg_from_buffer` MUST perform any required
decryption, authentication and access control checks and return an error if any
of them fail.

The implementation of `sfcp_pop_msg_from_buffer` MUST remove the Message
from the Message buffer if it will return success. If it will not return
success, it MUST NOT remove the Message.

The amount of buffering done is implementation-defined. The simplest option is a
single buffer which allows only a single outstanding Message at a time (and
therefore wouldn't store any data in the `buffer_handle`, where a more complex
implementation might allow buffering multiple Messages or even having multiple
buffers for different applications to prevent resource starvation.

### `sfcp_init_reply`

```c
!include`snippetStart="/* docs_anchor:sfcp_init_reply_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_init_reply_decl_docs:end */"` ../../../../platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

### `sfcp_init_reply`

```c
!include`snippetStart="/* docs_anchor:sfcp_init_reply_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_init_reply_decl_docs:end */"` ../../../../platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

### `sfcp_send_reply`

```c
!include`snippetStart="/* docs_anchor:sfcp_send_reply_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_send_reply_decl_docs:end */"` ../../../../platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

Implementing the SFCP Protocol
-----------------------------------

### Datastructures

```c
!include`snippetStart="/* docs_anchor:sfcp_protocol_structs_decl:start */", snippetEnd="/* docs_anchor:sfcp_protocol_structs_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_defs.h
```

!include`snippetStart="<!-- docs_anchor:sfcp_header_description_section:start -->", snippetEnd="<!-- docs_anchor:sfcp_header_description_section:end -->"` datastructures.md

!include`snippetStart="<!-- docs_anchor:sfcp_packet_description_section:start -->", snippetEnd="<!-- docs_anchor:sfcp_packet_description_section:end -->"` datastructures.md

### Requirements

!include`snippetStart="<!-- docs_anchor:protocol_requirements_core_section:start -->", snippetEnd="<!-- docs_anchor:protocol_requirements_core_section:end -->", incrementSection=2` protocol_requirements.md

### Client IDs

!include`snippetStart="<!-- docs_anchor:sfcp_client_id_section:start -->", snippetEnd="<!-- docs_anchor:sfcp_client_id_section:end -->"` id_extension.md

### Application IDs

!include`snippetStart="<!-- docs_anchor:sfcp_application_id_section:start -->", snippetEnd="<!-- docs_anchor:sfcp_application_id_section:end -->"` id_extension.md
