Sender APIs
===========

Sending Messages
----------------

In either mode, the Sender first calls ``sfcp_init_msg`` to prepare
an `sfcp_msg_t`.

```c
!include`snippetStart="/* docs_anchor:sfcp_init_msg_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_init_msg_decl_docs:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

Once the Message has been prepared, the Sender then writes the payload data to
the `payload` pointer (with size not exceeding `payload_len`), then calls
`sfcp_send_msg`

```c
!include`snippetStart="/* docs_anchor:sfcp_send_msg_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_send_msg_decl_docs:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

Receiving replies in polling mode
---------------------------------

SFCP Replies are received in either polling (synchronous) or handler
(asynchronous) mode. If `needs_reply` was not set, then the Sender MUST NOT
attempt to receive a reply.

In polling mode, the Sender calls ``sfcp_receive_reply``

```c
!include`snippetStart="/* docs_anchor:sfcp_receive_reply_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_receive_reply_decl_docs:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

If `buf_len` is smaller than the size of the Reply, the implementation MUST
return `SFCP_ERROR_BUFFER_TOO_SMALL`.

If the sender implements a timeout-retry mechanism, it MUST increment the
sequence number between Messages, store the `metadata` from the previous messages,
and check for Messages corresponding to all of the handles, in case a previous
Message is merely delayed.

Receiving replies in handler mode
---------------------------------

In this mode, the Link triggers an interrupt in the Sender. The Sender then
handles this interrupt by:

1. Copying the Reply into an internal buffer.
   1. If the Reply is too large for the internal handler buffer a corresponding
      Error Reply with the status
      `SFCP_PROTOCOL_ERROR_REPLY_TOO_LARGE_TO_RECIEVE` MUST be stored
      instead.
   2. If the Reply cannot currently be handled because the internal buffer
      contains other Replies a corresponding Error Reply with the status
      `SFCP_PROTOCOL_ERROR_REPLY_DELIVERY_TEMPORARY_FAILURE` MUST be stored
      instead.
2. Looking up the handler (as a `sfcp_handler_t`) for the client by
   calling `sfcp_get_reply_handler` with the `client_id` of the Reply
   (or `0` if the ID extension is not used.
   1. If `sfcp_get_reply_handler` returns an error then the Reply should
      be removed from the internal buffer.
3. Calling the handler with a `sfcp_buffer_handle_t` which is later used to
   retrieve the correct Reply in the internal buffer. This function must enqueue
   the Reply into a queue so that the Reply can be handled once the
   interrupt handler has returned.
5. At some point, ``sfcp_pop_reply_from_buffer`` is called

```c
!include`snippetStart="/* docs_anchor:sfcp_pop_reply_from_buffer_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_pop_reply_from_buffer_decl_docs:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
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

Receiver APIs
=============

SFCP Messages are received in either polling (synchronous) or handler
(asynchronous) mode.

Receiving Messages in Polling mode
----------------------------------

In this mode, the Receiver calls ``sfcp_receive_msg``

```c
!include`snippetStart="/* docs_anchor:sfcp_receive_msg_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_receive_msg_decl_docs:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

Receiving Messages in Handler mode
----------------------------------

In this mode, the Link triggers an interrupt in the Receiver. The Receiver then
handles this interrupt by:

1. Copying the Message into an internal buffer.
   1. If the Message is too large for the internal handler buffer (and the
      `needs_reply` bit is set) then send an Error Reply with the status
      `SFCP_PROTOCOL_ERROR_MSG_TOO_LARGE_TO_RECIEVE`.
   2. If the Message cannot currently be handled because the internal buffer
      contains other Messages (and the `needs_reply` bit is set) then send an
      Error Reply with the status
      `SFCP_PROTOCOL_ERROR_MSG_DELIVERY_TEMPORARY_FAILURE`.
2. Looking up the handler (as a `sfcp_handler_t`) for the application by
   calling `sfcp_get_msg_handler` with the `application_id` of the Message
   (or `0` if the ID extension is not used.
   1. If `sfcp_get_msg_handler` returns an error (and the
      `needs_reply` bit is set) then send an Error Reply with the status
      `SFCP_PROTOCOL_ERROR_INVALID_APPLICATION_ID`.
3. Calling the handler with a
   `sfcp_buffer_handle_t` which is later used to retrieve the correct
   Message in the message buffer. This function can either:
   1. Directly handle the Message in the interrupt handler context by calling
      ``sfcp_pop_msg_from_buffer`` to get the Message payload and
      metadata and then acting on those.
   2. Enqueue the Message into a queue so that the message can be handled once
      the interrupt handler has returned. This is preferred, in order to minimize
      interrupt latency.
5. At some point, ``sfcp_pop_msg_from_buffer`` is called

```c
!include`snippetStart="/* docs_anchor:sfcp_pop_msg_from_buffer_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_pop_msg_from_buffer_decl_docs:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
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

Sending Replies
---------------

Regardless of how the Message was received, the Receiver first calls
`sfcp_init_reply` to prepare the Reply

```c
!include`snippetStart="/* docs_anchor:sfcp_init_reply_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_init_reply_decl_docs:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

Once the Reply has been prepared, the Sender then writes the payload data to
the `payload` pointer (with size not exceeding `payload_len`), then calls
`sfcp_send_reply`

```c
!include`snippetStart="/* docs_anchor:sfcp_send_reply_decl_docs:start */", snippetEnd="/* docs_anchor:sfcp_send_reply_decl_docs:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```
