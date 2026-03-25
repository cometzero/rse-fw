Sender APIs
===========

Sending Messages
----------------

In either mode, the Sender first calls ``sfcp_init_msg`` to prepare
an `sfcp_msg_t`.

```c
!include`startLine=207, endLine=211` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

* `buf` is the buffer into which to prepare the Message
* `buf_size` is the size of the `buf` buffer.
* `receiver` is the Node ID of the Receiver
* `application_id` is the ID of the application in the Receiver Node to which the
  Message should be delivered. If the message should be delivered to the
  Receiver node itself, then the `application_id` MUST be `0`
* `client_id` is the ID of the Client of the Sender which the Message is on
  behalf of. If the Message is from the Sender Node itself, the `client_id` MUST
  be `0`.
* `needs_reply` sets whether the Message will require a reply or not. This SHOULD
  be `true` unless it is acceptable that the Message might not be received, as
  the Receiver has no way to indicate (for example) that the Message has been
  rejected due to a failed CRC at the link layer.
* `manually_specify_trusted_subnet` sets if the trusted subnet will be specified
  manually (instead of being automatically selected). If the Receiver is part of
  multiple Trusted Subnets, this MUST be set.
* `trusted_subnet_id` sets the trusted subnet which will be used to encrypt the
  message. If `manually_specify_trusted_subnet` is `false`, this parameter is
  ignored.
* `payload` is a pointer to a `uint8_t *` which will be set to a pointer which
  is within `buf` to which the Message payload can be written.
* `payload_len` is a pointer to a `size_t` to which the size of the payload
  buffer will be written.
* `msg` is a pointer to a `sfcp_msg_t *` which will be set to a pointer which
  is within `buf`, which can then be passed to `sfcp_send_msg`.
* `msg_size` is a pointer to a `size_t` to which the size of the `msg` will be
  written, which can then be passed to `sfcp_send_msg`.
* `metadata` is a pointer to a `sfcp_reply_metadata_t` structure. This will
  be set by the implementation of `sfcp_send_msg` to include all
  information required to uniquely identify the Message, so that the caller can
  compare it with the `sfcp_reply_metadata_t` received from
  `sfcp_receive_reply` to ensure the reply matches the correct Message.

Once the Message has been prepared, the Sender then writes the payload data to
the `payload` pointer (with size not exceeding `payload_len`), then calls
`sfcp_send_msg`

```c
!include`startLine=229, endLine=229` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

* `msg` is a `sfcp_msg_t *` which was returned by `sfcp_init_msg` and
  has not been altered.
* `msg_size` is a `size_t` which was returned by `sfcp_init_msg` and has
  not been altered.
* `payload_len` is the amount of the payload buffer which has been used.

Receiving replies in polling mode
---------------------------------

SFCP Replies are received in either polling (synchronous) or handler
(asynchronous) mode. If `needs_reply` was not set, then the Sender MUST NOT
attempt to receive a reply.

In polling mode, the Sender calls ``sfcp_receive_reply``

```c
!include`startLine=335, endLine=337` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

* `buf` is the buffer to which the Reply will be copied.
* `buf_size` is size of the `buf` buffer.
* `payload` is a pointer to a `uint8_t *` which will be set to a pointer which
  is within `buf`, which the reply payload can be read from.
* `payload_size` is a pointer to a `size_t` to which the size of the `payload`
  will be written.
* `metadata` is a pointer to a `sfcp_reply_metadata_t` structure. This will
  be set by the implementation of `sfcp_receive_reply` to include all
  information required to uniquely identify the Message, so that the caller can
  compare it with the `sfcp_reply_metadata_t` received from
  `sfcp_send_msg` to ensure the reply matches the correct Message.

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
!include`startLine=457, endLine=459` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

* `buffer_handle` is a `sfcp_buffer_handle_t` which MUST have been received
  from a call to a handler function.
* `payload` is the buffer to which the Reply payload will be copied. This can be
  NULL if and only if `msg_len` is `0`.
* `payload_len` is the size of the `payload` buffer.
* `payload_size` is a pointer to a `size_t` which the implementation of
  `sfcp_pop_msg_from_buffer` will set to the size of the received Reply
  payload.
* `metadata` is a pointer to a `sfcp_reply_metadata_t` structure. This will
  be set by the implementation of `sfcp_receive_reply` to include all
  information required to uniquely identify the Message, so that the caller can
  compare it with the `sfcp_reply_metadata_t` received from
  `sfcp_send_msg` to ensure the Reply matches the correct Message.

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
!include`startLine=303, endLine=306` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

* `Sender` specifies the Node ID of the Sender to receive a Message from. If
  `any_sender` is `true` then this MUST be `0`
* `application_id` is the ID of the application which is calling
  `sfcp_receive_msg`. If the function is being called by the Receiver
  node itself, then the `application_id` MUST be `0`
* `msg_type` MUST be a valid `sfcp_msg_type_t` (must not have the value
  ``SFCP_MSG_TYPE_RESERVED_MIN`` or the value
  ``SFCP_MSG_TYPE_RESERVED_MAX``). This value specifies the type of Message
  to receive. If a caller might receive multiple types of Messages, they must
  call this function for each different type of Message in a loop.
* `client_id` is a pointer to a `uint16_t` which will be set by the
  implementation to the ID of the client of the Sender which this Message is on
  behalf of.
* `payload` is the buffer to which the Message payload will be copied. This can be
  NULL if and only if `msg_len` is `0`.
* `payload_len` is the size of the `payload` buffer.
* `payload_size` is a pointer to a `size_t` which the implementation of
  `sfcp_receive_msg` will set to the size of the received message
  payload.
* `metadata` is a pointer to a `sfcp_msg_metadata_t` structure. This will
  be set by the implementation of `sfcp_receive_reply` to include all
  information required to uniquely identify the Message, so that the caller can
  pass it into `sfcp_send_reply` in order to associate the reply with the
  correct Message.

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
!include`startLine=395, endLine=399` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

* `buffer_handle` is a `sfcp_buffer_handle_t` which MUST have been received
  from a call to a handler.
* `sender` is a pointer to an `node_id_t` which will be set to the Sender Node
  ID.
* `client_id` is a pointer to a `uint16_t` which will be set to the ID of the
  Client of the Sender which the Message is on behalf of.
* `needs_reply` is a pointer to a `bool` which will be set to `true` if the
  Message requires a reply.
* `payload` is the buffer to which the Message payload will be copied. This can be
  NULL if and only if `msg_len` is `0`.
* `payload_len` is the size of the `payload` buffer.
* `payload_size` is a pointer to a `size_t` which the implementation of
  `sfcp_pop_msg_from_buffer` will set to the size of the received Message
  payload.
* `handle` is a pointer to a `sfcp_msg_handle_t` structure. This will be
  set by the implementation of `sfcp_pop_msg_from_buffer` to include all
  information required to uniquely identify the Message, so that the caller can
  pass it into `sfcp_send_reply` in order to associate the reply with the
  correct Message.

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
!include`startLine=248, endLine=251` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

* `buf` is the buffer into which to prepare the Reply
* `buf_size` is the size of the `buf` buffer.
* `metadata` is a `sfcp_msg_metadata_t`, which MUST have been set by
  `sfcp_receive_msg` or received as part of the call to the handler. It
  is used to identify which Message the caller is replying to.
* `payload` is a pointer to a `uint8_t *` which will be set to a pointer which
  is within `buf` to which the Reply payload can be written.
* `payload_len` is a pointer to a `size_t` to which the size of the payload
  buffer will be written.
* `reply` is a pointer to a `sfcp_reply_t *` which will be set to a pointer
  which is within `buf`, which can then be passed to `sfcp_send_reply`.
* `reply_size` is a pointer to a `size_t` to which the size of the `reply` will
  be written, which can then be passed to `sfcp_send_reply`.

Once the Reply has been prepared, the Sender then writes the payload data to
the `payload` pointer (with size not exceeding `payload_len`), then calls
`sfcp_send_reply`

```c
!include`startLine=265, endLine=266` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp.h
```

* `reply` is a `sfcp_reply_t *` which was returned by
  `sfcp_init_reply` and has not been altered.
* `reply_size` is a `size_t` which was returned by `sfcp_init_reply` and has
  not been altered.
* `payload_len` is the amount of the payload buffer which has been used.
