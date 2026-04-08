Cryptography
============

Cryptography requires a pre-shared symmetric key, which is agreed between the
Nodes in a Trusted Subnet as part of the Trusted Subnet handshake. In order to
use the cryptography extension the Sender and Receiver Nodes must be part of a
Trusted Subnet.

If no cryptography is used, there is no integrity metadata added to the Packet.
If a link might suffer from data corruption, it SHOULD implement an integrity
checking measure (such as CRC32) at the link level.

Whether cryptography is used is set in the `uses_cryptography` bitfield as part
of the ``header``.

``` {.c}
!include`snippetStart="/* docs_anchor:sfcp_cryptography_header_decl:start */", snippetEnd="/* docs_anchor:sfcp_cryptography_header_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_defs.h
```

The `uses_cryptography` field MUST be the same in the Reply as the Message. An
exception is made if the Receiver does not support the cryptography mode, in
which case it MUST return an Error Reply with the error
`SFCP_PROTOCOL_ERROR_CRYPTOGRAPHY_MODE_NOT_SUPPORTED`. Error replies cannot be
encrypted.

Encryption Scope
----------------

When the cryptography extension is used, and the `mode` is not
`SFCP_CRYPTOGRAPHY_MODE_NONE`, the ``payload`` field of the Packet MUST be
encrypted.

The plaintext is `payload`.

Authentication Scope
--------------------

When the cryptography extension is used, and the `mode` is not
`SFCP_CRYPTOGRAPHY_MODE_NONE`, any of the ``header``, `client_id`,
`application_id` and ``payload`` fields of the Packet which are used valid for
the packet type MUST be authenticated.

The AAD is `header | client_id | application_id`, where unused fields are
treated as a zero-length bytestring.

Cryptography Metadata
---------------------

When the cryptography extension is used, the Packet MUST contain the
`.cryptography_used.cryptography_metadata` field. This field is an
`sfcp_cryptography_metadata_t`.

```c
!include`snippetStart="/* docs_anchor:sfcp_cryptography_config_decl:start */", snippetEnd="/* docs_anchor:sfcp_cryptography_config_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_defs.h
```
* `mode` is the cryptography mode used by the message, as per [cryptography
  modes](#cryptography-modes)
* `trusted_subnet_id` is the ID of the Trusted Subnet whose key is used to
  encrypt the message
* `seq_num` MUST be set to the number directly following the `seq_num` of the
  last Packet sent by the Node to the member of the Trusted Subnet whose
  session key is being used to encrypt the Packet. Each Trusted Subnet which
  uses the cryptography extension must maintain a separate sequence number
  counter for each other node in the Trusted Subnet. The first Packet sent by
  the Node to a Node in the Trusted Subnet (excluding parts of the handshake
  which do not use the cryptography extension) MUST use `0` as the `seq_num`.

  When the `seq_num` of the sent Packet to the trusted subnet is ``UINT16_MAX -
  2 * UINT8_MAX`` or greater, and the `mode` is not
  `SFCP_CRYPTOGRAPHY_MODE_NONE` the Node MUST perform re-keying for that Trusted
  Subnet. After a Node in the Trusted Subnet performs re-keying, every node in
  the Trusted Subnet must use `0` as the `seq_num` of its next Packet sent to
  every member of the Trusted Subnet.

If the `mode` is `SFCP_CRYPTOGRAPHY_MODE_NONE` the cryptography metadata
includes no other data, it is 4 bytes in size.

If the `mode` is `SFCP_CRYPTOGRAPHY_MODE_AES256_CCM` or
`SFCP_CRYPTOGRAPHY_MODE_SM4_CCM` then a `sfcp_cryptography_ccm_metadata_t` must
be added to the message after the `sfcp_cryptography_config_t`, making the
metadata 20 bytes in size.

Sequence number checking
------------------------

When a Packet which uses the cryptography extension is received, the `seq_num`
must be checked to ensure that message has not been previously received, to
prevent replay attacks. The following procedure must be followed:

1. If `seq_num < recv_seq_num` then the Packet is rejected and an error reply
   is sent with `SFCP_PROTOCOL_ERROR_PACKET_SEQ_NUM_ALREADY_RECEIVED`. A security
   action (such as incrementing a fault tolerance counter) SHOULD be taken.
2. If `seq_num - recv_seq_num > BITFIELD_SIZE` then the Packet is rejected, and
   an error reply is sent with
   `SFCP_PROTOCOL_ERROR_PACKET_OUT_OF_ORDER_TEMPORARY_FAILURE` as the error code.
3. The index in the `inflight_bitfield` is determined by
   `(bitfield_start_index + seq_num - recv_seq_num) % BITFIELD_SIZE`
4. If the bit in the `inflight_bitfield` which corresponds to the index is set,
   then the Packet is rejected and an error reply is sent with
   `SFCP_PROTOCOL_ERROR_PACKET_SEQ_NUM_ALREADY_RECEIVED`. A security action
   (such as incrementing a fault tolerance counter) SHOULD be taken.
5. If the bit in the `inflight_bitfield` which corresponds to the index is not
   set, then set the bit.
6. While the bit in `inflight_bitfield` which corresponds to
   `bitfield_start_index` is set:
    a. Unset the bit
    b. Increment `bitfield_start_index`. If
       `bitfield_start_index == BITFIELD_SIZE` then set `bitfield_start_index`
       to `0`
    c. Increment `recv_seq_num`

The size of the bitfield can be varied by the implementation. If `BITFIELD_SIZE
== UINT8_MAX` then `SFCP_PROTOCOL_ERROR_PACKET_OUT_OF_ORDER_TEMPORARY_FAILURE`
can never be triggered, because it is not possible to have more than 256
in-flight messages due to the size of `message_id`. Decreasing the size of the
bitfield makes triggering this error more likely, but decreases the memory
requirements. As it is required to have one bitfield for each node in the
Trusted Subnet, for each Trusted Subnet, having 256-bit bitfields may lead to
large memory requirements.

Cryptography Modes
------------------

```c
!include`snippetStart="/* docs_anchor:sfcp_cryptography_mode_decl:start */", snippetEnd="/* docs_anchor:sfcp_cryptography_mode_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_trusted_subnet.h
```

### ``SFCP_CRYPTOGRAPHY_AES256_CCM``

This mode uses the CCM AEAD mode with AES256 as a cipher

The IV is ``header || cryptography_metadata.config``, of size 8 bytes.

The CCM tag is ``cryptography_metadata.tag`` It uses all 16 bytes, and MUST not
be truncated.

### ``SFCP_CRYPTOGRAPHY_SM4_CCM``

This mode uses the CCM AEAD mode with SM4 as a cipher.

The IV is ``header || cryptography_metadata.config``, of size 8 bytes.

The CCM tag is ``cryptography_metadata.tag`` It uses all 16 bytes, and MUST not
be truncated.
