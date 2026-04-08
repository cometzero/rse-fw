Trusted Subnets
===============

A Trusted Subnet is a set of Nodes which have established trust in each other,
and subsequently communicate securely.

A Node MAY be part of multiple Trusted Subnets.

Secret data MUST NOT be transferred between Nodes unless they are in a Trusted
Subnet.

Unless a Message is from a Node in the same Trusted Subnet, the Receiver MUST
treat the Message as if it has been sent by an attacker.

Unless a Reply is from a Node in the same Trusted Subnet, the Sender MUST
treat the Reply as if it has been sent by an attacker.

A Trusted Subnet MUST NOT include any Nodes where another Node could access the
hardware used to send a Packet via any of its links, or otherwise send a
Packet via any of its links by accessing resources associated with the Node.

All communication between Nodes in a Trusted Subnet must either:

* Be encrypted and authenticated
* Pass over only trusted links which:
    * Cannot be probed
    * Cannot have data transmission tampered with
    * Cannot have control registers accessed by a Node not in the Trusted Subnet
    * Only involve forwarding by Nodes in the Trusted Subnet
    * Be immutably connected between two known Nodes when the chip is created

A trusted link might be:

* A point-to-point MHU link between two endpoints on the same chip

An untrusted link can be either initially-untrusted or always-untrusted. Once
mutual authentication has been performed between all of the Nodes in a Trusted
Subnet connected by initially-untrusted link, it can henceforth be permanently
treated as a trusted link.

An initially-untrusted link:

* Cannot be probed
* Cannot have data transmission tampered with
* Cannot have control registers accessed by a Node not in the Trusted Subnet
* Only involves forwarding by Nodes in the Trusted Subnet

An initially-untrusted link might be:

* A point-to-point MHU link between two chiplets

An always-untrusted link might be:

* An I3C link between an on-chip Node and an off-chip BMC
* An I3C link between different chips
* An MHU which passes over an unencrypted chip-to-chip interconnect

All communications between Nodes in a Trusted Subnet MUST use the cryptography
extension (by setting the `.uses_cryptography` bit to `1`) in order to
communicate which Trusted Subnet the Packet is associated with. Trusted Subnets
without always-trusted links MUST NOT use `SFCP_CRYPTOGRAPHY_MODE_NONE`, except
as part of a handshake stage where it is explicitly allowed.

Trusted Subnet configuration
----------------------------

```c
!include`snippetStart="/* docs_anchor:sfcp_trusted_subnet_config_decl:start */", snippetEnd="/* docs_anchor:sfcp_trusted_subnet_config_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_trusted_subnet.h
```

* `id` is the ID of the Trusted Subnet. This ID may be chosen arbitrarily, but
       MUST be the same on every Node in the Trusted Subnet and MUST NOT be the
       same as the ID of any Trusted Subnet which any of the Nodes in the
       current Trusted Subnet are a member of.
* `type` depends on the type of the least trusted link over which a message from
  any Node in the Trusted Subnet to any other Node in the Trusted Subnet might
  pass. It MUST be a member of `sfcp_trusted_subnet_type_t`
    * Trusted Subnets where the least trusted link is trusted MUST have type
      `SFCP_TRUSTED_SUBNET_TRUSTED_LINKS`
    * Trusted Subnets where the least trusted link is initially-untrusted MUST
      have type `SFCP_TRUSTED_SUBNET_INITIALLY_UNTRUSTED_LINKS`
    * Trusted Subnets where the least trusted link is untrusted MUST have type
      `SFCP_TRUSTED_SUBNET_UNTRUSTED_LINKS`
* `key_id` is the ID of the shared session key in the crypto backend which is
  being used. If the handshake has not been performed, this field MUST either be
  set to an invalid value or crypto operations with this value MUST fail with an
  invalid key error code.
* `mode` must be a member of `sfcp_cryptography_mode_t` which corresponds
  to the cipher being used by this Trusted Subnet.
* `node_amount` is the amount of Nodes in the Trusted Subnet.

For each other Node in the TS (`node_amount - 1` of them), a node configuration
struct is stored:

* `send_seq_num` is the sequence number the Node will use to send the next
  Packet to the other Node.
* `recv_seq_num` is the sequence number of the most recent Packet which was
  received from the other Node, which is not being tracked in the
  `inflight_bitfield`.
* `bitfield_start_index` is the index of the field in the bitfield which is
  currently being treated as the zero-index. This wraps around when it reaches
  the end of the bitfield. It is used to avoid requiring compaction operations
  in the bitfield when sequence numbers are retired into `recv_seq_num`.
* `inflight_bitfield` is the bitfield used to track messages which have been
  received out-of-order. Messages which are received in-order are immediately
  retired in to `recv_seq_num`. If `BITFIELD_SIZE` is smaller than `UINT8_MAX`
  then it is possible (but not likely) for out-of-order messages to be
  temporarily rejected due to lack of bitfield space.

This metadata is used to perform the [sequence number checking
sequence](#sequence-number-checking)

Handshake
---------

To establish a Trusted Subnet of type
`SFCP_TRUSTED_SUBNET_INITIALLY_UNTRUSTED_LINKS` or
`SFCP_TRUSTED_SUBNET_UNTRUSTED_LINKS`, a handshake must be performed between the
nodes of the subnet. Each Node must already know the Node IDs of the other nodes
it is attempting to establish the subnet with.

When `sfcp_send_msg` is called with `manually_specify_trusted_subnet` set or if
a Trusted Subnet is automatically detected for the Receiver:

* If the `type` is `SFCP_TRUSTED_SUBNET_UNTRUSTED_LINKS` and `key_id` is
  invalid or the encryption operation fails due to an invalid key, then
  [session key generation](#generating-a-cryptography-session-key) must be
  performed transparently
* If the `type` is `SFCP_TRUSTED_SUBNET_INITIALLY_UNTRUSTED_LINKS`, then
  [mutual authentication](#performing-mutual-authentication) must be performed
  transparently

### Clients and Servers

The Node of the Trusted Subnet which has the lowest Node ID is designated as the
Server. All other Nodes are designated as Clients.

### Handshake stages

A Trusted subnet handshake is made of some or all of the following stages,
depending on the type of handshake and which Node is requesting the handshake.

#### Handshake request

If the handshake is not initiated by the Server, then the initiating Node must
first request for the server to initiate the handshake.

It is permissible for packets during this stage to use
`SFCP_CRYPTOGRAPHY_MODE_NONE`.

1. The Node sends a Message with a payload of type `sfcp_handshake_request_msg_payload`
2. The Server sends an empty reply

```c
!include`snippetStart="/* docs_anchor:sfcp_handshake_request_payload_decl:start */", snippetEnd="/* docs_anchor:sfcp_handshake_request_payload_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_encryption_handshake.c
```

#### Get IV request

If the handshake is not being performed over a secure link the server contacts
all client nodes to request an IV in order to avoid replay attacks.

It is permissible for packets during this stage to use
`SFCP_CRYPTOGRAPHY_MODE_NONE`.

1. The Server sends a Message with a payload of type
   `sfcp_handshake_get_iv_msg_payload` to each Client
2. Each Client sends a Reply with a payload of type
   `sfcp_handshake_get_iv_reply_payload` where `iv` is set to a
   cryptographically secure random value.

```c
!include`snippetStart="/* docs_anchor:sfcp_handshake_get_iv_payload_decl:start */", snippetEnd="/* docs_anchor:sfcp_handshake_send_ivs_payload_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_encryption_handshake.c
```

#### Send IVs

It is permissible for packets during this stage to use
`SFCP_CRYPTOGRAPHY_MODE_NONE`.

1. The Server generates a cryptographically secure IV for itself, and then sends
   a message with a payload of type `sfcp_handshake_send_ivs_msg_payload`. The
   `iv_amount` is set to the amount of `iv`s which are included in the message:
   a. If the Get IV request stage was skipped, the server sends just its own
      IV. `iv_amount` is `1`.
   b. If the server is using Merkle trees to optimize IV transfer size, it
      generates a Merkle tree where each leaf node is an IV, in order of Node ID
      (lowest first). The Server then calculates the Merkle path which would
      allow the Client to recreate the tree and sends it. `iv_amount` is
      `log2(trusted_subnet_node_amount)`
   c. If the server is not using Merkle trees, it sends one IV for each node of
      the Trusted Subnet. The IVs are in order of the Node ID, lowest first.
      `iv_amount` is `trusted_subnet_node_amount`
2. Each Client sends an empty reply
3. Both the Server and the Clients calculate the KDF context depending on the
   amount of IVs sent (rules apply in the following order of precedence):
   a. `iv_amount == 1`: The single IV is the KDF context
   b. `iv_amount == trusted_subnet_node_amount`: The KDF context is the hash of
      all of the `ivs` buffer
   c. `iv_amount == log2(trusted_subnet_node_amount)`: The KDF context is the
      reconstructed top node of the Merkle tree
   d. In all other cases, an error reply is returned.

```c
!include`snippetStart="/* docs_anchor:sfcp_handshake_send_ivs_payload_decl:start */", snippetEnd="/* docs_anchor:sfcp_handshake_send_ivs_payload_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_encryption_handshake.c
```

#### Generate key

All Nodes derive a session key from a pre-shared secret key using the
context calculated in the previous step, with the label
`"SFCP_SESSION_KEY_DERIVATION"`.

All subsequent Packets sent between Nodes in the Trusted Subnet MUST NOT use
`SFCP_CRYPTOGRAPHY_MODE_NONE` mode, using another mode with the derived session
key to encrypt and authenticate Packets.

#### Authenticate nodes

If the type of the Trusted Subnet is
`SFCP_TRUSTED_SUBNET_INITIALLY_UNTRUSTED_LINKS`, then each Client must mutually
authenticate with the server.

1. Each Client sends a message to the Server with a payload of type
   `sfcp_handshake_auth_msg_payload`, using the key derived in the previous step
   for cryptography. The Server verifies that the authentication tag validates
   successfully, if it does not then it erases the key and aborts the
   Handshake.A security action (such as incrementing a fault tolerance counter)
   SHOULD be taken.
2. The Server replies with an empty message, using the key derived in the
   previous step for cryptography. Each Client verifies that the authentication
   tag validates successfully, if it does not then it erases the key and aborts
   the Handshake.A security action (such as incrementing a fault tolerance
   counter) SHOULD be taken.
3. Every node deletes the derived key.

```c
!include`snippetStart="/* docs_anchor:sfcp_handshake_auth_payload_decl:start */", snippetEnd="/* docs_anchor:sfcp_handshake_auth_payload_decl:end */"` platform/ext/target/arm/rse/common/sfcp/sfcp_core/sfcp_encryption_handshake.c
```

After the procedure is complete all future Packets can be sent without using the
encryption metadata as the link can now be treated as trusted (by updating the
`type` field of the trusted subnet config to
`SFCP_TRUSTED_SUBNET_TRUSTED_LINKS`. After this, it is once again permissible to
use `SFCP_CRYPTOGRAPHY_MODE_NONE`.

The result of this authentication may be cached in trusted non-volatile storage
(for example, RSE OTP) so that mutual authentication does not need to be
performed on subsequent boots of the system.

### Generating a cryptography session key

If any communication between any Node of the Trusted Subnet and any other Node of
the Trusted Subnet would pass over an always-untrusted link or be forwarded by
any Node which is not part of the Trusted Subnet, then
`SFCP_CRYPTOGRAPHY_MODE_NONE` MUST NOT be used, and a session key must be
generated.

Because the session key is generated from a pre-shared secret, any Packet
received which is correctly encrypted with the session key can be treated as
being authenticated, so no explicit mutual authentication step is required.

To generated a shared session key, the following process must be performed:

The following handshake stages are performed:

1. Handshake request (If the Node initiating the handshake is not the Server)
    * `type` is `SFCP_HANDSHAKE_PAYLOAD_CLIENT_SESSION_KEY_REQUEST_MSG`
2. Get IV request
    * `type` is `SFCP_HANDSHAKE_PAYLOAD_SERVER_SESSION_KEY_GET_IV_MSG`
3. Send IVs
    * `type` is `SFCP_HANDSHAKE_PAYLOAD_SERVER_SESSION_KEY_SEND_IVS_MSG`
4. Generate key

All subsequent Packets sent between Nodes in the Trusted Subnet MUST NOT use
`SFCP_CRYPTOGRAPHY_MODE_NONE` mode, using another mode with the derived session
key to encrypt and authenticate Packets.

#### Re-Keying

A Trusted Subnet may perform re-keying at any point, and MUST perform re-keying
if any of the `send_seq_num` values in its context is ``UINT16_MAX - 2 *
UINT8_MAX``. To perform re-keying:

The following handshake stages are performed:

1. Handshake request (If the Node initiating the handshake is not the Server)
    * `type` is `SFCP_HANDSHAKE_PAYLOAD_CLIENT_RE_KEY_REQUEST_MSG`
2. Send IVs
    * `type` is `SFCP_HANDSHAKE_PAYLOAD_SERVER_RE_KEY_SEND_IVS_MSG`
3. Generate key

All subsequent Packets sent between Nodes in the Trusted Subnet MUST use the new
session key to encrypt and authenticate Packets, reset all of their
`send_seq_num`, `recv_seq_num` and `bitfield_start_index` values to 0, and unset
all bits in their `inflight_bitfield`s.

### Performing mutual authentication

If a connection between any Node of the Trusted Subnet and any other Node of
the Trusted Subnet would pass over a initially-untrusted link, then mutual
authentication must be established. The following process must be performed:

The following handshake stages are performed:

1. Handshake request (If the Node initiating the handshake is not the Server)
    * `type` is `SFCP_HANDSHAKE_PAYLOAD_CLIENT_SESSION_KEY_REQUEST_MSG`
2. Get IV request
    * `type` is `SFCP_HANDSHAKE_PAYLOAD_SERVER_SESSION_KEY_GET_IV_MSG`
3. Send IVs
    * `type` is `SFCP_HANDSHAKE_PAYLOAD_SERVER_SESSION_KEY_SEND_IVS_MSG`
4. Generate key
5. Authenticate nodes
    * `type` is `SFCP_HANDSHAKE_PAYLOAD_CLIENT_AUTH_MSG`

After the procedure is complete all future Packets can be sent without using the
encryption metadata as the link can now be treated as trusted (by updating the
`type` field of the trusted subnet config to
`SFCP_TRUSTED_SUBNET_TRUSTED_LINKS`.

The result of this authentication may be cached in trusted non-volatile storage
(for example, RSE OTP) so that mutual authentication does not need to be
performed on subsequent boots of the system.
