# Provisioning

BL1 main performs ROM provisioning before normal image boot when the common
provisioning policy says provisioning is required.

## Provisioning decision

BL1 main reads lifecycle state through LCM and then evaluates the common
provisioning policy.

![Provisioning flow](../diagrams/provisioning_flow.png){ height=90% }

Provisioning is required from BL1 main when:

* lifecycle state is CM,
* flash is not ready,
* lifecycle state is DM and `RSE_BOOT_IN_DM_LCS` is not enabled.

When DCSU provisioning communication is enabled, a runtime-staged provisioning
message can also require provisioning in DM or SE when the corresponding build
options allow it.

## Message source

The provisioning path starts with a default provisioning message address at
`PROVISIONING_MESSAGE_START` and maximum size
`RSE_PROVISIONING_MESSAGE_MAX_SIZE`.

The message source can instead be:

* an existing BL1-main-staged message,
* a runtime-staged message described in persistent data,
* a message received through DCSU provisioning communication.

Runtime-staged messages must point into SRAM. The common code checks that the
message buffer lies inside the VM0/VM1 SRAM range before accepting it.

For DCSU communication, BL1 main initializes provisioning communication,
signals ready, waits until the ready response has been observed, then accepts RX
commands until a complete provisioning message has been received. If the host
sends RX commands before the ready response has been observed, the message is
rejected.

## Message dispatch

Provisioning message handling validates the message size and dispatches by
message type:

| Message type | Handler field |
| --- | --- |
| Blob | `blob_handler` |
| Plain data | `plain_data_handler` |
| Authenticated plain data | `authenticated_plain_data_handler` |
| Certificate | `cert_handler` |

Missing handlers and unknown message types are fatal provisioning errors.

The BL1 main default configuration installs blob handling and, when ROTPK
revocation is enabled, authenticated plain-data handling.

## Authenticated provisioning messages

The detailed outer-message layout, authenticated header fields, policy bits,
unpacking behavior, and execution model are described in
[Provisioning message layout and execution](12_provisioning_message_layout_and_execution.md).

The authentication header encodes policy that the ROM checks before running the
message:

* lifecycle states in which the message is valid,
* required TP mode,
* whether secure provisioning mode is required,
* whether the message is chainloaded,
* whether the message is personalized,
* whether code/data and secret values require AES decryption.

The handler has separate paths for copying authenticated code/data, decrypting
code/data, copying authenticated secret values, and decrypting secret values.
When CCM authentication is used, copied plaintext is fed as authenticated data.

After provisioning code is placed into SRAM, the handler explicitly cleans the
D-cache for the copied code and data so instruction fetch observes the new
contents.

## Completion and reset

If message handling succeeds, BL1 main issues a system reset. The ROM does not
continue directly from successful provisioning to normal image boot in the same
boot.

If message handling fails, BL1 main:

* clears the provisioning message buffer,
* resets the provisioning staging status,
* reports the error status when DCSU provisioning communication is enabled,
* returns the provisioning error to the BL1 main error path.

## Recovery-mode provisioning

If normal image boot and retry fail, BL1 main enters recovery mode. The common
implementation requests provisioning recovery mode and runs the provisioning
path.

The provisioning code still checks whether provisioning is allowed or required
for the current state before accepting a message.
