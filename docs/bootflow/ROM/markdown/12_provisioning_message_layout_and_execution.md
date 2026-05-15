# Provisioning message layout and execution

This page documents the ROM-side provisioning message format and execution
model implemented by the common RSE provisioning code.

## Outer message

BL1 main consumes a `struct rse_provisioning_message_t`. The outer message
starts with:

| Field | Meaning |
| --- | --- |
| `header.type` | Message type selector. |
| `header.data_length` | Number of bytes following the outer header. |

Message handling first checks that the provided buffer is large enough to
contain the outer header and that `data_length` fits inside the provided
buffer. It then dispatches on `header.type`.

| Type value | Payload structure | Default BL1 main handling |
| --- | --- | --- |
| `RSE_PROVISIONING_MESSAGE_TYPE_BLOB` | `rse_provisioning_message_blob_t` | Handled by the default blob path. |
| `RSE_PROVISIONING_MESSAGE_TYPE_PLAIN_DATA` | `rse_provisioning_message_plain_t` | Handler exists, but the default BL1 main config does not install a plain-data handler directly. |
| `RSE_PROVISIONING_MESSAGE_TYPE_AUTHENTICATED_PLAIN_DATA` | `rse_provisioning_message_authenticated_plain_t` | Handled by the default authenticated plain-data path when ROTPK revocation is enabled. |
| `RSE_PROVISIONING_MESSAGE_TYPE_CERTIFICATE` | `rse_provisioning_message_cert_t` | Handler slot exists; default BL1 main does not install a certificate handler. |

Missing handlers and unknown message types return fatal provisioning errors.

## Authenticated header

Blob and authenticated plain-data messages contain a
`struct rse_provisioning_authentication_header_t` before their payload. The
header contains:

| Field | Purpose |
| --- | --- |
| `signature_size` and `signature` | Authentication tag or signature bytes. ECDSA signatures use raw `(r, s)` format. ML-DSA builds use larger signature storage. |
| `metadata` | Authentication, decryption, ROTPK-source, signature, and personalization policy bits. |
| `purpose` | Message type, required TP mode, secure provisioning requirement, chainloading bit, and valid lifecycle-state mask. |
| `version` | Provisioning message version field. |
| `iv` | 8-byte IV field. AES-CCM uses these 8 bytes directly; AES-CTR paths copy them into the first 8 bytes of a 16-byte IV buffer. |
| `soc_uid` | SoC UID used when the message is personalized. |
| `batch_id` | CM master-key derivation context. |
| `dm_number` | DM master-key derivation context. |
| `code_size`, `data_size`, `secret_values_size` | Byte counts for the packed payload regions. |
| `public_key` | Non-ROM public key material when the message metadata selects it. |

For blobs, the payload immediately after the authenticated header is:

```text
code || data || secret_values
```

The authenticated-message unpack path checks that the supplied message size is
exactly the authenticated header size plus `code_size`, `data_size`, and
`secret_values_size`. The size check is performed stepwise to avoid underflow.

## Authenticated message layout

The following data-structure diagram focuses on the authenticated header, the
byte range covered by authentication or signature verification, and the two
payload variants. Outer-message dispatch is described above; size and staging
checks are described in the surrounding text.

![Provisioning message layout](../diagrams/provisioning_message_layout.png){ height=90% }

## Purpose policy bits

The `purpose` field controls whether BL1 main may accept the authenticated
message:

| Bits | Source enum | ROM use |
| --- | --- | --- |
| `[7:0]` | `rse_provisioning_auth_msg_type_t` | Identifies single-LCS provisioning, combined-LCS provisioning, next-message public-key provisioning, endorsement certificate provisioning, debug enabling, virtual TCI, or test messages. |
| `[10:9]` | required TP mode | Decoded to VIRGIN, PCI, or TCI. |
| `[11]` | required SP mode | Controls whether secure provisioning mode must be enabled. |
| `[27]` | sequencing | Distinguishes chained from non-chained messages. |
| `[31:28]` | lifecycle mask | Allows CM, DM, SE, and/or RMA. |

Blob handling reads the current TP mode and lifecycle state, decodes the
required TP mode, and checks the lifecycle mask. If the device is in VIRGIN TP
mode and the message requires PCI or TCI, the ROM attempts to set that TP mode
and may reset, depending on build configuration. If the resulting TP mode still
does not match the message requirement, the message is rejected.

The ROM then checks secure provisioning mode. If the message requires SP mode
and it is not enabled, BL1 main starts secure provisioning. If SP mode is
enabled but the message does not require it, BL1 main resets to leave secure
provisioning state before accepting such a message.

## Metadata policy bits

The `metadata` field controls authentication and payload processing:

| Bits | Source enum | ROM use |
| --- | --- | --- |
| `[1:0]` | code/data decryption config | Selects no code/data decryption or AES decryption. |
| `[3:2]` | secret-values decryption config | Selects AES decryption or decryption by the provisioning message code. |
| `[16:8]` | CM ROTPK number | Used by provisioning ROTPK selection. |
| `[27:26]` | non-ROM public-key type | Selects CM ROTPK, previous-message public key, or DM ROTPK. |
| `[29:28]` | signature config | Selects no signature, KRTL-derivative AES, ROM ROTPK, or non-ROM ROTPK. |
| `[31:30]` | personalization config | Selects static or personalized message handling. |

If the message is personalized, BL1 main compares the header `soc_uid` against
the OTP SoC UID. If the platform has no configured SoC UID area, personalized
messages are rejected.

## Authentication and unpacking

The signature configuration selects the validation path:

![Authenticated provisioning message flow](../diagrams/provisioning_auth_message_flow.png){ height=90% }

| Signature config | Build guard | Validation path |
| --- | --- | --- |
| `RSE_PROVISIONING_AUTH_MSG_SIGNATURE_KRTL_DERIVATIVE` | `RSE_PROVISIONING_ENABLE_AES_SIGNATURES` | Run AES-CCM authentication/decryption with a derived provisioning key. |
| `RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_IN_ROM` | ECDSA or ML-DSA signature support | Verify a signature using a ROM-trusted ROTPK, then run AES-CTR unpack/decryption as needed. |
| `RSE_PROVISIONING_AUTH_MSG_SIGNATURE_ROTPK_NOT_IN_ROM` | ECDSA or ML-DSA signature support | Verify a signature using selected non-ROM public-key material, then run AES-CTR unpack/decryption as needed. |

For AES-CCM authenticated messages, the ROM authenticates the authenticated
header region starting at `metadata` and ending at the end of the header. It
then either copies or decrypts code/data and secret-values according to the
metadata bits. Copied plaintext is fed as additional authenticated data. The
AES tag is taken from the start of the `signature` field.

For ECDSA messages, the ROM hashes the authenticated header region starting at
`metadata` and the packed payload, verifies the signature, and then uses the
AES-CTR path for any payload decryption. For ML-DSA messages, the ROM computes
the ML-DSA-specific hash over the selected public key, a two-byte zero context,
the authenticated header region, and the packed payload before verification.

The authenticated unpack path rejects this configuration:

* code/data are decrypted by BL1 main, but secret values are not decrypted by
  BL1 main.

The source comment explains that this would force authenticated-data updates
after decrypt updates, which the PSA AEAD operation does not allow.

Provisioning AES setup separates the master key from the blob decryption key.
AES-CCM authentication or BL1-main payload decryption sets up the master key
and then derives the provisioning AEAD key. When chip-output-data support is
enabled, the blob pre-run hook also ensures the master key exists before the
provisioning code runs, because COD export-key derivation depends on it even
when the blob did not need a provisioning AEAD key.

## Blob execution

After policy validation and authentication, blob handling unpacks the payload
into fixed provisioning bundle regions:

| Payload region | Destination |
| --- | --- |
| `code` | `PROVISIONING_BUNDLE_CODE_START` with capacity `PROVISIONING_BUNDLE_CODE_SIZE`. |
| `data` | `PROVISIONING_BUNDLE_DATA_START` with capacity `PROVISIONING_BUNDLE_DATA_SIZE`. |
| `secret_values` | `PROVISIONING_BUNDLE_VALUES_START` with capacity `PROVISIONING_BUNDLE_VALUES_SIZE`. |

The blob path rejects zero-sized code. It also rejects a blob signed by a
non-ROM DM ROTPK; authenticated plain-data handling is the path that accepts DM
ROTPK authentication for DM ROTPK revocation.

After copying or decrypting code/data, the ROM cleans the D-cache for the code
and data regions. Before executing the provisioning code, it invalidates the
I-cache for the code region and branches to the provisioning bundle entry at
`PROVISIONING_BUNDLE_CODE_START` with the Thumb bit set.

If the provisioning bundle code returns success, control returns to BL1 main
provisioning code. BL1 main then issues a system reset; normal image boot does
not continue in the same boot after successful provisioning.

## Authenticated plain data

Authenticated plain-data messages use the same authenticated header and
validation logic, but they are constrained:

* `code_size` must be zero,
* `secret_values_size` must be zero,
* the signature must use a non-ROM ROTPK source,
* the non-ROM public-key type must be CM ROTPK or DM ROTPK.

After validation, the unpacked plain-data payload is passed to the plain-data
handling path. The handler context records whether the authenticated message
used CM ROTPK or DM ROTPK authentication so the plain-data handler can enforce
the correct revocation policy.

## Plain data

Plain-data payloads start with `plain_metadata`, then type-specific data. The
common handler supports these types when the corresponding build options are
enabled:

| Plain-data type | Handler behavior |
| --- | --- |
| `RSE_PROVISIONING_PLAIN_DATA_TYPE_NON_ENDORSED_DM_ROTPKS` | Provision a full non-endorsed DM ROTPK array when CM policy allows it. |
| `RSE_PROVISIONING_PLAIN_DATA_TYPE_CM_ROTPK_ARRAY_REVOCATION` | Revoke or update CM ROTPK arrays, authenticated by CM ROTPK. |
| `RSE_PROVISIONING_PLAIN_DATA_TYPE_DM_ROTPK_ARRAY_REVOCATION` | Revoke or update DM ROTPK arrays, authenticated by DM ROTPK. |
| `RSE_PROVISIONING_PLAIN_DATA_TYPE_ENDORSEMENT_CERTIFICATE_PACKAGE` | Verify and write endorsement certificate fields into OTP. |

Unknown plain-data types are rejected.

## Staging and status

Provisioning messages can come from the fixed provisioning message region,
runtime-staged SRAM described in persistent data, or DCSU provisioning
communication when enabled. Runtime-staged messages must lie within the VM0/VM1
SRAM range.

The staging status in persistent data is not trusted as proof of message
validity. The code comments state that staged messages must still be parsed and
verified before execution.

When DCSU provisioning communication is enabled, the ROM reports status using
`provisioning_message_status_report_t`:

| Status type | Meaning |
| --- | --- |
| `PROVISIONING_STATUS_SUCCESS_CONTINUE` | A provisioning step completed and more work follows. |
| `PROVISIONING_STATUS_SUCCESS_COMPLETE` | Provisioning completed. |
| `PROVISIONING_STATUS_ERROR` | A provisioning step failed, with an error code. |
