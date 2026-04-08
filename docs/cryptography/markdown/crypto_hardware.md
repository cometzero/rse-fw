RSE Cryptographic hardware
==========================

Diagram
-------

![RSE hardware diagram, with the cryptographic components colorized](../diagrams/crypto_hw.png)

RSE Cryptographic accelerator
-----------------------------

<!-- docs_anchor:crypto_hardware_accelerator_section:start -->
The RSE cryptographic accelerator is within the RSE integration layer, and
therefore is not included with the base RSE subsystem. The integrator MUST
integrate an RSE cryptographic accelerator into the RSE integration layer.

The RSE MUST contain a hardware cryptographic accelerator.

The cryptographic engine MUST support acceleration of AES-256-CTR. The AES
acceleration MUST include one or more registers with both write-only and
write-once semantics which are used to input the key.

The cryptographic accelerator MUST support acceleration of one of the following:

* AES-256-CMAC
* HKDF
* SP800-108-CTR KDF with a PRF with security strength of at least 256 bits.

Whichever is chosen MUST include one or more registers with both write-only and
write-once semantics which are used to input the input key for the operation.

The cryptographic accelerator SHOULD support acceleration of the following hash
functions:

* SHA256
* SHA384

The cryptographic accelerator SHOULD support acceleration of one of the
following:

* SHA256 hash-chaining
* LMS verification

The cryptographic accelerator MUST support acceleration of all of the following:

* ECDSA with the NIST SECP\_256\_R1 curve
* ECDSA with the NIST SECP\_384\_R1 curve

The ECDSA acceleration SHOULD include one or more registers with both write-only
and write-once semantics which are used to input the input key for the
operation.

The cryptographic accelerator SHOULD support acceleration ML-DSA. The ML-DSA
acceleration SHOULD include one or more registers with both write-only and
write-once semantics which are used to input the input key for the operation.
<!-- docs_anchor:crypto_hardware_accelerator_section:end -->

Key Management Unit (KMU)
-------------------------

The RSE KMU stores keys in protected hardware registers. These registers are
initially write-once read/write, and can then be locked and then become neither
readable nor writable.

The KMU locking operation requires that the following are configured before
locking can occur:

* The export address
* The export configuration
* The key size

The KMU supports 128, 192 and 256 bit keys. RSE symmetric keys MUST be 256 bits.

Once a KMU register is locked, it can be triggered to be exported. The KMU
writes the key to the specified address. Depending on the export configuration,
this can be:

* Multiple writes to a single key register
* Writes a set of contiguous key registers

The export register MUST be have both write-only and write-once semantics.

The KMU also has a set of "Hardware" keys which are input into the KMU from the
LCM when the LCM is released from reset. Hardware keyslots are identical to
locked software keyslots. The number of hardware keyslots, export address,
configuration and key size are configured by RSE RTL parameters.

<!-- docs_anchor:crypto_hardware_kmu_export_section:start -->
A keyslot can be "invalidated", erasing the key material and unlocking the slot
to be reused. Note that Hardware keyslots cannot be reused after being
invalidated. Note that invalidation does not permanently destroy hardware keys,
as they are still stored in the OTP; after a reset the LCM will once again
export them to the KMU ready to be used.

The integrator MUST prevent bus transactions initiated by the KMU from being
read by any other entity in the system. The recommended integration is a private
bus between the KMU and the cryptographic accelerator.

The KMU supports masking transactions with a random mask to mitigate power
analysis attacks in transit. Cryptographic accelerators MUST support unmasking
the KMU transactions.
<!-- docs_anchor:crypto_hardware_kmu_export_section:end -->

Life Cycle Manager (LCM)
-------------------------

The LCM performs two functions in the hardware cryptographic flows.

It performs access control on the OTP memory which contains the Hardware keys.
The Hardware key memory is not readable except under the following
circumstances.

``LCS == LCM_LCS_CM && LCM_SP_ENABLE == true``:

 * ``HUK`` is RW
 * ``GUK`` is RW
 * ``KCE_CM`` is RW
 * ``KP_CM`` is RW

``LCS == LCM_LCS_DM && LCM_SP_ENABLE == true``:

 * ``KCE_DM`` is RW
 * ``KP_DM`` is RW

``LCS == LCM_LCS_RMA``:

 * ``HUK`` is WO
 * ``GUK`` is WO
 * ``KCE_CM`` is WO
 * ``KP_CM`` is WO
 * ``KCE_DM`` is WO
 * ``KP_DM`` is WO

The second function the LCM performs is to export the hardware keys into the KMU
hardware keyslots. The mapping between the keys and keyslots is detailed below.

| Key        | KMU slot ID |
|------------|-------------|
| ``KRTL``   | 0           |
| ``HUK``    | 1           |
| ``GUK``    | 2           |
| ``KP_CM``  | 3           |
| ``KCE_CM`` | 4           |
| ``KP_DM``  | 5           |
| ``KCE_DM`` | 6           |

Keys in OTP memory are protected from tampering by a zero-count. The LCM
hardware performs a check between the key and the zero-count on every reset, and
if the zero counts do not match the key is not exported to the KMU.
