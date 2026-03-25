# BL1 crypto API

This section documents the semantics of various functions in the BL1 crypto API.

## crypto.h

### ``bl1_hash_compute``

``` {.c}
!include`startLine=79, endLine=84` ../../headers/bl1_crypto/crypto.h
```

This function computes a hash in a single call. All data to be hashed must be in
a contiguous buffer and be available when this function is called.

This function MUST compute a hash of the data at the `data` pointer of size
`data_length`.

The hash MUST be copied to the `hash` pointer, and must not exceed `hash_length`
in size. If the calculated hash is larger that `hash_length`, and error MUST be
returned. The value at the `hash_size` pointer MUST be set to the size of the
hash, except in the pointer is `NULL` in which case it MUST NOT be set.

If the `alg` argument is `TFM_BL1_HASH_ALG_SHA256` then the hash MUST be
computed using the [SHA-256 hash algorithm](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)

If the `alg` argument is `TFM_BL1_HASH_ALG_SHA384` then the hash MUST be
computed using the [SHA-384 hash algorithm](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)

If the `alg` argument is any other value, an error MUST be returned.

The implementation MUST pass all NIST CAVP vectors for hashing [byte-oriented
messages](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabytetestvectors.zip)

The implementation SHOULD pass all NIST CAVP vectors for hashing [bit-oriented
messages](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/shs/shabittestvectors.zip)

The implementation MAY include side-channel protections. If side-channel
protections are not included, secret data MUST NOT be input into this function
and This function MUST NOT be used to implement HKDF.

### ``bl1_hash_init``

``` {.c}
!include`startLine=92, endLine=92` ../../headers/bl1_crypto/crypto.h
```

This function initializes a multi-part hashing operation, ready for other
functions to be called to input the data.

Before this function is called, the `bl1_hash_update` function MUST NOT be
called.

If the `alg` argument is `TFM_BL1_HASH_ALG_SHA256` then the hash operation MUST
use the [SHA-256 hash
algorithm](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)

If the `alg` argument is `TFM_BL1_HASH_ALG_SHA384` then the hash operation MUST
use the [SHA-384 hash
algorithm](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)

If the `alg` argument is any other value, an error MUST be returned.

This function does not include any sort of state object, so hash operations
cannot be interleaved. If ``bl1_hash_init`` has already been called, and
``bl1_hash_finish`` has not been called to finish the operation,
``bl1_hash_init`` MUST NOT be called.

### ``bl1_hash_update``

``` {.c}
!include`startLine=102, endLine=103` ../../headers/bl1_crypto/crypto.h
```

This function submits input data to be hashed. It processes the
data according to the initialized hash configuration.

This function MUST input into the hash operation the data at the `data` pointer
of size `data_length`.

### ``bl1_hash_finish``

``` {.c}
!include`startLine=113, endLine=115` ../../headers/bl1_crypto/crypto.h
```

This function finalizes the hash operation and outputs the hash value.

The hash MUST be copied to the `hash` pointer, and must not exceed `hash_length`
in size. If the calculated hash is larger that `hash_length`, and error MUST be
returned. The value at the `hash_size` pointer MUST be set to the size of the
hash, except in the pointer is `NULL` in which case it MUST NOT be set.

This function MUST NOT be called if ``bl1_hash_init`` has not been called.

### ``bl1_aes_256_ctr_decrypt``

``` {.c}
!include`startLine=131, endLine=136` ../../headers/bl1_crypto/crypto.h
```

This function computes an AES-CTR decryption with a 256 bit key in a single
call. All data to be decrypted must be in a contiguous buffer and be available
when this function is called.

This function MUST decrypt the data at the `ciphertext` pointer of size
`ciphertext_length`.

The decrypted data MUST be output to the `plaintext` pointer, and must be
exactly `ciphertext_length` in size.

If the `key_id` is `TFM_BL1_KEY_HUK`, then `KMU_HW_SLOT_HUK` MUST be used in the
operation, by the mechanism of being exported from the KMU directly to the
cryptographic accelerator. If this key slot in the KMU is not valid, this
operation MUST return an error. Any key material passed in `key_material` MUST
be ignored.

If the `key_id` is `TFM_BL1_KEY_GUK`, then `KMU_HW_SLOT_GUK` MUST be used in the
operation, by the mechanism of being exported from the KMU directly to the
cryptographic accelerator. If this key slot in the KMU is not valid, this
operation MUST return an error. Any key material passed in `key_material` MUST
be ignored.

If the `key_id` is `TFM_BL1_KEY_BL2_ENCRYPTION`, then
`RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY` MUST be used in the operation, by the
mechanism of being exported from the KMU directly to the cryptographic
accelerator. If this key slot in the KMU is not valid, this operation MUST
return an error. Any key material passed in `key_material` MUST be ignored.

If the `key_id` is `TFM_BL1_KEY_USER`, then the key passed in the `key_material`
argument MUST be used in the operation. The `key_id` pointer MUST point to a
buffer of at least 32 bytes (256 bits) in size. The key input copying MUST
implement the required [side-channel protections for Secret
Handling](#secret-handling-countermeasures).

If the `key_id` is any other value, an error MUST be returned.

The implementation MUST pass all NIST CAVP vectors for
[AES Known-Answer Tests](https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/aes/KAT_AES.zip)
where the key length is 256 bits and the mode is CTR.

This function MUST implement the required [side-channel protections for
AES](#aes-countermeasures).

### ``bl1_derive_key``

``` {.c}
!include`startLine=154, endLine=157` ../../headers/bl1_crypto/crypto.h
```

This function derives an unstructured (symmetric) key from an unstructured input
key.

This function MUST implement either:

* HMAC-based Extract-and-Expand Key Derivation Function (HKDF) as per
  [RFC5869](https://www.rfc-editor.org/info/rfc5869)
  * If this is chosen, the underlying hash function and/or the
    hardware-accelerated HKDF implementation MUST implement the required
    [side-channel protections for Key Derivation](#kdf-countermeasures).
  * If this is chosen, the cryptographic accelerator MUST contain a key register
    with write-only and write-once semantics to which the KMU can export keys
    for use in the hardware-accelerated HKDF operation only.

* Counter Mode key derivation with AES-CMAC as the chosen pseudorandom function
  (PRF) as per [NIST SP800-108](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf)
This function MUST implement the required level of side-channel security
  * If this is chosen, the underlying AES implementation and/or the
    hardware-accelerated SP800-108-CTR-AES-CMAC implementation MUST implement
    the required [side-channel protections for Key
    Derivation](#kdf-countermeasures).

This function MUST use the data at the `label` pointer of size
`label_length` as the label in the derivation operation.

This function MUST use the data at the `context` pointer of size
`context_length` as the context in the derivation operation.

This function MUST derive at key using the chosen KDF of the size `output_size`
bytes, and output it to the buffer pointed to by `output_key`. Key output
copying MUST implement the required [side-channel protections for Secret
Handling](#secret-handling-countermeasures).

This function MUST write the output key using exactly 4-byte sized writes if the
`output_size` is 4 byte aligned and the `output_key` pointer is 4 byte aligned.

This function MUST support `output_size == 32` and `output_size == 48`. It
SHOULD support `output_size == 16`. It MAY support other output sizes.

If the `key_id` is `TFM_BL1_KEY_HUK`, then `KMU_HW_SLOT_HUK` MUST be used in the
operation, by the mechanism of being exported from the KMU directly to the
cryptographic accelerator. If this key slot in the KMU is not valid, this
operation MUST return an error.

If the `key_id` is `TFM_BL1_KEY_GUK`, then `KMU_HW_SLOT_GUK` MUST be used in the
operation, by the mechanism of being exported from the KMU directly to the
cryptographic accelerator. If this key slot in the KMU is not valid, this
operation MUST return an error.

If the `key_id` is `TFM_BL1_KEY_BL2_ENCRYPTION`, then
`RSE_KMU_SLOT_CM_IMAGE_ENCRYPTION_KEY` MUST be used in the operation, by the
mechanism of being exported from the KMU directly to the cryptographic
accelerator. If this key slot in the KMU is not valid, this operation MUST
return an error.

If the `key_id` is any other value, an error MUST be returned.

This function MUST produce identical results to any KDF algorithms used offline
to generate keys, for example, the BL2 encryption key.

### ``bl1_ecc_derive_key``

``` {.c}
!include`startLine=180, endLine=183` ../../headers/bl1_crypto/crypto.h
```

This function derives a structured ECDSA private key from an unstructured key.

This function MUST implement either:

* HMAC-based Extract-and-Expand Key Derivation Function (HKDF) as per
  [RFC5869](https://www.rfc-editor.org/info/rfc5869) as the DRBG used to
  implement ECDSA key pair generation as per
  [FIPS 168-5 (appendix
  A.2)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf)
  * If this is chosen, the underlying hash function and/or the
    hardware-accelerated HKDF implementation MUST implement MUST implement the
    required [side-channel protections for Key
    Derivation](#kdf-countermeasures).
  * If this is chosen, the cryptographic accelerator MUST contain a key register
    with write-only and write-once semantics to which the KMU can export keys
    for use in the hardware-accelerated HKDF operation only.

* Counter Mode key derivation with AES-CMAC as the chosen pseudorandom function
  (PRF) as per [NIST
  SP800-108](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-108r1-upd1.pdf)
  as the DRBG used to implement ECDSA key pair generation as per [FIPS 168-5
  (appendix A.2)](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf)
This function MUST implement the required level of side-channel security
  * If this is chosen, the underlying AES implementation and/or the
    hardware-accelerated SP800-108-CTR-AES-CMAC implementation MUST implement
    the required [side-channel protections for Key
    Derivation](#kdf-countermeasures).

* Hardware-accelerated ECDSA key derivation compliant with [FIPS
  168-5](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.186-5.pdf)
  * If this is chosen, the cryptographic accelerator MUST contain a key register
    with write-only and write-once semantics to which the KMU can export keys
    for use in the hardware-accelerated ECDSA derivation operation only.

This function MUST derive at key using the chosen KDF of the size `output_size`
bytes, and output it to the buffer pointed to by `output_key`. Key output
copying MUST implement the required [side-channel protections for Secret
Handling](#secret-handling-countermeasures).

If the `curve` argument is `TFM_BL1_CURVE_P256` then the value output to
`output_key` MUST be a valid private key for the [NIST SECP256R1
curve](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf)

If the `curve` argument is `TFM_BL1_CURVE_P384` then the value output to
`output_key` MUST be a valid private key for the [NIST SECP384R1
curve](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-186.pdf)

The private key output to `output_key` must be in ^[FIXME is it little or
big-endian?] format

If the `curve` argument is any other value, an error MUST be returned.

This function MUST use the data at the `label` pointer of size
`label_length` as the label in the derivation operation.

This function MUST use the data at the `context` pointer of size
`context_length` as the context in the derivation operation.

This function MUST write the output key using exactly 4-byte sized writes if the
`output_size` is 4 byte aligned and the `output_key` pointer is 4 byte aligned.

If the `key_id` is `TFM_BL1_KEY_HUK`, then `KMU_HW_SLOT_HUK` MUST be used in the
operation, by the mechanism of being exported from the KMU directly to the
cryptographic accelerator. If this key slot in the KMU is not valid, this
operation MUST return an error.

If the `key_id` is `TFM_BL1_KEY_GUK`, then `KMU_HW_SLOT_GUK` MUST be used in the
operation, by the mechanism of being exported from the KMU directly to the
cryptographic accelerator. If this key slot in the KMU is not valid, this
operation MUST return an error.

If the `key_id` is any other value, an error MUST be returned.

This function MUST produce identical results to any KDF algorithms used offline
to generate keys, for example, the Attestation key.

### ``bl1_ecdsa_verify``

``` {.c}
!include`startLine=198, endLine=203` ../../headers/bl1_crypto/crypto.h
```

This function verifies an ECDSA signature over a hash.

This function MUST use the data at the `key` pointer of size `key_size` as the
ECDSA key. If `key_size` is odd, then the first byte must be `0x04` and must be
discarded. The remaining `key` buffer MUST be used as the public key point in
the format `x || y` where `x` and `y` are raw ECDSA coordinates.^[FIXME are they
little or big-endian]

This function MUST use the data at the `hash` pointer of size `hash_len` as the
hash to be verified.

This function MUST use the data at the `signature` pointer of size
`signature_len` as the signature to be verified.

This function MUST return success only if the signature verification succeeds

This function MUST implement the required [side-channel protections for
ECDSA](#ecdsa-countermeasures).
