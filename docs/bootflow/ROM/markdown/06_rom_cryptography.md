# ROM cryptography

This section summarizes cryptographic operations performed by the ROM boot
path. Detailed API requirements are documented separately in
`docs/cryptography/markdown/BL1.md`; this topic focuses on when the ROM uses
those operations in the boot flow.

## BL1 loader cryptography

BL1 loader initializes PSA crypto and uses it to hash BL1 main after copying
and optional patching.

The BL1 main hash algorithm is selected by `RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG`:

| Config value | PSA algorithm |
| --- | --- |
| 256 | SHA-256 |
| 384 | SHA-384 |
| 512 | SHA-512 |

The resulting BL1 main hash is compared with either the ROM-embedded CM hash or
the OTP non-CM hash. On success, the computed hash is stored in persistent data
for BL1 main measurement recording.

## BL1 main crypto initialization

BL1 main cryptographic initialization:

* configures BL1 random support,
* initializes PSA crypto,
* seeds randomized delay from PSA random output,
* optionally runs ROM boot self-tests,
* generates a KMU PRBG seed,
* initializes KMU,
* creates and exports the CC3XX PKA SRAM encryption key.

## Image signature verification

BL1 main hashes the protected image values and verifies signatures using the
key type and policy associated with each configured ROTPK.

The implementation supports multiple signature backends through conditional
build paths, including:

* the configured BL1 public-key verification path,
* LMS-style post-quantum verification,
* ML-DSA verification.

The image's embedded ROTPK material is itself hashed and compared with the
provisioned ROTPK hash before signature verification is accepted.

## Image decryption

When encrypted images are enabled, BL1 main:

* obtains the CM image encryption key as an opaque PSA key,
* derives a per-image decryption key,
* imports the derived key,
* decrypts the image protected payload with PSA cipher decrypt,
* destroys the temporary key,
* checks the decrypt magic.

The exact decryption-key derivation input is listed in
[Key derivation and boot-state context](07_key_derivation_and_boot_state.md).

## Image binding

Image binding derives a secure binding key from HUK or from an all-zero key when
an allowed debug/insecure path has invalidated the HUK hardware slot.

Depending on build configuration, image binding stores or verifies either:

* a CMAC tag over the image protected values hash, or
* an AES-CCM tag while encrypting/decrypting the protected-values region.

The binding context, derivation label, secret source, and KMU slot requirements
are listed in
[Key derivation and boot-state context](07_key_derivation_and_boot_state.md).

## Provisioning cryptography

Provisioning message handling can authenticate copied code/data and secret
values, or decrypt them, depending on the provisioning authentication header.

The authenticated message handler uses PSA AEAD operations for AES-CCM handling
and has explicit paths for:

* code/data copy with authentication,
* code/data decryption,
* secret-value copy with authentication,
* secret-value decryption.

Provisioning key setup is provided through the default blob authenticated-data
handler context. The lifecycle-specific provisioning key derivations are listed
in [Key derivation and boot-state context](07_key_derivation_and_boot_state.md).

## KMU key setup and invalidation

`rse_kmu_keys.c` centralizes ROM key derivation, loading, export configuration,
and invalidation. Key material can come from:

* hardware key slots,
* OTP,
* PSA-generated random data,
* explicit buffers such as all-zero debug/insecure keys.

The exact derivation labels, context inputs, boot-state digest fields, and KMU
slot outputs are listed in
[Key derivation and boot-state context](07_key_derivation_and_boot_state.md).

Before final handoff, BL1 main post-load handling invalidates hardware keys.
