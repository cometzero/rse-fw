# Secure boot and images

BL1 main is responsible for validating and preparing the next boot image before
handoff. The common source names this image as BL2, but the same structures are
also used for secure runtime image layouts when BL2 is not built.

## Image container

The BL1 main image container is defined by
`bl1/bl1_main/lib/interface/image_layout_bl1_main.h`.

The physical container field order is:

```text
bl1_main_image_t
  header
    binding_tag[16]                  when TFM_BL1_MAIN_IMAGE_BINDING
    verified_signer_bitmap           when TFM_BL1_MAIN_IMAGE_BINDING
    sigs[TFM_BL1_MAIN_SIGNER_AMOUNT]
  protected_values
    version
    security_counter
    image_load_addr
    soc_unique_id
    flags
    ctr_iv[16]                       when TFM_BL1_MAIN_IMAGE_ENCRYPTION
    encrypted_data
      decrypt_magic                  when TFM_BL1_MAIN_IMAGE_ENCRYPTION
      data[BL1_MAIN_LOAD_IMAGE_CODE_SIZE]
```

The image-binding metadata is part of the unencrypted header and sits before the
signature records. ROM stores `binding_tag` and `verified_signer_bitmap` as a
contiguous header region when binding the image.

## Trust boundaries

The following diagram separates mutable inputs, ROM-owned validation, provisioned
trust anchors, and the accepted image state created after validation.

![Secure boot trust boundaries](../diagrams/secure_boot_trust_boundaries.png){ height=90% }

## Image validation flow

![Secure boot image validation flow](../diagrams/secure_boot_image_validation.png){ height=90% }

## Protected-value checks

Before signature validation, BL1 main reads the candidate image load address
from flash and performs pre-authentication structural checks on the protected
values. These checks do not establish authenticity of the protected values.

The common implementation checks that:

* the requested load address and image size do not overflow,
* the image does not overlap the running BL1 main code,
* the image fits in the next-image SRAM load window,
* the image SoC unique ID matches the OTP SoC unique ID.

The next-image SRAM load window starts at
`BL1_MAIN_CODE_START + BL1_MAIN_CODE_SIZE`. Its upper bound is
`MLDSA_DATA_START` when `TFM_BL1_MAIN_ENABLE_MLDSA` is enabled, otherwise
`PERSISTENT_DATA_BASE`. This keeps the candidate image below the ML-DSA working
area in ML-DSA builds, or below the persistent-data and OTP-emulation areas in
non-ML-DSA builds.

For images marked with `TFM_BL1_MAIN_IMAGE_FLAG_INSECURE_ZERO_KEY`, BL1 main
also requires SoC UID binding before entering insecure boot preparation.

## Signature validation

BL1 main hashes the protected image values using
`TFM_BL1_MAIN_MEASUREMENT_HASH_ALG`. It then walks the configured signer
records and evaluates each signature according to the provisioned key policy.

For each signature candidate, BL1 main:

* reads the provisioned ROTPK material for the key ID,
* reads or selects the configured ROTPK hash algorithm,
* hashes the embedded ROTPK material from the image header,
* compares that hash with the provisioned ROTPK,
* reads the configured key type,
* verifies the signature using the configured signature implementation,
* records signer measurement metadata for measured boot,
* records the signer index in `verified_signer_bitmap` when image binding is
  enabled.

If signature validation succeeds, BL1 main checks the image security counter.

## Image security counter

BL1 main accepts an image when the authenticated image security counter is
greater than or equal to the stored NV counter. It rejects an image when the
authenticated counter is lower than the stored value.

## Image loading

BL1 main copies the image from flash to the candidate load address after the
pre-validation bounds checks. The load address is authenticated only later,
when the signed protected values in the copied image are validated.

When memory-mapped flash is enabled, the common implementation reads directly
from the image's memory-mapped flash offset. When memory-mapped flash is not
enabled, it uses the BL1 flash driver's read path.

For host-flash builds, platform pre-load handling discovers image offsets before
image copy by setting up host-flash ATU input slots.

## Image encryption

When `TFM_BL1_MAIN_IMAGE_ENCRYPTION` is enabled, BL1 main decrypts image
payloads after signature validation and insecure-boot preparation.

The decryption path:

* obtains the CM image encryption key as an opaque key,
* derives a per-image decryption key using the image security counter as KDF
  input,
* imports the derived key into PSA,
* decrypts with the IV and encrypted data carried in the image protected
  values,
* destroys the temporary PSA key,
* checks the decrypt magic.

## Image binding

When `TFM_BL1_MAIN_IMAGE_BINDING` is enabled, BL1 main distinguishes first boot
from later boots using the image binding tag.

On first boot without a binding tag, BL1 main validates the image signature,
performs insecure-state checks, optionally decrypts the image, derives the
binding key from the verified signer bitmap, writes a binding tag, and records
the image measurement.

On later boots with a binding tag, BL1 main derives the binding key and validates
the binding tag before accepting the image. If binding validation succeeds, it
still checks the image security counter. Bound-image measurement metadata is
reconstructed from the verified signer bitmap stored in the image header.

Binding validation failure is handled differently depending on whether image
encryption is enabled. With image binding enabled and image encryption disabled,
BL1 main invalidates the binding key and falls back to asymmetric signature
verification; if that succeeds, it re-runs the first-verified-boot binding path.
With both image binding and image encryption enabled, BL1 main returns the
binding validation error immediately.

The binding key is derived from HUK or from an all-zero key when the HUK slot
has been invalidated by an allowed debug/insecure path. The derivation context
is built only from signer material for signatures that successfully verified.

## Rollback and recovery

On validation failure, BL1 main reports the image error. If the error is in the
recoverable image-error set, BL1 main selects the rollback image and retries.
The current common implementation selects image ID 0 for the first attempt and
image ID 1 for rollback.

If the first failure is not recoverable by rollback, or if the retry path also
fails, BL1 main enters recovery mode by requesting provisioning and running the
provisioning path.
