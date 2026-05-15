BL1
===

Currently, the BL1 bootloader calls into the RSE crypto accelerator via a
combination of three separate APIs:

1. The BL1 crypto api (as defined in
   ``bl1/bl1_1/shared_lib/interface/crypto.h``),
2. The cc3xx ``low_level_driver`` API (as defined in
   ``platform/ext/target/arm/drivers/cc3xx/low_level_driver/include/``)

This makes it difficult to substitute the cc3xx in the RSE integration layer,
requiring some rewriting of the ROM code. This is a known limitation, and is
planned to be fixed by using the (thin) PSA crypto API in BL1 in the medium
term.

Terminology note: this page still contains older `BL1_1` and `BL1_2`
terminology in several places. In the current split ROM source, `BL1_1`
corresponds to the first BL1 stage now named `BL1 loader`, and `BL1_2`
corresponds to the second BL1 stage now named `BL1 main`. Current source-traced
ROM behavior is documented in
[RSE ROM design and implementation](../../bootflow/ROM/markdown/00_overview.md),
with cryptographic flow details in
[ROM cryptography](../../bootflow/ROM/markdown/06_rom_cryptography.md).

Bootloader usage
----------------

### BL1\_1

BL1\_1 uses a hash function to validate the BL1\_2 bootloader image in OTP
against a hash stored in OTP. This hash is then recorded as a boot measurement
for use in attestation.

The hash algorithm used will be one of the following:^[SM3 might also be used in
future]

* SHA256
* SHA384

### BL1\_2

BL1\_2 MAY use a symmetric decryption function to decrypt the BL2 image. This
decryption MAY happen in-place.

The decryption algorithm will be one of the following:^[SM4 CTR might also be
used in future]

* AES CTR

BL1\_2 uses an asymmetric algorithm to validate the image. This algorithm will
be one of the following:^[SM2 might also be used in future]

* LMS
* ECDSA

If the algorithm used in LMS, it will use the ``LMS_SHA256_M32_H10`` and
``LMOTS_SHA256_N32_W8`` parameter sets.

If the algorithm used is ECDSA, the curve/hash pair used will be one of the
following:

* NIST SECP-256-r1 with SHA256
* NIST SECP-384-r1 with SHA384

Provisioning usage
------------------

If `RSE_SYMMETRIC_PROVISIONING` is enabled, BL1\_1 uses a symmetric AEAD
algorithm to decrypt and verify the provisioning blob. This algorithm will be
one of the following:

The decryption algorithm will be one of the following:^[SM4 CCM might also be
used in future]

* AES CCM

If `RSE_SYMMETRIC_PROVISIONING` is not enabled, BL1\_1 uses an asymmetric
algorithm to verify the blob. This algorithm will be one of the following:^[SM2
might also be used in future]

* ECSDA

If the algorithm used is ECDSA, the curve/hash pair used will be one of the
following:

* NIST SECP-256-r1 with SHA256
* NIST SECP-384-r1 with SHA384

If `RSE_SYMMETRIC_PROVISIONING` is not enabled, BL1\_1 may use a symmetric
algorithm to decrypt the blob. This algorithm will be one of the following:^[SM4
CCM might also be used in future]

* AES CCM

The decryption algorithm will be one of the following:^[SM4 CCM might also be
used in future]

* AES CTR

Usage of the BL1 crypto API
---------------------------

All functions in the BL1 crypto API MUST be implemented. The
semantics for the implementation must match the semantics described in the
[BL1 crypto API documentation](#bl1-crypto-api). The implementations MUST
include the required level of [side-channel
countermeasures](#side-channel-countermeasures)


Usage of the cc3xx ``low_level_driver`` API
-------------------------------------------

<!-- docs_anchor:bl1_cc3xx_usage_section:start -->
The following cc3xx functions are directly called. If the integration uses a
different cryptographic accelerator, the functions MUST be replaced. The
semantics for the replacement calls must match the semantics described in the
[cc3xx `low_level_driver` API documentation](#cc3xx-low-level-driver-api)

BL1 main initialization now enters through `psa_crypto_init()`, which reaches
the CC3XX initialization path through the PSA driver wrapper layer rather than
calling `cc3xx_lowlevel_init()` directly from BL1 main.

### ``boot_hal_bl1_1.c``

* ``cc3xx_lowlevel_init``
* ``cc3xx_lowlevel_dma_remap_region_init``
* ``cc3xx_lowlevel_dma_burst_restricted_region_init``

### ``boot_hal_bl1_2.c``

* ``cc3xx_lowlevel_uninit``

### ``rse_kmu_keys.c``

* ``cc3xx_lowlevel_kdf_cmac``

### ``rse_provisioning_blob_handler.c``

* ``cc3xx_lowlevel_aes_init``
* ``cc3xx_lowlevel_aes_set_tag_len``
* ``cc3xx_lowlevel_aes_set_data_len``
* ``cc3xx_lowlevel_aes_update_authed_data``
* ``cc3xx_lowlevel_aes_update``
* ``cc3xx_lowlevel_aes_set_output_buffer``
* ``cc3xx_lowlevel_aes_finish``
<!-- docs_anchor:bl1_cc3xx_usage_section:end -->
