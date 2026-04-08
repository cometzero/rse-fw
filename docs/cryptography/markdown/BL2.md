BL2
===

The BL2 bootloader calls into the RSE crypto accelerator using only the RSE
Cryptoprocessor Driver Interface (also referred to as the PSA driver API).

Bootloader usage
----------------

BL2 uses an asymmetric algorithm to validate each image. This algorithm will
be one of the following:^[SM2 might also be used in future]

* ECDSA

If the algorithm used is ECDSA, the curve/hash pair used will be one of the
following:

* NIST SECP-256-r1 with SHA256
* NIST SECP-384-r1 with SHA384

BL2 may use a symmetric algorithm to decrypt each image. This algorithm will
be one of the following:^[SM4 CTR might also be used in future]

* AES CTR

The key used in this symmetric decryption will be included in the image
metadata. To secure the key in transport, a key wrapping algorithm will be used.
This algorithm will be one of the following:^[SM4 KW might also be used in
future]

* AES KW

Usage of the PSA driver API
---------------------------

<!-- docs_anchor:bl2_psa_driver_usage_section:start -->
The following PSA driver API functions are required. If the integration uses a
different cryptographic accelerator, it MUST have a PSA driver API driver which
implements the entry points required for these functions. The semantics of the
entry points MUST be as described in the [PSA driver API](#driver-entry-points).
Entry points my be integrated either by patching the
`psa_crypto_driver_wrappers.h`, or by using the [`.json` description
file](#driver-description-syntax). The implementations MUST include the
required level of [side-channel countermeasures](#side-channel-countermeasures)

### ``thin_psa_crypto_core.c``

* ``psa_driver_wrapper_init``
* ``psa_driver_wrapper_free``
* ``psa_driver_wrapper_hash_abort``
* ``psa_driver_wrapper_hash_compute``
* ``psa_driver_wrapper_hash_finish``
* ``psa_driver_wrapper_hash_setup``
* ``psa_driver_wrapper_hash_update``
* ``psa_driver_wrapper_verify_hash``
<!-- docs_anchor:bl2_psa_driver_usage_section:end -->
