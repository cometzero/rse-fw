# cc3xx ``low_level_driver`` API

This section documents the semantics of various functions in the cc3xx
``low_level_driver`` API.

## ``cc3xx_init.h``

### ``cc3xx_lowlevel_init``

``` {.c}
!include`startLine=26, endLine=26` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_init.h
```

This function initializes the cryptographic accelerator. Before this function
is called, the accelerator MUST NOT be used. After calling it, the accelerator
is ready for use (or an error is returned).

It SHOULD be called in each boot stage, as the cryptographic accelerator’s
state might be stored in data sections that are reinitialized between stages.

### ``cc3xx_lowlevel_uninit``

``` {.c}
!include`startLine=34, endLine=34` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_init.h
```

This function uninitializes the cryptographic accelerator. Once this is called,
the accelerator MUST NOT be used again until ``cc3xx_lowlevel_init`` is called
again.

It SHOULD be called at the end of each boot stage or before reset, to ensure
that any retained state does not leak across stages. It MUST erase all secret
data within the accelerator.

## ``cc3xx_dma.h``

### ``cc3xx_lowlevel_dma_remap_region_init``

``` {.c}
!include`startLine=82, endLine=83` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_dma.h
```

This function configures a memory remap region. Any DMA access to an address
within the specified region is redirected to the calculated remap base,
including an optional per-CPU offset.

It is used when the system requires address translation between CPU and
accelerator access paths—for example, when remapping CPU TCM accesses for use
by the cryptographic engine.

This function MUST be called before accessing memory that requires remapping by
the DMA.

### ``cc3xx_lowlevel_dma_burst_restricted_region_init``

``` {.c}
!include`startLine=120, endLine=121` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_dma.h
```

This function defines a region where the bus does not support burst
transactions. Within this region, the cryptographic engine will use
word-aligned accesses instead of bursts.

This is typically used when writing secret material directly into KMU or other
hardware-protected areas that do not allow burst transfers.

It MUST be called before any DMA accesses to such regions occur.

## ``cc3xx_aes.h``

### ``cc3xx_lowlevel_aes_init``

``` {.c}
!include`startLine=155, endLine=159` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

This function initializes an AES operation with the specified parameters.

This function MUST be called before any other AES functions are called.

This function MUST implement the required [side-channel protections for
AES](#aes-countermeasures).

### ``cc3xx_lowlevel_aes_get_state``

``` {.c}
!include`startLine=167, endLine=167` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

This function retrieves the current internal state of the AES operation. It
allows pausing and resuming of AES operations across execution stages.

This function is used in conjunction with ``cc3xx_lowlevel_aes_set_state`` to
resume an operation from a previously saved state.

This function MUST implement the required [side-channel protections for
AES](#aes-countermeasures).

### ``cc3xx_lowlevel_aes_set_state``

``` {.c}
!include`startLine=180, endLine=180` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

This function sets the internal state of the AES operation from a previously
saved state. It reinitializes the AES engine based on the provided state and
eliminates the need for a separate call to ``cc3xx_lowlevel_aes_init``.

This function MUST implement the required [side-channel protections for
AES](#aes-countermeasures).

### ``cc3xx_lowlevel_aes_set_tag_len``

``` {.c}
!include`startLine=190, endLine=190` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

This function sets the tag length for authenticated encryption modes (AEAD),
such as GCM or CCM. If called in modes that are not AEAD, this function is a
no-op.

It MAY be called before ``cc3xx_lowlevel_aes_finish`` when using AEAD
modes to ensure proper tag generation or verification. If the function is not
called, then the tag length will be the maximum allowed for that mode.

### ``cc3xx_lowlevel_aes_set_data_len``

``` {.c}
!include`startLine=201, endLine=201` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

This function sets the expected data lengths for AES operations, specifically
used for CCM mode. It configures how much data will be encrypted and how much
will be authenticated but not encrypted.

This function MUST be called before any data input in CCM mode. It MAY be called
in other modes.

### ``cc3xx_lowlevel_aes_set_output_buffer``

``` {.c}
!include`startLine=223, endLine=223` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

This function specifies the buffer where the AES engine should place its
output. It MUST be called before ``cc3xx_lowlevel_aes_update`` to ensure that
the output has a valid destination.

If the size of the buffer is smaller than the input data, the update operation
will fail.

The output buffer MUST NOT be set when the amount of data input is not a
multiple of 16 bytes.

### ``cc3xx_lowlevel_aes_update``

``` {.c}
!include`startLine=232, endLine=232` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

This function submits input data to be encrypted or decrypted. It processes the
data according to the initialized AES configuration and stores the result in
the buffer configured via ``cc3xx_lowlevel_aes_set_output_buffer``.

This function MUST NOT be called before ``cc3xx_lowlevel_aes_init`` or after
``cc3xx_lowlevel_aes_finish``.

This function MUST implement the required [side-channel protections for
AES](#aes-countermeasures).

### ``cc3xx_lowlevel_aes_update_authed_data``

``` {.c}
!include`startLine=249, endLine=249` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

This function inputs additional authenticated data (AAD) for AEAD/MAC modes,
such as GCM and CCM. It MUST be called before any data is processed using
``cc3xx_lowlevel_aes_update``.

This function MUST NOT be called after starting data encryption/decryption (via
``cc3xx_lowlevel_aes_update``). AAD and other input data cannot be interleaved.

This function MUST implement the required [side-channel protections for
AES](#aes-countermeasures).

### ``cc3xx_lowlevel_aes_finish``

``` {.c}
!include`startLine=266, endLine=266` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

This function finalizes the AES operation and processes any remaining buffered
data. In AEAD modes, it also produces or verifies the authentication tag.

If ``tag`` is non-NULL, it will either be written with the generated tag
(encryption) or compared against the provided tag (decryption). The size of the
tag defaults to 16 bytes if not explicitly set via
``cc3xx_lowlevel_aes_set_tag_len``.

This function implicitly uninitializes the AES engine on success. On failure,
the engine must be explicitly uninitialized using ``cc3xx_lowlevel_aes_uninit``.

This function MUST implement the required [side-channel protections for
AES](#aes-countermeasures).

### ``cc3xx_lowlevel_aes_uninit``

``` {.c}
!include`startLine=275, endLine=275` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_aes.h
```

This function uninitializes the AES engine. It MUST be called once the AES
operation is complete, especially to clear any internal state and secret keying
material.

This function DOES NOT get called implicitly on failure and must be manually
invoked to clean up state even in the case of errors.

## ``cc3xx_kdf.h``

### ``cc3xx_lowlevel_kdf_cmac``

``` {.c}
!include`startLine=53, endLine=58` platform/ext/target/arm/drivers/cc3xx/repo/vendor/arm/cc3xx/low_level_driver/include/cc3xx_kdf.h
```

This function implements a counter-mode KDF following NIST SP800-108 revision 1
update 1. It uses AES in CMAC mode as the pseudo-random function, according to
SP800-38B.

This function MUST produce identical results to any KDF algorithms used offline
to generate keys, for example, the CM and DM master keys.

This function MUST implement the required [side-channel protections for
Key Derivation](#kdf-countermeasures).
