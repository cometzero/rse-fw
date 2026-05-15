# BL1 loader

BL1 loader is the immutable first executable stage of the RSE ROM boot path.
Its main job is to create a trusted BL1 main image in VM0 and transfer control
to it.

## Responsibilities

BL1 loader performs these tasks:

* waits for the startup DMA erase of VM0/VM1 to finish and enables caches,
* optionally runs bringup helpers when the RSE is not in secure state,
* initializes persistent data and randomized delay state,
* initializes LCM,
* optionally handles early RSE debug requests,
* reads TP mode, lifecycle state, and secure provisioning enable state,
* rejects invalid TP mode and invalid lifecycle state,
* initializes SAM with full setup or handlers-only setup depending on lifecycle
  and secure provisioning state,
* optionally initializes stdout,
* initializes PSA crypto,
* copies BL1 main from ROM to VM0,
* applies OTP patches in non-CM lifecycle states,
* verifies the copied or patched BL1 main image hash,
* records BL1 main hash and patch version in persistent data,
* jumps to BL1 main.

## Loader sequence

The following sequence diagram shows the major ROM-visible interactions from
reset entry through the BL1 main handoff.

![BL1 loader sequence](../diagrams/bl1_loader_sequence.png){ height=90% }

## Platform initialization

The early platform setup covers:

| Operation | Notes |
| --- | --- |
| CPU0 reset request enable | Sets the CPU0 reset-request mask in RSE SYSCTRL. |
| Security violation response | Sets the secure access configuration so security violations raise bus errors instead of read-as-zero/write-ignored behavior. |
| VM erase completion | Waits for DMA350 channel erase commands to complete before using VM0/VM1. |
| Cache enable | Enables I-cache and D-cache after the VM erase wait. |
| Bringup helpers | Optional, guarded by `RSE_ENABLE_BRINGUP_HELPERS`, and only run when not in secure state. |
| Persistent data setup | Initializes retained ROM state, seeds the LFSR delay state, and clears the pending BL1 main patch version. |
| LCM initialization | Initializes the lifecycle controller interface. |
| Early debug | Optional, guarded by `PLATFORM_PSA_ADAC_SECURE_DEBUG`. |
| TP mode read | Reads TP mode and rejects `LCM_TP_MODE_INVALID`. |
| Lifecycle read | Reads lifecycle state and rejects `LCM_LCS_INVALID`. |
| Secure-provisioning read | Reads whether secure provisioning is enabled. |
| SAM setup | Uses handlers-only setup when LCS is SE or secure provisioning is enabled; otherwise uses full SAM setup. |
| UART setup | Optional, guarded by `BL1_LOADER_INIT_STDIO`. |

## BL1 main preparation

BL1 main preparation is the trust boundary for the second ROM stage.

![BL1 loader BL1 main preparation flow](../diagrams/bl1_loader_prepare_bl1_main.png){ height=90% }

The loader first copies `BL1_MAIN_ROM_SIZE` bytes from `BL1_MAIN_ROM_ADDR` to
`BL1_MAIN_CODE_START`. It rejects images larger than the reserved BL1 main
execution region.

The rest of the preparation depends on lifecycle state:

* In CM, the copied image is verified directly.
* Outside CM, the loader checks the BL1 patch zero-count region, applies patch
  records from OTP, and then verifies the patched image.

Patch records are parsed as an offset, a size, and a byte payload. The loader
rejects truncated patch headers, zero-sized patches, out-of-range patch offsets
or sizes, and truncated patch data. The exact OTP layout, record stream, and
validation failures are described in
[BL1 patch format and validation](04_bl1_patch_format_and_validation.md).

## Hash verification

The loader hashes the VM0 BL1 main image with the PSA hash algorithm configured
by `RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG`. Supported configured values in the
loader are SHA-256, SHA-384, and SHA-512.

The expected hash source depends on lifecycle state:

| Lifecycle state | Expected hash source |
| --- | --- |
| CM | ROM-embedded `bl1_main_hash_rom`. |
| Non-CM | Expected hash from the OTP BL1 patch area. |

The loader rejects expected-hash area metadata errors, OTP read failures,
computed/expected size mismatches, and hash mismatches.

After successful verification, the loader stores:

* computed BL1 main hash,
* BL1 main patch version, zero in CM and the OTP patch version outside CM.

Both values are stored in `RSE_PERSISTENT_DATA->bl1_data` for BL1 main to use.

## Failure behavior

Most validation failures report a specific platform error code and return an
error to the loader entry path, which then enters a panic loop.
