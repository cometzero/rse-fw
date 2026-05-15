# BL1 main

BL1 main is the main ROM boot stage. It runs from VM0 after BL1 loader has
copied, optionally patched, and verified it.

## Responsibilities

BL1 main performs these tasks:

* initializes the remaining platform state required for provisioning and image
  boot,
* records the BL1 main measurement when measured boot is enabled,
* initializes PSA crypto, randomized delay, optional ROM self-tests, KMU, and
  CC3XX PKA SRAM keying,
* handles SoC UID generation after reset,
* determines whether provisioning is required and handles provisioning messages,
* applies post-init hooks and SKU overrides,
* sets up keys required before image validation,
* validates, decrypts, or binds the next image depending on build options,
* handles rollback/retry for recoverable image failures and recovery-mode
  provisioning after boot failure,
* records next-image measurements when measured boot is enabled,
* prepares remaining boot keys,
* invalidates hardware keys before handoff,
* disables ROM execution and jumps to BL2 or runtime firmware.

## Platform initialization

BL1 main performs platform setup before provisioning and normal image boot:

| Operation | Notes |
| --- | --- |
| Set BL1 main stack limit | Establishes the stack limit used by BL1 main. |
| Initialize OTP abstraction | Loads lifecycle-backed OTP configuration and active key data. |
| Configure clocks | Updates the system clock view used by BL1 main. |
| Initialize Caliptra | Runs when Caliptra support is present and available. |
| Initialize NV counters | Maps ROM NV counters to their backing storage. |
| Configure ATU/MPU attributes | Applies ATU window MPU attributes when required. |
| Initialize ATU drivers | Initializes root-domain and LSIO ATU access when present. |
| Initialize logging | Runs only when logging is enabled. |
| Initialize flash driver | Prepares the flash access path used by image loading. |

Post-initialization later applies SKU SE-DEV overrides and optional
subplatform hooks.

## Crypto and KMU initialization

BL1 main initializes the ROM cryptographic environment:

* sets the BL1 random noise-source configuration,
* sets SP800-90B continuous health test thresholds,
* initializes PSA crypto,
* generates random data for the LFSR delay seed,
* optionally runs ROM boot self-tests,
* generates a KMU PRBG seed,
* initializes KMU with that PRBG seed,
* creates and exports the CC3XX PKA SRAM encryption key.

## Provisioning phase

After crypto setup and SoC UID generation handling, BL1 main checks whether
provisioning is required.

Provisioning is required by the common code when:

* lifecycle state is CM,
* flash is not ready,
* lifecycle state is DM and `RSE_BOOT_IN_DM_LCS` is not enabled,
* or, when DCSU provisioning communication is enabled, a runtime-staged
  provisioning message is valid for the current lifecycle state.

If provisioning is required, BL1 main runs the provisioning path. Successful
provisioning ends with a system reset. Normal image boot therefore happens on a
later boot after provisioning state has changed or a provisioning message is no
longer required.

## Image boot loop

The normal image boot path is implemented by the loop in `bl1_main/main.c`.

![BL1 main boot loop](../diagrams/bl1_main_boot_loop.png){ height=90% }

1. Select an image ID.
2. Attempt to boot the selected image.
3. If image boot fails, report the error.
4. If the error is recoverable by rollback, request the rollback image,
   invalidate the image binding key when image binding is enabled, invalidate
   image decryption keys, and retry with the rollback image.
5. If the first error is not recoverable by rollback, or if the rollback retry
   fails, initiate recovery mode through provisioning.
6. Repeat until an image validates or recovery/error handling stops execution.

For each image attempt, BL1 main runs platform pre-load hooks, reads the
candidate image load address from the protected-values area before
authentication, runs structural protected-value checks, and then follows the
build-specific image validation path.

## Successful image handoff

After a successful image validation, BL1 main runs post-load handling, prepares
the remaining boot keys, invalidates keys that must not survive handoff, and
starts the validated image.

## ROM execute-never handoff

Before BL1 main jumps to the next image, it:

* frees PSA crypto state,
* finishes SAM handling,
* uninitializes flash,
* optionally uninitializes logging,
* adds a randomized delay,
* programs the MPU so ROM is read-only privileged and execute-never,
* restores MSPLIM to the reset value,
* sets MSP from the next image vector table,
* branches to the next image reset handler.

The ROM execute-never setup is programmed directly through MPU registers rather
than through the MPU driver, because this code must still run correctly while
removing executable access to ROM.

## Error behavior

For fatal boot errors, the common implementation reports the error code and
loops forever.

Recoverable image-validation failures are treated differently at first: BL1
main tries rollback/retry and then recovery-mode provisioning before entering
fatal error handling. Non-recoverable image failures skip rollback and go
directly to recovery-mode provisioning.
