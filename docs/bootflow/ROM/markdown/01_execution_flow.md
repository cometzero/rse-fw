# ROM execution flow

This section gives the end-to-end ROM control flow. More detailed behavior is
split into the BL1 loader, BL1 main, secure boot, provisioning, and
cryptography topics.

## High-level flow

![ROM execution flow](../diagrams/rom_execution_flow.png){ height=90% }

This diagram starts at CPU-executed ROM code. A hardware/DMA-only ROM DMA ICS
phase can run before BL1 loader and releases `CPUWAIT` before the BL1 loader
reset path starts.

## BL1 loader lifecycle split

BL1 loader always copies BL1 main from ROM into VM0. The behavior then splits on
the lifecycle state read from LCM:

| Lifecycle state | BL1 main preparation |
| --- | --- |
| CM | Verify the copied BL1 main image against the hash compiled into ROM. No OTP patch application is performed in this path. |
| Non-CM | Check the OTP BL1 patch zero-count region, apply each valid patch record into the VM0 BL1 main image, read the expected BL1 main hash from OTP, and verify the patched image. |

After verification, BL1 loader writes the computed BL1 main hash and the
non-CM patch version into persistent data. BL1 main later uses this data as the
BL1 main boot measurement input.

## BL1 main boot loop

BL1 main has a provisioning phase followed by an image boot loop.

Provisioning is checked before normal image boot. If provisioning is required
and successfully handled, BL1 main requests a system reset instead of
continuing directly to image boot.

If provisioning is not required, BL1 main attempts to boot the selected image.
If validation fails with a recoverable image error, BL1 main invalidates
transient image keys before retrying with the rollback image. If the first
failure is not recoverable by rollback, or if the rollback retry also fails,
BL1 main asks the platform recovery path to perform provisioning.

## Handoff behavior

While handoff, both ROM stages:

* set the Main Stack Pointer from the next image vector table,
* clear the Main Stack Pointer Limit where required,
* clear general-purpose registers in the assembly jump helper,
* branch to the next image reset handler.

BL1 main performs additional teardown before the final jump:

* frees PSA crypto state,
* finishes SAM handling,
* uninitializes the flash driver,
* optionally uninitializes logging,
* adds a randomized delay,
* marks ROM as execute-never through the MPU,
* jumps to the next image reset handler.

## Failure behavior

BL1 loader failures enter a local infinite-loop panic after reporting fatal
error codes where available. BL1 main failures enter the platform boot error
state, which reports the error code and loops.

For recoverable next-image validation failures, BL1 main first tries the
rollback/retry path. Non-recoverable image failures skip rollback. Both paths
request recovery-mode provisioning before entering the fatal error state if
recovery cannot complete.
