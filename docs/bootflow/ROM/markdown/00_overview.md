# RSE ROM design and implementation

This topic set documents what the RSE ROM does, as implemented by the current
split BL1 code. It is intended to answer the design-review question: "what
exactly does the ROM do from reset until it hands execution to the next boot
stage?"

## Scope

The RSE ROM boot path is split into two software stages:

| Stage | Main source | Execution role |
| --- | --- | --- |
| BL1 loader | `bl1/bl1_loader/main.c` | Immutable first-stage ROM. It performs early platform setup, prepares BL1 main, verifies the resulting BL1 main image, records the BL1 main measurement material, and jumps to BL1 main. |
| BL1 main | `bl1/bl1_main/main.c` | Main ROM boot stage. It initializes the remaining platform state, handles provisioning when required, validates and optionally decrypts or binds the next image, records boot measurements, prepares keys, and jumps to BL2 or runtime firmware. |

## Existing documentation inputs

The existing documents remain useful but are not yet a complete ROM behavior
guide:

* `docs/bootflow/BL1/markdown/bl1.md` describes the split BL1 model and the
  intended loader/main responsibilities.
* `docs/cryptography/markdown/BL1.md` describes BL1 cryptographic usage, but
  still uses some older BL1_1/BL1_2 terminology.
* `docs/security/markdown/rse_insecure_state.md` describes secure-boot policy
  interactions with insecure-state handling.
* `docs/bootflow/Runtime/markdown/rse_centric_boot.md` describes later
  bootflow behavior after ROM handoff.

## Topic map

This initial topic set is organized around the execution path:

* [ROM execution flow](01_execution_flow.md)
* [BL1 loader](02_bl1_loader.md)
* [BL1 main](03_bl1_main.md)
* [BL1 patch format and validation](04_bl1_patch_format_and_validation.md)
* [Secure boot and images](05_secure_boot_and_images.md)
* [ROM cryptography](06_rom_cryptography.md)
* [Key derivation and boot-state context](07_key_derivation_and_boot_state.md)
* [Lifecycle and secure state](08_lifecycle_and_secure_state.md)
* [Memory map and runtime layout](09_memory_map_and_runtime_layout.md)
* [Provisioning](10_provisioning.md)
* [OTP and persistent data](11_otp_and_persistent_data.md)
* [Provisioning message layout and execution](12_provisioning_message_layout_and_execution.md)
* [Error codes and postcodes](13_error_codes_and_postcodes.md)
