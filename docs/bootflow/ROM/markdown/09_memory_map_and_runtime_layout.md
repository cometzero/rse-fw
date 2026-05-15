# Memory map and runtime layout

This page describes the ROM-visible memory layout used by BL1 loader and BL1
main. The common definitions are in `region_defs.h` and
`rse_memory_sizes_common.h`; subplatforms can override several sizes.

The supported ROM boot flow is RAM-loaded. BL1 loader copies BL1 main into VM0
before execution, and later boot stages load secure and non-secure code into the
VM layout.

## Layout overview

The following diagram is a conceptual view of the memory regions used during
ROM boot. It shows ownership and validation boundaries, not physical adjacency
between memory technologies.

![ROM runtime memory layout](../diagrams/rom_runtime_memory_layout.png){ height=90% }

## Memory sizing inputs

The exact sizes are resolved by platform configuration at build time. The ROM
layout is driven by the following macros in the common memory headers and any
subplatform memory-size overrides:

| Region or allocation | Definition | Notes |
| --- | --- | --- |
| ROM | `ROM_SIZE` | Platform ROM window. |
| ROM DMA ICS | `ROM_DMA_ICS_SIZE` | Placed at the top of ROM. |
| VM0 | `VM0_SIZE` | Volatile-memory window used for BL1 main and next-image loading. |
| VM1 | `VM1_SIZE` | Usually derived from `VM0_SIZE` unless overridden. |
| Retained top of VM1 | `RETAINED_RAM_SIZE` | Retained region at the top of VM1. |
| BL1 loader ROM code | `ROM_BL1_LOADER_CODE_SIZE` | Loader code budget in ROM. |
| BL1 main ROM source | `ROM_BL1_MAIN_CODE_SIZE` | Usually derived from the ROM window after DMA ICS and loader code. |
| BL1 loader data | `BL1_LOADER_DATA_SIZE` | Loader DTCM data reservation. |
| BL1 main VM0 reservation | `BL1_MAIN_RESERVED_SIZE` | VM0 reservation copied and used by BL1 main. |
| BL1 main DTCM data | `BL1_MAIN_DATA_REGION_SIZE` | BL1 main DTCM data reservation. |
| Persistent data | `PERSISTENT_DATA_SIZE` | Retained persistent-data allocation. |
| Shared boot measurements | `SHARED_BOOT_MEASUREMENT_SIZE` | Inside persistent data. |
| Runtime-to-boot shared data | `RUNTIME_SERVICE_TO_BOOT_SHARED_REGION_SIZE` | Inside persistent data. |
| Provisioning bundle values | `PROVISIONING_BUNDLE_VALUES_SIZE` | Starts at `DTCM_BASE_S`. |
| Provisioning bundle code | `PROVISIONING_BUNDLE_CODE_SIZE` | Derived from `ITCM_SIZE`; starts at `ITCM_BASE_S`. |
| Provisioning bundle data | `PROVISIONING_BUNDLE_DATA_SIZE` | Starts at `VM1_BASE_S`. |
| Runtime provisioning message | `RUNTIME_PROVISIONING_MESSAGE_MAX_SIZE` | Runtime provisioning message buffer. |
| OTP emulation SRAM | `RSE_OTP_EMULATION_SRAM_SIZE` | Non-zero only when OTP emulation in SRAM is enabled. |

## ROM image packing and DMA ICS

The combined ROM image contains the BL1 code images and a ROM-resident DMA
initialization command stream:

| ROM window | Addressing | Use |
| --- | --- | --- |
| BL1 loader code | Starts at `ROM_BASE_S` and has size `ROM_BL1_LOADER_CODE_SIZE` | Reset entry and immutable loader code. |
| BL1 main ROM source | Starts at `BL1_MAIN_ROM_ADDR` and has size `ROM_BL1_MAIN_CODE_SIZE` | Source copied into VM0 and hashed by BL1 loader. |
| ROM DMA ICS | Starts at `ROM_BASE_S + ROM_SIZE - ROM_DMA_ICS_SIZE` and has size `ROM_DMA_ICS_SIZE` | ROM-resident DMA initialization command stream; the build places `rom_dma_ics.bin` here. |

The ROM DMA ICS is separate from the OTP `dma_ics` field. The ROM command
stream includes the loader for the OTP DMA ICS, while the OTP field carries the
provisioned command stream used for lifecycle-dependent hardware setup.

On reset, the ROM DMA ICS runs before BL1 loader while the CPU is still held in
`CPUWAIT`. The ROM DMA ICS can load and validate the OTP DMA ICS, then its
final program releases `CPUWAIT` so the CPU starts BL1 loader.

BL1 loader startup assumes the DMA ICS path may have left DMA channels active,
so it stops and clears the channels before using DMA for ROM-owned memory
erasure.

## BL1 loader placement

BL1 loader is linked as immutable ROM code:

| Item | Macro |
| --- | --- |
| BL1 loader code start | `BL1_LOADER_CODE_START` |
| BL1 loader code size | `BL1_LOADER_CODE_SIZE` |
| BL1 loader code limit | `BL1_LOADER_CODE_LIMIT` |
| BL1 loader data start | `BL1_LOADER_DATA_START` |
| BL1 loader data size | `BL1_LOADER_DATA_SIZE` |
| BL1 loader data limit | `BL1_LOADER_DATA_LIMIT` |

`bl1_loader.ld` links code into `FLASH`, whose origin is
`BL1_LOADER_CODE_START`, and data/stack into `RAM`, whose origin is
`BL1_LOADER_DATA_START`.

The default layout places BL1 loader data at the top of DTCM. The lower DTCM
region is shared with provisioning bundle values and BL1 main data at later
stages.

## BL1 main ROM and VM0 placement

BL1 main has two relevant locations:

| Item | Macro | Meaning |
| --- | --- | --- |
| BL1 main ROM address | `BL1_MAIN_ROM_ADDR` | Source address in ROM, immediately after BL1 loader code and before the ROM DMA ICS window. |
| BL1 main ROM size | `BL1_MAIN_ROM_SIZE` | Number of bytes copied and hashed by BL1 loader; excludes ROM DMA ICS. |
| BL1 main VM0 start | `BL1_MAIN_CODE_START` | Destination address and execution base in VM0. |
| BL1 main VM0 size | `BL1_MAIN_CODE_SIZE` | Reserved execution window. |
| BL1 main VM0 limit | `BL1_MAIN_CODE_LIMIT` | End of reserved execution window. |
| BL1 main data start | `BL1_MAIN_DATA_START` | DTCM data region after provisioning bundle values. |
| BL1 main data size | `BL1_MAIN_DATA_SIZE` | BL1 main DTCM data allocation. |

BL1 loader rejects a BL1 main image when `BL1_MAIN_ROM_SIZE` is larger than
`BL1_MAIN_CODE_SIZE`. It then copies `BL1_MAIN_ROM_SIZE` bytes from
`BL1_MAIN_ROM_ADDR` to `BL1_MAIN_CODE_START`, applies OTP patches outside CM,
hashes the VM0 image, and jumps to the vector table at `BL1_MAIN_CODE_START`.

## VM erase and retained RAM

BL1 loader startup enables TRAM, fills DTCM with an RNG-derived pattern, clears
ITCM, and starts a DMA erase of VM0/VM1.

The VM erase size depends on whether persistent data was already initialized:

| Persistent data initialized? | VM erase behavior |
| --- | --- |
| No | Erase VM0 plus VM1. |
| Yes | Erase VM0 plus VM1 except the top `RETAINED_RAM_SIZE` bytes. |

BL1 loader later waits for all startup DMA erase channels to finish before it
uses VM0/VM1 and enables caches.

The retained top of VM1 holds data that must survive reset, including
persistent data and, when configured, provisioning message state and OTP
emulation SRAM.

## Persistent data and OTP emulation

The top of VM1 is divided from high address downward:

| Item | Macro |
| --- | --- |
| OTP emulation SRAM | `RSE_OTP_EMULATION_SRAM_START` to `RSE_OTP_EMULATION_SRAM_LIMIT` |
| Persistent data | `PERSISTENT_DATA_BASE` to `PERSISTENT_DATA_LIMIT` |

When OTP emulation is not enabled, the OTP emulation SRAM size is zero and
persistent data sits at the top of the retained VM1 region.

Persistent data contains:

* ROM-private BL1 data,
* shared boot measurement data,
* runtime-to-boot shared data,
* active ROTPK data copied from OTP or test stubs,
* optional subplatform persistent data.

BL1 main clears the shared boot measurement area before recording current boot
measurements. Runtime-to-boot shared data is a TLV area in persistent data and
is protected by per-entry CRC checks.

## Provisioning layout

Provisioning uses ITCM, DTCM, and VM1:

| Item | Macro | Region |
| --- | --- | --- |
| Provisioning bundle code | `PROVISIONING_BUNDLE_CODE_START`, `PROVISIONING_BUNDLE_CODE_SIZE` | ITCM |
| Provisioning bundle values | `PROVISIONING_BUNDLE_VALUES_START`, `PROVISIONING_BUNDLE_VALUES_SIZE` | DTCM |
| Provisioning bundle data | `PROVISIONING_BUNDLE_DATA_START`, `PROVISIONING_BUNDLE_DATA_SIZE` | VM1 |
| Provisioning message | `PROVISIONING_MESSAGE_START`, `RSE_PROVISIONING_MESSAGE_MAX_SIZE` | VM1 below retained areas |
| Runtime provisioning message | `RUNTIME_PROVISIONING_MESSAGE_START`, `RUNTIME_PROVISIONING_MESSAGE_MAX_SIZE` | VM1 below persistent/OTP emulation areas |
| ML-DSA working data, when enabled | `MLDSA_DATA_START`, `MLDSA_DATA_SIZE` | VM1 below the retained area; also the next-image load upper bound when ML-DSA is enabled |

The common layout has compile-time checks to ensure provisioning data, retained
RAM, OTP emulation SRAM, persistent data, and optional ML-DSA data fit in VM1.

## Next-image load window

BL1 main reads a candidate load address before authentication and checks that
the requested image range fits in the loadable SRAM window. The load address is
authenticated later as part of the signed protected values.

The load-window check uses:

* `loadable_sram_start = BL1_MAIN_CODE_START + BL1_MAIN_CODE_SIZE`,
* `loadable_sram_end = MLDSA_DATA_START` when
  `TFM_BL1_MAIN_ENABLE_MLDSA` is enabled, otherwise
  `PERSISTENT_DATA_BASE`,
* `image_size = BL1_MAIN_HEADER_SIZE + BL1_MAIN_LOAD_CODE_SIZE`.

The image is rejected if:

* `image_load_addr + image_size` overflows,
* `image_load_addr` is below `loadable_sram_start`,
* `image_load_addr + image_size` is above `loadable_sram_end`.

This means the next image must fit in the half-open range
`[loadable_sram_start, loadable_sram_end)`. The lower side of the window is the
BL1 main execution area. The upper side is the ML-DSA working area when ML-DSA
is enabled, or the persistent-data and OTP-emulation area at the top of VM1
otherwise.

The image payload address handed to the next stage is inside the copied image
container at `protected_values.encrypted_data.data`.

## Next-stage placement

Most RSE platform configurations are expected to omit BL2 and have BL1 main
handoff directly to runtime firmware. In those builds, the BL1 main image layout
maps to the secure runtime image:

| Macro | Meaning |
| --- | --- |
| `S_CODE_START` | Secure image code start. |
| `S_CODE_SIZE` | Secure image code size. |
| `S_DATA_START` | Secure runtime data start. |
| `S_DATA_SIZE` | Secure runtime data size after accounting for code, NS image/data, persistent data, OTP emulation, and runtime provisioning message space. |

When `BL2` is enabled for a platform-specific boot flow, the same BL1 main
load-image macros map to the BL2 region:

| Macro | Meaning |
| --- | --- |
| `BL2_IMAGE_START` | Start of the BL2 image container. |
| `BL2_CODE_START` | BL2 image start plus the BL1 main image header. |
| `BL2_CODE_SIZE` | Loadable BL2 code size. |

Secure and non-secure code are RAM-loaded into the VM layout described above.
