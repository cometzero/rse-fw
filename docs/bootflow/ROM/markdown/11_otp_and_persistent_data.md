# OTP and persistent data

The ROM uses OTP for lifecycle-backed configuration, provisioning state, keys,
security counters, patch data, and device status. It uses persistent SRAM to
carry selected ROM state across warm resets and across the BL1 loader to BL1
main boundary.

## OTP access model

The common OTP layout is described by `rse_otp_layout.h`. The direct OTP base
used by the RSE common code is `OTP_BASE_S`, defined as an offset from the LCM
base.

The OTP header contains area descriptors for the main OTP regions:

* CM area,
* BL1 patch area,
* DM area,
* dynamic area,
* SoC area.

Each area descriptor is an offset/size pair. The common pointer helpers treat
an area as valid only when both offset and size are non-zero.

The BL1 main OTP setup path:

* initializes LCM,
* reads lifecycle state,
* loads area descriptors,
* checks area descriptor zero counts,
* checks selected OTP areas for tampering,
* sets up active ROTPK information,
* sets up NV counter mappings,
* checks LFT/KRTL counters when enabled and applicable.

## OTP header fields used by ROM

| Field or area | ROM use |
| --- | --- |
| `cm_area_info` | Locates CM provisioning data, CM policies, CM secret keys, COD data, and CM ROTPK areas. |
| `bl1_patch_area_info` | Locates the BL1 patch area used by BL1 loader outside CM. |
| `dm_area_info` | Locates DM provisioning data, DM policies, DM secret keys, and DM ROTPK areas. |
| `dynamic_area_info` | Locates dynamic counters such as ROTPK revocation and NV counter banks. |
| `soc_area_info` or header SoC ID area | Locates SoC unique ID, family ID, and ECID fields when configured. |
| `device_status` | Holds the latched device-status code; the current common update helper persists the RSE-debug-opened code. |
| `secure_boot_properties` | When present, controls secure boot enable policy used for test ROTPK selection. |
| `dma_ics` | Holds DMA initialization command stream data. |
| debug override and high-value DCU mask fields | Used by debug handling when those features are configured. |

## BL1 patch area

The BL1 patch area contains:

* zero count,
* patch size,
* patch version,
* non-CM expected BL1 main hash,
* patch data.

BL1 loader uses this area only outside CM lifecycle state. It checks the BL1
patch zero-count region, applies patch records to the VM0 copy of BL1 main,
then hashes the resulting BL1 main image and compares it with the expected hash
from this area.

BL1 loader records the patch version in persistent data only for non-CM boots.
CM boots record patch version 0. The record format and loader validation order
are described in
[BL1 patch format and validation](04_bl1_patch_format_and_validation.md).

## ROTPK areas

CM and DM OTP areas each contain one or more ROTPK area records. Each active
ROTPK area contains:

* zero count,
* policy word,
* configured ROTPK entries.

OTP setup selects the active CM and DM ROTPK area using the dynamic ROTPK
revocation counters. It then checks each active ROTPK area's zero count.

The active ROTPK areas are copied into `RSE_PERSISTENT_DATA->rotpk_data`.
Subsequent BL1 key reads use the persistent copy through `P_RSE_OTP_CM_ROTPK`
and `P_RSE_OTP_DM_ROTPK`. This avoids repeated direct OTP reads and also allows
test ROTPK stubs to be substituted when the secure boot policy selects test
ROTPKs.

BL1 image validation maps BL1 key IDs to CM and, when configured, DM BL1 ROTPK
slots. It reads the ROTPK value, key type, key policy, and hash algorithm
through the BL1 OTP abstraction.

## NV counters

ROM NV counters are backed by OTP. The current NV-counter initialization path
has no setup work, while OTP setup maps configured NV counter banks into the OTP
element ID table.

NV-counter reads map a logical NV counter to an OTP element and then read its
value from OTP. Depending on OTP programming model:

* bit-programmable OTP counters count programmed bits,
* word-programmed OTP counters count words equal to `OTP_COUNTER_MAGIC`.

NV-counter writes store the requested counter representation into OTP. If the
requested value exceeds the backing OTP capacity, the code reports the
security-counter-exceeded device-status code, reports a fatal platform error,
and returns an error.

BL1 main uses NV counters for image security counter validation.

## SoC UID

When a SoC ID area is configured, ROM supports:

* checking whether the SoC UID has already been generated,
* generating a random SoC UID with PSA random,
* writing the SoC UID to OTP through LCM,
* locking the SoC UID by writing or checking its zero-count field,
* deferring SoC UID generation across reset through persistent data.

The DCSU SoC UID generation command stages generation for the next boot rather
than generating the UID inline. When the request is accepted, ROM records a
retained request, enables secure provisioning when needed, and resets the
device. On the next boot, before provisioning, BL1 main checks the retained
request state. If generation is still needed, it requires secure provisioning
mode and then generates and locks the OTP SoC UID. If no request is pending, or
the UID has already been generated, boot continues without generating a new UID.

Image boot also uses SoC UID:

* protected image metadata carries an expected SoC UID,
* BL1 main checks the image SoC UID against OTP as part of protected-value
  validation,
* insecure zero-key images must be SoC-UID-bound when SoC UID support exists.

## Device status

The OTP `device_status` field is used for:

* latched device-status code bits `[31:17]`,
* reserved bits `[16:0]`.

The current common device-status update path persists
`RSE_DEBUG_HAS_BEEN_OPENED_AT_LEAST_ONCE` and returns success without writing
other device-status codes. BL1 loader and BL1 main OTP setup do not reject boot
solely because `device_status[31:17]` is non-zero in the current code.

When early debug handling opens new RSE debug compared with the default DCU
vector, the common code records `RSE_DEBUG_HAS_BEEN_OPENED_AT_LEAST_ONCE` in
`device_status`. The attestation lifecycle helper treats that recorded code as
recoverable PSA RoT debug when lifecycle state is SE.

## Persistent data

Persistent data is stored at `PERSISTENT_DATA_BASE` and described by
`struct rse_persistent_data`. The implementation asserts that the structure fits
inside the reserved persistent data region and that the reserved region is 1 KiB
aligned.

When the persistent-data initialized flag is not set, ROM clears the structure,
sets the last-boot debug code to `LAST_BOOT_DEBUG_CODE_BLOCK_CERT_DEBUG`, and
marks persistent data initialized.

The ROM-owned `bl1_data` portion contains:

| Field | ROM use |
| --- | --- |
| `provisioning_blob_buf` and size | Runtime-staged provisioning message pointer and size. |
| `bl1_main_hash` | Verified BL1 main hash written by BL1 loader and consumed by BL1 main measured boot. |
| `bl1_main_patch_version` | BL1 main patch version written by BL1 loader and consumed by BL1 main measured boot. |
| `lfsr_delay_state` | Randomized delay state carried across ROM stages or resets. |
| `provisioning_staging_status` | Tracks whether no message, BL1-main-staged message, runtime-staged message, DM chained blob, or plain-data blob is present. |
| `debug_request` | Pending certified debug vector, MAC tag, and cookie used by debug request handling after reset. |
| `soc_uid_generation_request_cookie` | Defers SoC UID generation across the reset into secure provisioning mode. |
| COD reply fields | Retain chip output data reply information when COD support is enabled. |

The shared portion also contains boot measurement storage and runtime-to-boot
data. BL1 main clears the shared measurement data area before recording current
boot measurements.

## Measurement data

BL1 loader writes the verified BL1 main hash and patch version into persistent
data. BL1 main then records the BL1 main measurement when measured boot is
enabled.

The BL1 main measurement metadata uses:

* software type `BL1M`,
* configured measurement hash algorithm,
* BL1 main version major/minor from build configuration,
* BL1 main patch version as the measurement revision.

BL1 main records the next-image measurement after image validation, and records
signer or countersigner metadata from accepted ROTPKs.

## Documentation gap

This page describes the data used by the ROM implementation. Product owners
still need to check product-specific OTP fields and persistent-data requirements
for each supported RSE100, RSE1.5, and RSE1.6 configuration.
