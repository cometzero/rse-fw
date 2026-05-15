# BL1 patch format and validation

This page describes the BL1 main patching model implemented by BL1 loader.
Patching is part of the BL1 loader trust boundary because the loader applies
patch bytes to the VM0 copy of BL1 main before validating and jumping to it.

## When patching runs

BL1 loader applies OTP BL1 patches only in the non-CM BL1 main preparation path.
The lifecycle split is summarized in
[BL1 main preparation](02_bl1_loader.md#bl1-main-preparation) and
[BL1 loader lifecycle behavior](08_lifecycle_and_secure_state.md#bl1-loader-lifecycle-behavior);
this page focuses on the OTP patch area, record stream, and validation checks
used when patching is enabled.

If `patch_size` is zero, the loader treats this as "no patches". It still
verifies the VM0 BL1 main image against the non-CM expected hash from the OTP
BL1 patch area.

## OTP patch area

The patch area is described by `bl1_patch_area_info` in the OTP header. The
area itself has this source layout:

```c
struct rse_otp_bl1_patch_area_t {
    uint32_t zero_count;
    uint32_t patch_size;
    uint32_t patch_version;
    uint8_t bl1_main_hash[RSE_OTP_CONFIG_BL1_MAIN_HASH_SIZE];
    uint8_t patch_data[RSE_OTP_BL1_PATCH_MAX_SIZE];
};
```

The common RSE default configurations set `RSE_OTP_BL1_PATCH_MAX_SIZE` to
`0x100`. The hash size follows `RSE_OTP_CONFIG_BL1_MAIN_HASH_ALG`; the default
configuration is 384-bit, so the expected hash is SHA-384 sized unless a
platform configuration overrides that ROM-visible setting.

The loader checks `ZC_OTP_BL1_PATCH_AREA` before parsing the area. That
zero-count region starts after the `zero_count` field and spans the rest of the
configured BL1 patch area. The area-info pointer must also be valid before the
loader uses the patch area.

## Patch record stream

Patch records are stored consecutively inside `patch_data`. There is no record
count; the loader consumes records until the cursor reaches `patch_size`.

Each record has an 8-byte header followed by `size` bytes of payload:

| Field | Size | Meaning |
| --- | --- | --- |
| `offset` | 4 bytes | Byte offset from `BL1_MAIN_CODE_START` in the VM0 BL1 main image. |
| `size` | 4 bytes | Number of patch bytes to copy. |
| `data` | `size` bytes | Replacement bytes copied into `BL1_MAIN_CODE_START + offset`. |

The implementation copies the header into:

```c
struct rse_bl1_patch_t {
    uint32_t offset;
    uint32_t size;
    uint8_t data[];
};
```

The record payload is copied directly from OTP-backed `patch_data` into the
already-copied BL1 main image in VM0.

## Validation order

The non-CM BL1 main preparation path is:

| Step | Check or action | Failure path |
| --- | --- | --- |
| 1 | Copy `BL1_MAIN_ROM_SIZE` bytes from `BL1_MAIN_ROM_ADDR` to `BL1_MAIN_CODE_START`. | `TFM_PLAT_ERR_BL1_LOADER_IMAGE_TOO_LARGE` if the ROM image does not fit in the VM0 BL1 main region. |
| 2 | Load `bl1_patch_area_info` from the OTP header and check `ZC_OTP_BL1_PATCH_AREA`. | `TFM_PLAT_ERR_BL1_LOADER_PATCH_ZERO_COUNT_CHECK_FAILED` if the zero-count check fails. |
| 3 | Validate that the BL1 patch area pointer is valid. | `TFM_PLAT_ERR_BL1_LOADER_PATCH_AREA_INFO_INVALID`. |
| 4 | Read `patch_size`. A zero value means no patch records. | Success for this step; hash verification still runs later. |
| 5 | Reject `patch_size` values larger than the patch-data capacity. | `TFM_PLAT_ERR_BL1_LOADER_PATCH_SIZE_TOO_LARGE`. |
| 6 | For each record, require a complete 8-byte header inside `patch_size`. | `TFM_PLAT_ERR_BL1_LOADER_PATCH_HEADER_TRUNCATED`. |
| 7 | Reject records with `size == 0`. | `TFM_PLAT_ERR_BL1_LOADER_PATCH_SIZE_ZERO`. |
| 8 | Reject records whose offset or size lies outside `BL1_MAIN_ROM_SIZE`, or whose `offset + size` exceeds `BL1_MAIN_ROM_SIZE`. | `TFM_PLAT_ERR_BL1_LOADER_PATCH_OUT_OF_RANGE`. |
| 9 | Require the record payload to be fully present inside `patch_size`. | `TFM_PLAT_ERR_BL1_LOADER_PATCH_DATA_TRUNCATED`. |
| 10 | Copy the payload into `BL1_MAIN_CODE_START + offset`. | No additional per-record authentication is performed at this step. |
| 11 | Hash the entire VM0 BL1 main image over `BL1_MAIN_ROM_SIZE`. | `TFM_PLAT_ERR_BL1_LOADER_HASH_COMPUTE_FAILED` or `TFM_PLAT_ERR_BL1_LOADER_HASH_SIZE_MISMATCH`. |
| 12 | Read the expected non-CM hash from the `bl1_main_hash` field in the OTP patch area. | `TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_AREA_INFO_INVALID`, `TFM_PLAT_ERR_BL1_LOADER_HASH_TOO_LARGE`, or `TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_READ_FAILED`. |
| 13 | Compare the computed and expected hashes. | `TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_SIZE_MISMATCH` or `TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_MISMATCH`. |
| 14 | Store the computed BL1 main hash and OTP `patch_version` in persistent data. | The loader proceeds only after successful verification. |

In CM, the same hash-computation path runs, but the expected hash is the
ROM-embedded `bl1_main_hash_rom`, and patch zero-count checking, OTP patch
parsing, and OTP patch-version recording are skipped.

## Hash area selection

For non-CM boots, the loader derives a small area-info record for only the
`bl1_main_hash` member inside the BL1 patch area. The derived record is treated
as invalid if:

* the BL1 patch area-info pointer is invalid,
* the configured BL1 patch area is too small to contain the `bl1_main_hash`
  member.

The loader validates the derived area-info before reading the expected hash
from OTP.

## Persistent data output

After BL1 main verification succeeds, BL1 loader writes:

| Persistent field | CM value | Non-CM value |
| --- | --- | --- |
| `RSE_PERSISTENT_DATA->bl1_data.bl1_main_hash` | Hash of the copied BL1 main image. | Hash of the copied and patched BL1 main image. |
| `RSE_PERSISTENT_DATA->bl1_data.bl1_main_patch_version` | `0`. | OTP `patch_version`. |

BL1 main later uses the stored hash as the BL1 main measured-boot value. It
uses the low byte of `bl1_main_patch_version` as the BL1 main measurement
revision, then clears the persistent patch-version field.

## Security properties

The loader does not authenticate each individual patch record before copying
the bytes into VM0. The effective integrity check is over the final BL1 main
image after all patches have been applied. Therefore, a non-CM patch is trusted
only if all of these conditions hold:

* the OTP patch area metadata is valid,
* the OTP patch zero-count check passes,
* every patch record is structurally valid and stays inside the BL1 main image,
* the final VM0 BL1 main image hash matches the expected hash stored in OTP.
