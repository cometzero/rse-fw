# Error codes and postcodes

This page summarizes the ROM-visible error and progress reporting used by BL1
loader and BL1 main. The source of truth for names and ordering remains
`platform_error_codes.h` and `rse_postcodes.h`.

## Reporting registers

When `RSE_ENABLE_DCSU_PROVISIONING_COMMS` is enabled:

| Reporting operation | Register field |
| --- | --- |
| Major postcode update | Major postcode bits in `DCSU_BOOT_INFO`. |
| Minor postcode update | Minor postcode bits in `DCSU_BOOT_INFO`. |
| Error-code report | Latest BL1 error in `DCSU_SW_DEFINED1`. |

The major/minor bit positions and encoded major values are platform
configuration. The active platform's `rse_postcode_values.h` provides the
`RSE_POSTCODE_MAJ_*`, `RSE_POSTCODE_MIN_*`, and `RSE_MAJOR_POSTCODE_*`
definitions used by `rse_postcodes.h`.

## Reporting path

The following diagram separates the ROM reporting channels: progress postcodes,
latest-error reporting, and provisioning-message status reports. Fatal paths and
image retry/recovery paths feed the latest-error channel.

![Error and postcode reporting](../diagrams/error_postcode_reporting.png){ height=90% }

## Postcode definitions

Major postcode values are platform-specific and can change independently of the
common ROM flow.
Minor postcodes are fine-grained milestones within the active major postcode.
The complete minor postcode enum is intentionally not duplicated here; use
`rse_postcodes.h` as the source of truth for the current set and ordering.

## BL1 loader error codes

BL1 loader-specific platform errors used by the current loader flow are:

| Error | Meaning in loader flow |
| --- | --- |
| `TFM_PLAT_ERR_BL1_LOADER_PATCH_AREA_INFO_INVALID` | OTP BL1 patch area metadata or pointer is invalid. |
| `TFM_PLAT_ERR_BL1_LOADER_PATCH_SIZE_TOO_LARGE` | OTP `patch_size` exceeds the configured patch-data capacity. |
| `TFM_PLAT_ERR_BL1_LOADER_PATCH_HEADER_TRUNCATED` | A patch record header does not fit inside `patch_size`. |
| `TFM_PLAT_ERR_BL1_LOADER_PATCH_SIZE_ZERO` | A patch record has zero payload size. |
| `TFM_PLAT_ERR_BL1_LOADER_PATCH_OUT_OF_RANGE` | A patch offset or payload range lies outside BL1 main. |
| `TFM_PLAT_ERR_BL1_LOADER_PATCH_DATA_TRUNCATED` | A patch payload does not fit inside `patch_size`. |
| `TFM_PLAT_ERR_BL1_LOADER_CM_HASH_REFERENCE_SIZE_MISMATCH` | CM expected hash size differs from computed hash size. |
| `TFM_PLAT_ERR_BL1_LOADER_CM_HASH_MISMATCH` | CM expected hash differs from computed hash. |
| `TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_AREA_INFO_INVALID` | Derived OTP non-CM BL1 main hash area is invalid. |
| `TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_READ_FAILED` | OTP read of the non-CM BL1 main hash failed. |
| `TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_SIZE_MISMATCH` | Non-CM expected hash size differs from computed hash size. |
| `TFM_PLAT_ERR_BL1_LOADER_NON_CM_HASH_MISMATCH` | Non-CM expected hash differs from computed hash. |
| `TFM_PLAT_ERR_BL1_LOADER_CRYPTO_INIT_FAILED` | PSA crypto initialization failed. |
| `TFM_PLAT_ERR_BL1_LOADER_HASH_COMPUTE_FAILED` | Hash computation over VM0 BL1 main failed. |
| `TFM_PLAT_ERR_BL1_LOADER_HASH_SIZE_MISMATCH` | PSA hash output size differs from the configured BL1 main hash buffer. |
| `TFM_PLAT_ERR_BL1_LOADER_HASH_TOO_LARGE` | OTP expected-hash size exceeds loader scratch space. |
| `TFM_PLAT_ERR_BL1_LOADER_IMAGE_TOO_LARGE` | BL1 main ROM image size exceeds the reserved VM0 execution region. |
| `TFM_PLAT_ERR_BL1_LOADER_PATCH_ZERO_COUNT_CHECK_FAILED` | OTP BL1 patch zero-count validation failed. |
| `TFM_PLAT_ERR_BL1_LOADER_LCM_INIT_FAILED` | LCM initialization failed. |
| `TFM_PLAT_ERR_BL1_LOADER_DEBUG_INIT_FAILED` | Early debug initialization failed. |
| `TFM_PLAT_ERR_BL1_LOADER_TP_MODE_INVALID` | TP mode read from LCM is not a valid supported value. |
| `TFM_PLAT_ERR_BL1_LOADER_LCS_INVALID` | Lifecycle state read from LCM is not a valid supported value. |
| `TFM_PLAT_ERR_BL1_LOADER_SP_ENABLED_READ_FAILED` | Secure provisioning enable-state read failed. |
| `TFM_PLAT_ERR_BL1_LOADER_SAM_INIT_FAILED` | SAM initialization failed. |

## BL1 main error-code groups

BL1 main uses platform errors from several groups:

| Group | Error-code prefix or examples |
| --- | --- |
| Provisioning policy and message handling | `TFM_PLAT_ERR_PROVISIONING_*`, including invalid TP/SP mode, invalid lifecycle mask, personalization failure, authenticated-message size failures, AEAD failures, signature-type failures, message dispatch failures, and plain-data validation failures. |
| Key derivation | `TFM_PLAT_ERR_KEY_DERIVATION_*`, including invalid TP mode, slot too small, invalid session-key output slot, invalid explicit-context plus boot-state mask, and OTP/RNG slot sizing failures. |
| Boot-state context | `TFM_PLAT_ERR_BOOT_STATE_*`, including output-buffer sizing, hash setup, per-field hash update, and hash finish failures. |
| Crypto and image validation | `TFM_PLAT_ERR_BL1_MAIN_CRYPTO_INIT_FAILED`, `TFM_PLAT_ERR_BL1_MAIN_PRBG_SEED_GENERATE_FAILED`, `TFM_PLAT_ERR_BL1_MAIN_SUBMIT_MEASUREMENT_HASH_COMPUTE_FAILED`, `TFM_PLAT_ERR_BL1_MAIN_VALIDATE_IMAGE_EMBED_ROTPK_HASH_COMPUTE_FAILED`, `TFM_PLAT_ERR_BL1_MAIN_IS_IMAGE_VALID_HASH_COMPUTE_FAILED`. |
| Image decryption | `TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_IMPORT_KEY_FAILED`, `TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_CIPHER_DECRYPT_FAILED`, `TFM_PLAT_ERR_BL1_MAIN_DECRYPT_IMAGE_DESTROY_KEY_FAILED`. |
| Image binding | `TFM_PLAT_ERR_BL1_MAIN_BINDING_*`, covering CMAC setup/update/finish and AEAD setup/length/nonce/update/tag/verify failures. |
| Provisioning side services | `TFM_PLAT_ERR_SOC_UID_*`, `TFM_PLAT_ERR_COD_*`, `TFM_PLAT_ERR_SOC_FAMILY_ID_NOT_GENERATED`, `TFM_PLAT_ERR_IEEE_ECID_NOT_GENERATED`. |
| Generic platform failures | `TFM_PLAT_ERR_SYSTEM_ERR`, `TFM_PLAT_ERR_INVALID_INPUT`, `TFM_PLAT_ERR_UNSUPPORTED`, `TFM_PLAT_ERR_NOT_PERMITTED`, `TFM_PLAT_ERR_CORRUPTION_DETECTED`. |

The exact enum ordering is build-sensitive when unique error-code mapping is
enabled, so this guide intentionally does not assign numeric values to
`TFM_PLAT_ERR_*` names.

## Provisioning status report codes

DCSU provisioning communication uses a separate status-report structure:

| Field | Meaning |
| --- | --- |
| `type` | Continue, complete, or error. |
| `report_step` | High-hamming-weight provisioning step marker. |
| `error_code` | Platform error code when `type` is error. |

Provisioning step markers include:

| Step | Meaning |
| --- | --- |
| `PROVISIONING_REPORT_STEP_SET_TP_MODE_PCI` | TP mode transition to PCI completed or failed. |
| `PROVISIONING_REPORT_STEP_SET_TP_MODE_TCI` | TP mode transition to TCI completed or failed. |
| `PROVISIONING_REPORT_STEP_VALIDATE_BLOB` | Authenticated blob validation completed or failed. |
| `PROVISIONING_REPORT_STEP_VALIDATE_AUTH_PLAIN_MESSAGE` | Authenticated plain-data validation completed or failed. |
| `PROVISIONING_REPORT_STEP_CM_PROVISIONING` | CM provisioning blob code completed or failed. |
| `PROVISIONING_REPORT_STEP_PARSE_PLAIN_DATA` | Plain-data parsing completed or failed. |
| `PROVISIONING_REPORT_STEP_UPDATE_NON_ENDORSED_DM_ROTPKS` | Non-endorsed DM ROTPK update completed or failed. |
| `PROVISIONING_REPORT_STEP_UPDATE_CM_ROTPKS` | CM ROTPK update or revocation completed or failed. |
| `PROVISIONING_REPORT_STEP_UPDATE_DM_ROTPKS` | DM ROTPK update or revocation completed or failed. |
| `PROVISIONING_REPORT_STEP_GENERATE_CERTIFICATE` | Endorsement certificate generation completed or failed. |
| `PROVISIONING_REPORT_STEP_VERIFY_CERTIFICATE` | Endorsement certificate verification/write completed or failed. |
| `PROVISIONING_REPORT_STEP_RUN_BLOB` | Blob execution completed or failed. |
