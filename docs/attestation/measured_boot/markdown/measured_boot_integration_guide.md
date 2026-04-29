# Measured Boot Service Integration Guide

## Introduction

Measured Boot partition provides services to extend and read
measurements (hash values and metadata) during various stages of a power cycle.
These measurements can be extended and read by any application/service
(secure or non-secure).

## Measurements

The initial attestation token (required by attestation service) is formed of
various claims. Each software component claim comprises of the following
measurements which are extended and read by Measured Boot services.

- **Measurement type**: It represents the role of the
  software component. Value is encoded as a short(!) text string.

- **Measurement value**: It represents a hash of the invariant software
  component in memory at start-up time. The value must be a cryptographic
  hash of 256 bits or stronger. Value is encoded as a byte string.

- **Version**: It represents the issued software version. Value is encoded
  as a text string.

- **Signer ID**: It represents the hash of a signing authority public key.
  Value is encoded as a byte string.

- **Measurement description**: It represents the way in which the
  measurement value of the software component is computed. Value is
  encoded as text string containing an abbreviated description (name) of
  the measurement method.

In the current RSE implementation Measured Boot stores one
`struct rse_boot_measurement_t` per slot. The main fields are:

- `value.hash_buf` and `value.hash_buf_size`: measurement value.
- `metadata.signer.signer_id` and `metadata.signer_id_size`: primary signer ID.
- `metadata.countersigners[]`: optional extra signer IDs.
- `metadata.countersigner_amount`: number of valid countersigner entries.
- `metadata.version`: software version information.
- `metadata.measurement_algo`: measurement hash algorithm.
- `metadata.sw_type`: short software component type text.

The maximum number of countersigners is controlled by
`COUNTERSIGNER_MAX_AMOUNT`, which defaults to `4`.

Measured Boot data is consumed by both Initial Attestation and Delegated
Attestation. Each populated slot is encoded as one software component entry in
the attestation boot state, and the measurement description is derived from
`metadata.measurement_algo`.

Slot definitions live in:

- `platform/include/tfm_boot_measurement.h`
- `platform/ext/target/arm/rse/common/boot_measurement/tfm_plat_boot_measurement.h`

The `boot_measurement_sw_type` tables define the default `sw_type` strings
associated with those slots. Measured Boot stores up to
`NUM_OF_MEASUREMENT_SLOTS` entries, currently `32`.

## Code structure

The TF-M Measured Boot Service source and header files are located in current
directory. The interfaces for the measured boot service are located in the
`interface/include`.  The headers to be included by applications that want
to use functions from the API is `measured_boot_api.h` and
`measured_boot_defs.h`.

## Service source files

- Measured Boot Service:
    - `measured_boot.c` : Implements core functionalities such as
      implementation of APIs, extension and reading of measurements.
    - `measured_boot_api.c`: Implements the secure API layer to
      allow other services in the secure domain to request functionalities
      from the measured boot service using the PSA API interface.
    - `measured_boot_req_mngr.c`: Includes the initialization entry of
      measured boot service and handles service requests in IPC model.

## Measured Boot Interfaces

The TF-M Measured Boot service exposes the following interfaces:

```c
psa_status_t tfm_measured_boot_read_measurement(
                                          uint8_t index,
                                          struct rse_boot_measurement_t *measurement,
                                          bool *is_locked);
psa_status_t tfm_measured_boot_extend_measurement(
                                          uint8_t index,
                                          struct rse_boot_measurement_t *measurement,
                                          bool lock_measurement);
```

System integrators might need to port these interfaces to a custom secure
partition manager implementation (SPM). Implementations in TF-M project can be
found in tf-m-extras repository.

-  `partitions/measured_boot/interface/src/measured_boot_api.c`:
   non-secure as well as secure interface implementation

### Related compile time options for out of tree build

- `TFM_PARTITION_MEASURED_BOOT`: To include measured boot secure partition
  and its services, its value should be ON. By default, it is switched OFF.

- `MEASURED_BOOT_HASH_ALG`: This option selects the hash algorithm used
  for extension of measurement hashes. Its default value is PSA_ALG_SHA_256.

- `TFM_EXTRA_MANIFEST_LIST_FILES`: `<tf-m-extras-repo>/partitions/`
  measured_boot/measured_boot_manifest_list.yaml

- `TFM_EXTRA_PARTITION_PATHS`: `<tf-m-extras-repo>/partitions/measured_boot`

- `COUNTERSIGNER_MAX_AMOUNT`: Maximum number of countersigner IDs stored in a
  measurement entry. Its default value is `4`.

## Verification

### Regression test

To be implemented.
